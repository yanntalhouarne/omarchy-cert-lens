#!/usr/bin/env python3
"""
CertLens helper for Omarchy.

Pure Python 3 stdlib only. Monitors TLS/SSL certificate expiry, Subject
Alternative Names (SANs), TLS protocol/cipher, and SHA-256 leaf fingerprint
changes for user-configured endpoints.

Security properties:
  - Zero unsolicited network requests (monitored list starts empty)
  - Strict host/port validation and monotonic wall-clock deadlines
  - Pure-Python X.509 DER reader (zero subprocess spawns, zero private APIs)
  - Private 0600 endpoint storage (O_NOFOLLOW | O_NONBLOCK, fstat UID/mode
    checks, atomic mkstemp + fsync + os.replace)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import sys
import tempfile
import time
import urllib.parse
from typing import Any

MAX_STORE_BYTES = 64 * 1024
MAX_ENDPOINTS = 24
DEFAULT_PROBE_TIMEOUT = 3.5
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

OID_CN = b"\x55\x04\x03"
OID_O = b"\x55\x04\x0a"
OID_SAN = b"\x55\x1d\x11"
OID_RSA = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"
OID_EC = b"\x2a\x86\x48\xce\x3d\x02\x01"
OID_ED25519 = b"\x2b\x65\x70"
OID_ED448 = b"\x2b\x65\x71"
EC_CURVES = {
    b"\x2a\x86\x48\xce\x3d\x03\x01\x07": "P-256",
    b"\x2b\x81\x04\x00\x22": "P-384",
    b"\x2b\x81\x04\x00\x23": "P-521",
}


def clean_text(raw: Any, max_len: int = 120) -> str:
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str("" if raw is None else raw)).strip()
    if len(s) > max_len:
        return s[: max(1, max_len - 1)] + "…"
    return s


def store_dir_path() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "omarchy", "cert-lens")


def store_file_path() -> str:
    return os.path.join(store_dir_path(), "endpoints.json")


def normalize_sha256(raw: str) -> str:
    c = re.sub(r"[^0-9a-fA-F]", "", str(raw or "")).lower()
    return c if SHA256_HEX_RE.match(c) else ""


def format_fingerprint(hex64: str) -> str:
    h = normalize_sha256(hex64)
    return ":".join(h[i : i + 2].upper() for i in range(0, len(h), 2)) if h else ""


def parse_endpoint_spec(raw: str) -> tuple[str, int] | None:
    """Parse 'host', 'host:port', '[ipv6]:port', or 'https://host[:port]/...' into (host, port)."""
    s = (raw or "").strip()
    if not s or any(c in s for c in ("\r", "\n", "\x00", " ", "@")):
        return None
    if "://" in s:
        try:
            u = urllib.parse.urlparse(s)
        except ValueError:
            return None
        if (u.scheme or "").lower() not in ("https", "tls", "ssl"):
            return None
        host = (u.hostname or "").strip().lower()
        try:
            port = int(u.port or 443)
        except ValueError:
            return None
    else:
        try:
            u = urllib.parse.urlparse("https://" + s)
            host = (u.hostname or "").strip().lower()
            port = int(u.port or 443)
        except ValueError:
            return None

    if not host or port < 1 or port > 65535:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not HOST_RE.match(host) or host.startswith("-"):
            return None
    return host, port


def endpoint_id(host: str, port: int) -> str:
    is_v6 = ":" in host
    h = f"[{host}]" if is_v6 else host
    return h if port == 443 else f"{h}:{port}"


# ==================== PURE-PYTHON ASN.1 / X.509 DER PARSER ====================

def _der_read_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    if pos >= len(data):
        raise ValueError("Truncated DER tag")
    tag = data[pos]
    pos += 1
    if pos >= len(data):
        raise ValueError("Truncated DER length")
    first = data[pos]
    pos += 1
    if first < 0x80:
        length = first
    else:
        nbytes = first & 0x7F
        if nbytes == 0 or nbytes > 4 or pos + nbytes > len(data):
            raise ValueError("Invalid DER length")
        length = int.from_bytes(data[pos : pos + nbytes], "big")
        pos += nbytes
    if pos + length > len(data):
        raise ValueError("Truncated DER value")
    return tag, data[pos : pos + length], pos + length


def _der_iter(data: bytes) -> list[tuple[int, bytes]]:
    items: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(data):
        tag, val, pos = _der_read_tlv(data, pos)
        items.append((tag, val))
    return items


def _der_parse_name(name_bytes: bytes) -> str:
    cn = ""
    org = ""
    try:
        for rdn_tag, rdn_val in _der_iter(name_bytes):
            if rdn_tag != 0x31:
                continue
            for atv_tag, atv_val in _der_iter(rdn_val):
                if atv_tag != 0x30:
                    continue
                parts = _der_iter(atv_val)
                if len(parts) >= 2 and parts[0][0] == 0x06:
                    oid = parts[0][1]
                    text = clean_text(parts[1][1].decode("utf-8", errors="replace"), 64)
                    if oid == OID_CN and text:
                        cn = text
                    elif oid == OID_O and text and not org:
                        org = text
    except ValueError:
        pass
    return cn or org or ""


def _der_parse_time(tag: int, raw: bytes) -> int:
    s = raw.decode("ascii", errors="ignore").strip()
    try:
        if tag == 0x17 and len(s) >= 13 and s.endswith("Z"):  # UTCTime YYMMDDHHMMSSZ
            yy = int(s[0:2])
            year = (1900 + yy) if yy >= 50 else (2000 + yy)
            dt = datetime.datetime(
                year, int(s[2:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]), int(s[10:12]),
                tzinfo=datetime.timezone.utc,
            )
            return int(dt.timestamp())
        if tag == 0x18 and len(s) >= 15 and s.endswith("Z"):  # GeneralizedTime YYYYMMDDHHMMSSZ
            dt = datetime.datetime(
                int(s[0:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]), int(s[10:12]), int(s[12:14]),
                tzinfo=datetime.timezone.utc,
            )
            return int(dt.timestamp())
    except ValueError:
        pass
    return 0


def _der_parse_spki(spki_bytes: bytes) -> str:
    """Extract human-readable public key algorithm & size (e.g. 'RSA 2048', 'ECDSA P-256', 'Ed25519')."""
    try:
        parts = _der_iter(spki_bytes)
        if len(parts) < 2 or parts[0][0] != 0x30 or parts[1][0] != 0x03:
            return ""
        alg_parts = _der_iter(parts[0][1])
        if not alg_parts or alg_parts[0][0] != 0x06:
            return ""
        alg_oid = alg_parts[0][1]
        if alg_oid == OID_ED25519:
            return "Ed25519"
        if alg_oid == OID_ED448:
            return "Ed448"
        if alg_oid == OID_EC:
            if len(alg_parts) >= 2 and alg_parts[1][0] == 0x06:
                curve = EC_CURVES.get(alg_parts[1][1], "EC")
                return f"ECDSA {curve}"
            return "ECDSA"
        if alg_oid == OID_RSA:
            bit_str = parts[1][1]
            if len(bit_str) > 2:
                rsa_tag, rsa_val, _ = _der_read_tlv(bit_str[1:], 0)
                if rsa_tag == 0x30:
                    mod_tag, mod_val, _ = _der_read_tlv(rsa_val, 0)
                    if mod_tag == 0x02:
                        mod_clean = mod_val.lstrip(b"\x00")
                        bits = len(mod_clean) * 8
                        if bits > 0:
                            return f"RSA {bits}"
            return "RSA"
    except ValueError:
        pass
    return ""


def parse_x509_der(der: bytes) -> dict[str, Any]:
    """Extract subject, issuer, notBefore/notAfter epoch timestamps, public key info, and SANs from DER X.509."""
    out: dict[str, Any] = {
        "subject": "",
        "issuer": "",
        "notBeforeEpoch": 0,
        "notAfterEpoch": 0,
        "keyInfo": "",
        "sans": [],
    }
    try:
        cert_tag, cert_val, _ = _der_read_tlv(der, 0)
        if cert_tag != 0x30:
            return out
        tbs_tag, tbs_val, _ = _der_read_tlv(cert_val, 0)
        if tbs_tag != 0x30:
            return out
        fields = _der_iter(tbs_val)
        idx = 0
        if idx < len(fields) and fields[idx][0] == 0xA0:  # optional [0] version
            idx += 1
        # serialNumber (idx), signature (idx+1), issuer (idx+2), validity (idx+3), subject (idx+4), spki (idx+5)
        if len(fields) < idx + 5:
            return out
        out["issuer"] = _der_parse_name(fields[idx + 2][1])
        val_parts = _der_iter(fields[idx + 3][1])
        if len(val_parts) >= 2:
            out["notBeforeEpoch"] = _der_parse_time(val_parts[0][0], val_parts[0][1])
            out["notAfterEpoch"] = _der_parse_time(val_parts[1][0], val_parts[1][1])
        out["subject"] = _der_parse_name(fields[idx + 4][1])
        if len(fields) > idx + 5 and fields[idx + 5][0] == 0x30:
            out["keyInfo"] = _der_parse_spki(fields[idx + 5][1])

        # Look for [3] EXPLICIT extensions
        sans: list[str] = []
        for ftag, fval in fields[idx + 5 :]:
            if ftag != 0xA3:
                continue
            ext_seq_tag, ext_seq_val, _ = _der_read_tlv(fval, 0)
            if ext_seq_tag != 0x30:
                continue
            for ext_tag, ext_val in _der_iter(ext_seq_val):
                if ext_tag != 0x30:
                    continue
                eparts = _der_iter(ext_val)
                if len(eparts) >= 2 and eparts[0][0] == 0x06 and eparts[0][1] == OID_SAN:
                    oct_val = eparts[-1][1]
                    gn_seq_tag, gn_seq_val, _ = _der_read_tlv(oct_val, 0)
                    if gn_seq_tag == 0x30:
                        for g_tag, g_val in _der_iter(gn_seq_val):
                            if g_tag == 0x82:  # dNSName
                                dns = clean_text(g_val.decode("ascii", errors="ignore"), 80)
                                if dns and dns not in sans:
                                    sans.append(dns)
                            elif g_tag == 0x87 and len(g_val) in (4, 16):  # iPAddress
                                try:
                                    ip_s = str(ipaddress.ip_address(g_val))
                                    if ip_s not in sans:
                                        sans.append(ip_s)
                                except ValueError:
                                    pass
        out["sans"] = sans[:16]
    except ValueError:
        pass
    return out


# ==================== PRIVATE 0600 ENDPOINT STORE ====================

def read_endpoints(path: str | None = None) -> tuple[list[dict[str, Any]], str]:
    spath = path or store_file_path()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(spath, flags)
    except FileNotFoundError:
        return [], ""
    except OSError:
        return [], "unreadable"

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            return [], "invalid_owner"
        if st.st_mode & 0o077:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        chunks: list[bytes] = []
        total = 0
        while True:
            part = os.read(fd, 8192)
            if not part:
                break
            total += len(part)
            if total > MAX_STORE_BYTES:
                return [], "too_large"
            chunks.append(part)
        data = json.loads(b"".join(chunks).decode("utf-8"))
        raw_list = data.get("endpoints", []) if isinstance(data, dict) else []
        out: list[dict[str, Any]] = []
        seen: set[str] = set()
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            parsed = parse_endpoint_spec(f"{item.get('host', '')}:{item.get('port', 443)}")
            if not parsed:
                continue
            h, p = parsed
            eid = endpoint_id(h, p)
            if eid in seen:
                continue
            seen.add(eid)
            out.append({
                "id": eid,
                "host": h,
                "port": p,
                "pinnedSha256": normalize_sha256(str(item.get("pinnedSha256") or "")),
            })
            if len(out) >= MAX_ENDPOINTS:
                break
        return out, ""
    except (OSError, ValueError):
        return [], "invalid_json"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def write_endpoints(endpoints: list[dict[str, Any]], path: str | None = None) -> None:
    spath = path or store_file_path()
    sdir = os.path.dirname(spath)
    os.makedirs(sdir, mode=0o700, exist_ok=True)
    try:
        os.chmod(sdir, 0o700)
    except OSError:
        pass
    clean_list = []
    for ep in endpoints[:MAX_ENDPOINTS]:
        clean_list.append({
            "host": ep["host"],
            "port": int(ep["port"]),
            "pinnedSha256": normalize_sha256(ep.get("pinnedSha256") or ""),
        })
    payload = (json.dumps({"endpoints": clean_list}, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd, tmp = tempfile.mkstemp(dir=sdir, prefix=".cert-", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, spath)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ==================== BOUNDED TLS PROBE ====================

def _tls_connect_extract(host: str, port: int, verify: bool, deadline: float) -> tuple[bytes, str, str]:
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise TimeoutError("TLS handshake timed out.")
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    sni: str | None = host
    if not verify:
        try:
            ipaddress.ip_address(host)
            sni = None
        except ValueError:
            pass

    with socket.create_connection((host, port), timeout=max(0.2, rem)) as raw_sock:
        rem2 = deadline - time.monotonic()
        if rem2 <= 0:
            raise TimeoutError("TLS handshake timed out.")
        raw_sock.settimeout(max(0.2, rem2))
        with ctx.wrap_socket(raw_sock, server_hostname=sni) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
            proto = clean_text(tls_sock.version() or "TLS", 20)
            cinfo = tls_sock.cipher()
            cipher_name = clean_text(cinfo[0] if cinfo else "", 48)
    if not der:
        raise ValueError("Server did not present a TLS certificate.")
    return der, proto, cipher_name


def probe_endpoint(
    host: str,
    port: int,
    pinned_sha256: str = "",
    warn_days: int = 21,
    crit_days: int = 7,
    timeout_sec: float = DEFAULT_PROBE_TIMEOUT,
) -> dict[str, Any]:
    eid = endpoint_id(host, port)
    pin = normalize_sha256(pinned_sha256)
    now = int(time.time())
    deadline = time.monotonic() + max(0.5, float(timeout_sec))

    ca_trusted = False
    verify_error = ""
    der = b""
    proto = ""
    cipher_name = ""

    try:
        der, proto, cipher_name = _tls_connect_extract(host, port, verify=True, deadline=deadline)
        ca_trusted = True
    except ssl.SSLCertVerificationError as exc:
        verify_error = clean_text(getattr(exc, "verify_message", "") or str(exc), 120)
        try:
            der, proto, cipher_name = _tls_connect_extract(host, port, verify=False, deadline=deadline)
        except Exception as exc2:
            return {
                "id": eid, "host": host, "port": port, "ok": False, "status": "error",
                "error": clean_text(str(exc2), 120), "pinnedSha256": pin, "fingerprintChanged": False,
                "daysLeft": -9999, "subject": "", "issuer": "", "sans": [], "sha256": "", "fingerprint": "",
                "protocol": "", "cipher": "", "caTrusted": False, "notAfterIso": "",
            }
    except Exception as exc:
        return {
            "id": eid, "host": host, "port": port, "ok": False, "status": "error",
            "error": clean_text(str(exc), 120), "pinnedSha256": pin, "fingerprintChanged": False,
            "daysLeft": -9999, "subject": "", "issuer": "", "sans": [], "sha256": "", "fingerprint": "",
            "protocol": "", "cipher": "", "caTrusted": False, "notAfterIso": "",
        }

    info = parse_x509_der(der)
    sha_hex = hashlib.sha256(der).hexdigest()
    fp = format_fingerprint(sha_hex)
    fp_changed = bool(pin and not hmac.compare_digest(sha_hex, pin))

    not_after = int(info.get("notAfterEpoch") or 0)
    days_left = int((not_after - now) // 86400) if not_after > 0 else -1
    not_after_iso = (
        datetime.datetime.fromtimestamp(not_after, tz=datetime.timezone.utc).strftime("%Y-%m-%d")
        if not_after > 0
        else ""
    )

    if fp_changed:
        status = "changed"
    elif not_after > 0 and not_after <= now:
        status = "expired"
    elif not_after > 0 and days_left <= int(warn_days):
        status = "expiring"
    elif not ca_trusted and not pin:
        status = "selfSigned"
    else:
        status = "valid"

    return {
        "id": eid,
        "host": host,
        "port": port,
        "ok": True,
        "status": status,
        "caTrusted": ca_trusted,
        "verifyError": verify_error,
        "subject": info.get("subject") or host,
        "issuer": info.get("issuer") or "Unknown",
        "notBeforeEpoch": int(info.get("notBeforeEpoch") or 0),
        "notAfterEpoch": not_after,
        "notAfterIso": not_after_iso,
        "daysLeft": days_left,
        "keyInfo": info.get("keyInfo") or "",
        "sans": info.get("sans") or [],
        "protocol": proto,
        "cipher": cipher_name,
        "sha256": sha_hex,
        "fingerprint": fp,
        "pinnedSha256": pin,
        "pinned": bool(pin),
        "fingerprintChanged": fp_changed,
        "isCritical": bool(
            fp_changed or status == "expired" or (not_after > 0 and days_left <= int(crit_days))
        ),
        "error": "",
    }


def _summarize(results: list[dict[str, Any]], warn_days: int, crit_days: int) -> dict[str, Any]:
    sev_rank = {"changed": 0, "expired": 1, "error": 2, "expiring": 3, "selfSigned": 4, "valid": 5}
    results.sort(key=lambda r: (sev_rank.get(r.get("status", "valid"), 6), r.get("daysLeft", 9999), r.get("id", "")))

    changed = sum(1 for r in results if r.get("fingerprintChanged"))
    expired = sum(1 for r in results if r.get("status") == "expired")
    errors = sum(1 for r in results if not r.get("ok"))
    expiring = sum(1 for r in results if r.get("status") == "expiring")
    unverified = sum(1 for r in results if r.get("status") == "selfSigned")
    critical = sum(1 for r in results if r.get("isCritical") or not r.get("ok"))
    alerts = [r for r in results if r.get("status") != "valid"]
    valid_days = [int(r["daysLeft"]) for r in results if r.get("ok") and r.get("notAfterEpoch", 0) > 0]
    min_days = min(valid_days) if valid_days else -1

    return {
        "ok": True,
        "nowEpochSec": int(time.time()),
        "endpoints": results,
        "alerts": alerts,
        "summary": {
            "total": len(results),
            "alertCount": len(alerts),
            "criticalCount": critical,
            "changedCount": changed,
            "expiredCount": expired,
            "expiringCount": expiring,
            "unverifiedCount": unverified,
            "errorCount": errors,
            "minDaysLeft": min_days,
        },
    }


def cmd_check_all(warn_days: int = 21, crit_days: int = 7, store_path: str | None = None) -> dict[str, Any]:
    eps, _ = read_endpoints(store_path)
    if not eps:
        return _summarize([], warn_days, crit_days)

    results: list[dict[str, Any]] = []
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=min(len(eps), 6))
    fut_map = {
        ex.submit(probe_endpoint, ep["host"], ep["port"], ep.get("pinnedSha256", ""), warn_days, crit_days): ep
        for ep in eps
    }
    done, not_done = concurrent.futures.wait(fut_map.keys(), timeout=6.0)
    for fut in done:
        try:
            results.append(fut.result())
        except Exception:
            ep = fut_map[fut]
            results.append({
                "id": ep["id"], "host": ep["host"], "port": ep["port"], "ok": False, "status": "error",
                "error": "TLS check failed.", "pinnedSha256": ep.get("pinnedSha256", ""), "fingerprintChanged": False,
                "daysLeft": -9999, "subject": "", "issuer": "", "sans": [], "sha256": "", "fingerprint": "",
                "protocol": "", "cipher": "", "caTrusted": False, "notAfterIso": "",
            })
    for fut in not_done:
        ep = fut_map[fut]
        results.append({
            "id": ep["id"], "host": ep["host"], "port": ep["port"], "ok": False, "status": "error",
            "error": "TLS check timed out.", "pinnedSha256": ep.get("pinnedSha256", ""), "fingerprintChanged": False,
            "daysLeft": -9999, "subject": "", "issuer": "", "sans": [], "sha256": "", "fingerprint": "",
            "protocol": "", "cipher": "", "caTrusted": False, "notAfterIso": "",
        })
    ex.shutdown(wait=False, cancel_futures=True)
    return _summarize(results, warn_days, crit_days)


def cmd_add(spec: str, warn_days: int = 21, crit_days: int = 7, store_path: str | None = None) -> dict[str, Any]:
    parsed = parse_endpoint_spec(spec)
    if not parsed:
        return {"ok": False, "error": "Enter a valid host or host:port (e.g. truenas.local or example.com:443)."}
    host, port = parsed
    eid = endpoint_id(host, port)
    eps, _ = read_endpoints(store_path)
    if len(eps) >= MAX_ENDPOINTS and not any(e["id"] == eid for e in eps):
        return {"ok": False, "error": f"Maximum of {MAX_ENDPOINTS} endpoints reached."}

    probed = probe_endpoint(host, port, "", warn_days, crit_days)
    # Auto-pin initial SHA-256 fingerprint on successful add so future cert swaps trigger CHANGED alert!
    pin = probed.get("sha256", "") if probed.get("ok") else ""
    updated = [e for e in eps if e["id"] != eid]
    updated.append({"id": eid, "host": host, "port": port, "pinnedSha256": pin})
    try:
        write_endpoints(updated, store_path)
    except OSError as exc:
        return {"ok": False, "error": f"Could not save endpoint list: {clean_text(str(exc), 100)}"}
    res = cmd_check_all(warn_days, crit_days, store_path)
    res["addedId"] = eid
    return res


def cmd_remove(eid: str, warn_days: int = 21, crit_days: int = 7, store_path: str | None = None) -> dict[str, Any]:
    eps, _ = read_endpoints(store_path)
    updated = [e for e in eps if e["id"] != eid]
    try:
        write_endpoints(updated, store_path)
    except OSError as exc:
        return {"ok": False, "error": f"Could not update endpoint list: {clean_text(str(exc), 100)}"}
    res = cmd_check_all(warn_days, crit_days, store_path)
    res["removedId"] = eid
    return res


def cmd_pin(eid: str, sha256: str, warn_days: int = 21, crit_days: int = 7, store_path: str | None = None) -> dict[str, Any]:
    pin = normalize_sha256(sha256)
    if not pin:
        return {"ok": False, "error": "Invalid SHA-256 fingerprint."}
    eps, _ = read_endpoints(store_path)
    found = False
    for e in eps:
        if e["id"] == eid:
            e["pinnedSha256"] = pin
            found = True
    if not found:
        return {"ok": False, "error": "Endpoint not found."}
    try:
        write_endpoints(eps, store_path)
    except OSError as exc:
        return {"ok": False, "error": f"Could not save pinned fingerprint: {clean_text(str(exc), 100)}"}
    res = cmd_check_all(warn_days, crit_days, store_path)
    res["pinnedId"] = eid
    return res


def cmd_inspect(spec: str, warn_days: int = 21, crit_days: int = 7) -> dict[str, Any]:
    parsed = parse_endpoint_spec(spec)
    if not parsed:
        return {"ok": False, "error": "Enter a valid host or host:port."}
    host, port = parsed
    probed = probe_endpoint(host, port, "", warn_days, crit_days)
    return {"ok": True, "result": probed}


def cmd_suggest_ssh(ssh_config_path: str | None = None) -> dict[str, Any]:
    """Read hostnames from ~/.ssh/config on explicit user click (never auto-probed)."""
    cpath = ssh_config_path or os.path.join(os.path.expanduser("~"), ".ssh", "config")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    hosts: list[str] = []
    seen: set[str] = set()
    try:
        fd = os.open(cpath, flags)
    except OSError:
        return {"ok": True, "hosts": []}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            return {"ok": True, "hosts": []}
        chunks: list[bytes] = []
        total = 0
        while True:
            part = os.read(fd, 8192)
            if not part:
                break
            total += len(part)
            if total > MAX_STORE_BYTES:
                break
            chunks.append(part)
        text = b"".join(chunks).decode("utf-8", errors="replace")
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "hostname":
                cand = parts[1].strip().strip('"')
                parsed = parse_endpoint_spec(cand)
                if parsed and parsed[0] not in ("localhost", "127.0.0.1", "::1") and parsed[0] not in seen:
                    seen.add(parsed[0])
                    hosts.append(parsed[0])
                    if len(hosts) >= 12:
                        break
    except OSError:
        pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return {"ok": True, "hosts": hosts}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="cert_helper.py", add_help=False)
    sub = parser.add_subparsers(dest="cmd")

    for name in ("check-all", "add", "remove", "pin", "inspect"):
        p = sub.add_parser(name)
        p.add_argument("--warn-days", type=int, default=21)
        p.add_argument("--crit-days", type=int, default=7)
    sub.add_parser("suggest-ssh")

    try:
        ns = parser.parse_args(argv)
    except SystemExit:
        print(json.dumps({"ok": False, "error": "Invalid arguments."}))
        return 1

    payload: dict[str, Any] = {}
    if ns.cmd in ("add", "remove", "pin", "inspect"):
        try:
            raw_in = sys.stdin.read(MAX_STORE_BYTES)
            parsed = json.loads(raw_in) if raw_in.strip() else {}
            if isinstance(parsed, dict):
                payload = parsed
        except ValueError:
            payload = {}

    if ns.cmd == "check-all":
        res = cmd_check_all(ns.warn_days, ns.crit_days)
    elif ns.cmd == "add":
        res = cmd_add(str(payload.get("spec") or ""), ns.warn_days, ns.crit_days)
    elif ns.cmd == "remove":
        res = cmd_remove(str(payload.get("id") or ""), ns.warn_days, ns.crit_days)
    elif ns.cmd == "pin":
        res = cmd_pin(str(payload.get("id") or ""), str(payload.get("sha256") or ""), ns.warn_days, ns.crit_days)
    elif ns.cmd == "inspect":
        res = cmd_inspect(str(payload.get("spec") or ""), ns.warn_days, ns.crit_days)
    elif ns.cmd == "suggest-ssh":
        res = cmd_suggest_ssh()
    else:
        res = {"ok": False, "error": "Unknown command."}

    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
