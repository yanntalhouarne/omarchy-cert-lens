.pragma library

function isList(v) {
  return Array.isArray(v) || Boolean(v && typeof v === "object" && typeof v.length === "number")
}

function toArray(v) {
  if (!isList(v)) return []
  var out = []
  for (var i = 0; i < v.length; i++) out.push(v[i])
  return out
}

function truncateText(raw, maxLen) {
  var limit = maxLen > 0 ? maxLen : 120
  var s = String(raw === undefined || raw === null ? "" : raw)
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .trim()
  if (s.length <= limit) return s
  return s.slice(0, Math.max(1, limit - 1)) + "…"
}

function neutralizeMarkup(raw, maxLen) {
  var clean = truncateText(raw, maxLen || 160)
  return clean
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
}

function mergeInlineSettings(current, patch) {
  var out = {}
  if (current && typeof current === "object") {
    var keys = Object.keys(current)
    for (var i = 0; i < keys.length; i++) out[keys[i]] = current[keys[i]]
  }
  if (patch && typeof patch === "object") {
    var pkeys = Object.keys(patch)
    for (var j = 0; j < pkeys.length; j++) out[pkeys[j]] = patch[pkeys[j]]
  }
  return out
}

function shortFingerprint(fp) {
  var s = String(fp || "").trim()
  if (s.length <= 23) return s
  return s.slice(0, 17) + "…" + s.slice(-5)
}

function computeBarState(summary) {
  var s = summary || {}
  if ((Number(s.total) || 0) === 0) return "idle"
  if (Number(s.criticalCount) > 0 || Number(s.changedCount) > 0 || Number(s.expiredCount) > 0 || Number(s.errorCount) > 0) {
    return "critical"
  }
  if (Number(s.expiringCount) > 0 || Number(s.unverifiedCount) > 0) return "warning"
  return "ok"
}

function buildBarTooltip(summary, labels) {
  var s = summary || {}
  var L = labels || {}
  var total = Number(s.total) || 0
  var lines = [neutralizeMarkup(L.title || "CertLens", 48)]
  if (total === 0) {
    lines.push(neutralizeMarkup(L.empty || "No endpoints monitored — click to add host[:port]", 100))
  } else if ((Number(s.alertCount) || 0) > 0) {
    lines.push(neutralizeMarkup(
      String(L.attention || "%1 alert(s) · %2 expired/changed · %3 expiring")
        .replace("%1", String(Number(s.alertCount) || 0))
        .replace("%2", String((Number(s.expiredCount) || 0) + (Number(s.changedCount) || 0)))
        .replace("%3", String(Number(s.expiringCount) || 0)),
      110
    ))
  } else {
    lines.push(neutralizeMarkup(
      String(L.ok || "%1 TLS endpoints healthy · shortest %2d left")
        .replace("%1", String(total))
        .replace("%2", String(Math.max(0, Number(s.minDaysLeft) || 0))),
      110
    ))
  }
  if (L.hint) lines.push(neutralizeMarkup(L.hint, 120))
  return lines.join("\n")
}

function buildDemoState() {
  var eps = [
    {
      id: "vpn.homelab.dev", host: "vpn.homelab.dev", port: 443, ok: true, status: "expiring",
      caTrusted: true, verifyError: "", subject: "vpn.homelab.dev", issuer: "Let's Encrypt E6",
      notAfterIso: "2026-12-23", daysLeft: 11, keyInfo: "ECDSA P-256", sans: ["vpn.homelab.dev", "wg.homelab.dev"],
      protocol: "TLSv1.3", cipher: "TLS_AES_256_GCM_SHA384",
      sha256: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
      fingerprint: "A1:B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F:90:A1:B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F:90",
      pinned: true, fingerprintChanged: false, isCritical: false, error: ""
    },
    {
      id: "truenas.local", host: "truenas.local", port: 443, ok: true, status: "valid",
      caTrusted: false, verifyError: "", subject: "truenas.local", issuer: "Homelab Internal CA",
      notAfterIso: "2027-08-15", daysLeft: 246, keyInfo: "RSA 2048", sans: ["truenas.local", "10.243.232.9"],
      protocol: "TLSv1.3", cipher: "TLS_CHACHA20_POLY1305_SHA256",
      sha256: "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa",
      fingerprint: "99:88:77:66:55:44:33:22:11:00:FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00:FF:EE:DD:CC:BB:AA",
      pinned: true, fingerprintChanged: false, isCritical: false, error: ""
    },
    {
      id: "pve1.lan:8006", host: "pve1.lan", port: 8006, ok: true, status: "valid",
      caTrusted: false, verifyError: "", subject: "pve1.lan", issuer: "Proxmox Virtual Environment",
      notAfterIso: "2027-06-02", daysLeft: 172, keyInfo: "RSA 2048", sans: ["pve1.lan", "10.243.10.11"],
      protocol: "TLSv1.3", cipher: "TLS_AES_256_GCM_SHA384",
      sha256: "102030405060708090a0b0c0d0e0f001102030405060708090a0b0c0d0e0f001",
      fingerprint: "10:20:30:40:50:60:70:80:90:A0:B0:C0:D0:E0:F0:01:10:20:30:40:50:60:70:80:90:A0:B0:C0:D0:E0:F0:01",
      pinned: true, fingerprintChanged: false, isCritical: false, error: ""
    },
    {
      id: "api.myapp.io", host: "api.myapp.io", port: 443, ok: true, status: "valid",
      caTrusted: true, verifyError: "", subject: "*.myapp.io", issuer: "Google Trust Services",
      notAfterIso: "2027-02-28", daysLeft: 78, keyInfo: "ECDSA P-256", sans: ["*.myapp.io", "myapp.io", "api.myapp.io"],
      protocol: "TLSv1.3", cipher: "TLS_AES_128_GCM_SHA256",
      sha256: "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f",
      fingerprint: "F0:E1:D2:C3:B4:A5:96:87:78:69:5A:4B:3C:2D:1E:0F:F0:E1:D2:C3:B4:A5:96:87:78:69:5A:4B:3C:2D:1E:0F",
      pinned: true, fingerprintChanged: false, isCritical: false, error: ""
    }
  ]
  return {
    endpoints: eps,
    alerts: [eps[0]],
    inspectResult: eps[3],
    summary: {
      total: 4,
      alertCount: 1,
      criticalCount: 0,
      changedCount: 0,
      expiredCount: 0,
      expiringCount: 1,
      unverifiedCount: 0,
      errorCount: 0,
      minDaysLeft: 11
    }
  }
}
