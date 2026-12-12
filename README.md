# CertLens

TLS/SSL certificate expiry, SANs, and SHA-256 fingerprint-change monitor for the [Omarchy](https://omarchy.org) desktop shell.

![CertLens preview](preview.png)

## Features

- **Monitored TLS Endpoints & Expandable Details (`Endpoints` tab, `v1.1.0`):** Add any `host[:port]` (or click **SSH** to pick hostnames from `~/.ssh/config` on demand) to track remaining days, expiry date, issuer, TLS protocol, public key algorithm/size (`RSA 2048`, `ECDSA P-256`, `Ed25519`), SANs, and full SHA-256 fingerprint directly inside expandable rows.
- **Automatic Fingerprint-Change Detection & Opt-In Desktop Alerts (`Alerts` tab):** Initial leaf SHA-256 fingerprints are pinned when added (and can be updated explicitly with **Trust New**). Unexpected certificate rotations or MITM substitutions trigger an immediate urgent alert — plus optional `desktopNotifications` (`notify-send`).
- **On-Demand 1-Shot Inspector (`Inspect` tab):** Inspect any `host[:port]` without adding it to your monitored list — view Subject, Issuer, Not After, TLS protocol & cipher, Subject Alternative Names (SANs), and copyable SHA-256 fingerprint, with 1-click **+ Monitor**.
- **Selectable bar indicator:** Compact status-tinted shield icon by default, or toggle the inline `Icon` / `Pill` switcher in the header to show the shortest remaining days or alert count in the bar.
- **7 built-in languages:** English, Danish, German, Spanish, French, Japanese, and Brazilian Portuguese.

## Security & Privacy

- **Zero unsolicited outbound requests:** The monitored endpoints list starts empty — CertLens never contacts any host until you explicitly add or inspect one.
- **Pure Python 3 stdlib:** Includes a self-contained ASN.1/X.509 DER parser with zero subprocess spawns, zero external libraries, and zero credentials required.
- **Strictly bounded TLS handshakes:** Every probe enforces strict host/port validation and monotonic wall-clock deadlines.
- **Private `0600` endpoint storage:** Your monitored list is stored atomically (`mkstemp` + `fsync` + `os.replace`) in `~/.config/omarchy/cert-lens/endpoints.json` with `0600` permissions, `O_NOFOLLOW | O_NONBLOCK`, and owner-UID verification.

## Configuration

| Setting | Default | Description |
| --- | --- | --- |
| `barDisplay` | `icon` | `icon` (compact shield) or `pill` (icon + shortest expiry or alerts). Also toggleable inside the panel header. |
| `refreshIntervalMin` | `30` | Background re-check interval in minutes (`5`–`360`). |
| `warnDays` | `21` | Highlight certificates expiring within this many days (`3`–`90`). |
| `critDays` | `7` | Mark certificates expiring within this many days as urgent (`1`–`30`). |

## Requirements

- `python3` (standard library only, no third-party packages)
- Optional: `wl-copy` (for 1-click SHA-256 fingerprint copy)

## Installation & Removal

Install from the Omarchy Plugin Marketplace (or clone into `~/.config/omarchy/plugins/io.github.yanntalhouarne.cert-lens` and add `io.github.yanntalhouarne.cert-lens` to your Omarchy bar):

```bash
omarchy plugin install io.github.yanntalhouarne.cert-lens
```

To remove CertLens, uninstall via Omarchy and optionally remove `~/.config/omarchy/cert-lens/endpoints.json`:

```bash
omarchy plugin remove io.github.yanntalhouarne.cert-lens
```

## License

MIT — see [LICENSE](LICENSE).
