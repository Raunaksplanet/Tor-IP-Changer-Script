# Tor IP Changer Script v2.0

## Overview

Single-file, cross-platform (**Linux / macOS / Windows**) Python utility to automate IP rotation through the Tor network. Single-use and continuous rotation, first-time Tor install/config, updates, and diagnostics — all from one script.

## Demo Video

📹 [View Demo Video](https://youtu.be/D3N57GtJG5c)

## Features

- **One script, three OSes**: Linux (apt/dnf/pacman/zypper/apk + systemctl/service), macOS (Homebrew + `brew services`), Windows (winget → choco → scoop, background `tor.exe`)
- **Full lifecycle**: `--install` (Python deps + Tor binary), `--download-tor` (Tor only), `--setup` (torrc + start), `--update` (refresh old deps + Tor), `--doctor` (diagnostics)
- **Safe torrc merge**: preserves your comments/custom lines, removes duplicates, backs up `.bak`, never wipes config
- **Robust IP checks**: 4 fallback endpoints (httpbin, ipify, icanhazip, ifconfig.me), `socks5h` remote DNS, ignores proxy-env leaks
- **Controller hardening**: retries, auth-error hints, `--control-password` support, NEWNYM rate-limit handling
- **Correct exit codes**: `0` ok / `1` failure / `2` usage error (CI-friendly)
- **Single + continuous rotation** with graceful Ctrl+C / SIGTERM shutdown

## Requirements

- Python 3.8+ (3.11+ recommended)
- OS package manager for Tor install: Linux package manager / macOS Homebrew / Windows winget-choco-scoop (or manual Expert Bundle)
- Linux: root/sudo for package install + `/etc/tor/torrc`. macOS (brew) and Windows (user torrc) generally need no sudo.

## Installation

```bash
git clone https://github.com/Raunaksplanet/Tor-IP-Changer-Script.git
cd Tor-IP-Changer-Script
python3 -m pip install -r requirements.txt
# Homebrew / PEP 668 systems:
python3 -m pip install --break-system-packages -r requirements.txt
chmod +x torIPChangerScript.py  # optional, Linux/macOS
```

Or let the script do it (recommended):

```bash
python3 torIPChangerScript.py --install --setup
```

## Usage

### First-time setup

```bash
# Linux (needs root for apt + /etc/tor/torrc)
sudo python3 torIPChangerScript.py --install --setup

# macOS (brew, no sudo)
python3 torIPChangerScript.py --install --setup

# Windows (Admin terminal for winget/choco)
python torIPChangerScript.py --install --setup
```

### Daily use

```bash
python3 torIPChangerScript.py --single              # rotate once (default)
python3 torIPChangerScript.py --continuous -i 10    # rotate every 10s
python3 torIPChangerScript.py --continuous -i 5     # custom interval (note: <10s may reuse circuits)
python3 torIPChangerScript.py --check-ip            # show current Tor exit IP only
python3 torIPChangerScript.py --doctor              # diagnose OS / tor / torrc / ports / IPs
python3 torIPChangerScript.py --start               # start Tor
python3 torIPChangerScript.py --stop                # stop Tor
```

### Maintenance

```bash
python3 torIPChangerScript.py --download-tor                            # Tor binary only
python3 torIPChangerScript.py --download-tor --tor-download-url <zip>   # explicit Expert Bundle zip
python3 torIPChangerScript.py --update                                  # pip --upgrade + Tor upgrade
```

Legacy aliases still work: `--break` = `--setup`, `--loop` = `--continuous`.

## How It Works

1. **Install**: Python deps (`stem`, `requests`, `PySocks`) via pip; Tor binary via apt/dnf/pacman (Linux), `brew install tor` (macOS), winget/choco/scoop (Windows).
2. **Configure**: merges into torrc — `SocksPort 9050`, `ControlPort 9051`, `CookieAuthentication 0` — with backup + duplicate cleanup.
3. **Start**: `systemctl`/`service`/direct (Linux), `brew services` (macOS), background `tor.exe -f torrc` (Windows). Waits for SOCKS port.
4. **Rotate**: `NEWNYM` signal via stem controller, 5s circuit rebuild, before/after IP comparison.
5. **Verify**: exit IP via SOCKS5h through 4 fallback endpoints (no single point of failure).

## Command Line Arguments

| Flag | Description |
|---|---|
| `--install` | Install Python deps AND Tor binary |
| `--download-tor` | Install Tor binary only |
| `--tor-download-url URL` | Explicit Expert-Bundle zip (implies `--download-tor`) |
| `--setup` / `--break` | Write torrc + (re)start Tor |
| `--update` | Update Python deps + Tor to latest |
| `--start` / `--stop` | Start / stop Tor |
| `--doctor` / `--status` | Diagnostics |
| `--single` | Rotate once (default) |
| `--continuous` / `--loop` | Rotate forever |
| `-i, --interval SECONDS` | Rotation interval (default 10) |
| `--socks-port PORT` | SOCKS port (default 9050) |
| `--control-port PORT` | Control port (default 9051) |
| `--torrc-path PATH` | Override torrc location |
| `--control-password PW` | Control auth (only if `HashedControlPassword` set) |
| `--timeout SECONDS` | IP-check timeout (default 15) |
| `--version` | Show version |

## File Structure

- `torIPChangerScript.py` — main single-file script (v2.0.0)
- `requirements.txt` — `requests>=2.31`, `stem>=1.8.2`, `PySocks>=1.7.1` (flexible pins avoid env conflicts)
- Tor configs (OS-specific, auto-detected):
  - Linux: `/etc/tor/torrc`
  - macOS: `/opt/homebrew/etc/tor/torrc` (Apple Silicon) or `/usr/local/etc/tor/torrc` (Intel)
  - Windows: `%APPDATA%/tor/torrc`

## Troubleshooting

1. **`ModuleNotFoundError: No module named 'stem'` after install** — `pip` vs `python3` mismatch (e.g. pip→3.11, python3→3.14). Fix: always use `python3 -m pip install -r requirements.txt` (same interpreter you run with).
2. **PEP 668 `externally-managed-environment`** (Homebrew/Debian) — retry with `--break-system-packages`, or use a venv.
3. **Port closed / controller unreachable** — run `python3 torIPChangerScript.py --doctor`, then `--setup --start`. First bootstrap can take 30–60s; wait before retrying.
4. **IP unchanged after rotation** — normal on small guard sets / fast NEWNYM (Tor rate-limits ~10s). Wait 10s and retry.
5. **Custom `--torrc-path` ignored by services** — systemd/brew always use the default torrc. Apply custom files with a direct spawn: `tor -f /path/to/torrc`.

## Security Considerations

- **Not a VPN**: only apps pointed at `127.0.0.1:9050` use Tor; there is no system-wide route or kill-switch. The exit node sees plaintext — still use HTTPS.
- `CookieAuthentication 0` lets any local user drive the ControlPort (convenient, not hardened). Prefer Tor Browser / Tails / Whonix for strong anonymity.
- Modifies system Tor config; use with care on production hosts.
- For bug bounty: only test in-scope targets, Tor exits are often blocked/WAF-flagged, and rotating to evade bans may breach program rules. Record the exit IP used for reproducibility.
- Users are responsible for complying with local laws and program terms.

## License

Educational and research purposes. Users are responsible for complying with local laws and terms of service.
