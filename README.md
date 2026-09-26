# Tor IP Changer Script v2.2

## Overview

Single-file, cross-platform (**Linux / macOS / Windows**) Python utility to automate IP rotation through the Tor network. Single-use and continuous rotation, first-time Tor install/config, browser-wide proxy mode, exit-diversity retries, updates, and diagnostics — all from one script.

## Demo Video

📹 [View Demo Video](https://youtu.be/D3N57GtJG5c)

## Features

- **One script, three OSes**: Linux (apt/dnf/pacman/zypper/apk + systemctl/service), macOS (Homebrew + `brew services`), Windows (winget → choco → scoop, background `tor.exe`)
- **Full lifecycle**: `--install` (Python deps + Tor binary), `--download-tor` (Tor only), `--setup` (torrc + start), `--update` (refresh old deps + Tor), `--doctor` (diagnostics)
- **Browser-wide mode**: `--proxy-on` routes the OS + browsers through Tor, so `whatismyip.com` shows the Tor exit; `--proxy-off` restores direct
- **Diverse exits**: `--unique-prefix 16/24/32` retries rotation until the exit is actually different (default: exact IP must differ)
- **Honest pacing**: Tor ignores `NEWNYM` faster than ~10s — signals are auto-spaced so short intervals can't silently no-op
- **Fast verification**: IP endpoints queried in parallel, first answer wins (~2s typical)
- **Safe torrc merge**: preserves comments/custom lines, removes duplicates, backs up `.bak`
- **Minimalist color**: muted status tags only, auto-plain when piped / `NO_COLOR` / `--no-color`
- **Correct exit codes**: `0` ok / `1` failure / `2` usage error (CI-friendly)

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

> No arguments? The script prints `--help` and exits — nothing runs by surprise.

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
python3 torIPChangerScript.py --single                                     # rotate once
python3 torIPChangerScript.py --single --unique-prefix 16 --unique-retries 5  # very different exit
python3 torIPChangerScript.py --continuous -i 15                           # rotate ~every 15s
python3 torIPChangerScript.py --check-ip                                   # show current Tor exit only
python3 torIPChangerScript.py --doctor                                     # diagnose OS / tor / torrc / ports / IPs
```

> Intervals below ~10s are auto-paced to ~10s (Tor-side limit). Use `-i 12` or higher for one clean signal per cycle.

### Browser-wide Tor (whatismyip.com changes)

```bash
python3 torIPChangerScript.py --proxy-on              # route OS + browsers via Tor SOCKS
python3 torIPChangerScript.py --continuous -i 15      # second terminal: rotate while browsing
python3 torIPChangerScript.py --proxy-off             # back to direct
python3 torIPChangerScript.py --proxy-status          # check browser routing
```

> Open whatismyip.com in a **fresh tab/incognito window per check** — plain refresh reuses the tab's keep-alive connection and keeps showing the old IP. Tor only rotates *new* connections.

### Maintenance

```bash
python3 torIPChangerScript.py --download-tor                            # Tor binary only
python3 torIPChangerScript.py --download-tor --tor-download-url <zip>   # explicit Expert Bundle zip
python3 torIPChangerScript.py --update                                  # pip --upgrade + Tor upgrade
python3 torIPChangerScript.py --start / --stop                          # start / stop Tor
```

Legacy aliases still work: `--break` = `--setup`, `--loop` = `--continuous`.

## How It Works

1. **Install**: Python deps (`stem`, `requests`, `PySocks`) via pip; Tor binary via apt/dnf/pacman (Linux), `brew install tor` (macOS), winget/choco/scoop (Windows).
2. **Configure**: merges into torrc — `SocksPort 9050`, `ControlPort 9051`, `CookieAuthentication 0` — with backup + duplicate cleanup.
3. **Start**: `systemctl`/`service`/direct (Linux), `brew services` (macOS), background `tor.exe -f torrc` (Windows). Waits for SOCKS port.
4. **Rotate**: paced `NEWNYM` signal via stem controller, 5s circuit rebuild, retries until the exit subnet is new (`--unique-prefix`), before/after comparison.
5. **Verify**: exit IP via SOCKS5h through 4 endpoints in parallel (httpbin, ipify, icanhazip, ifconfig.me).
6. **Browse**: `--proxy-on` flips the OS SOCKS proxy (macOS `networksetup`, GNOME `gsettings`, Windows registry) so browsers follow Tor.

## Command Line Arguments

| Flag | Description |
|---|---|
| `--install` | Install Python deps AND Tor binary |
| `--download-tor` | Install Tor binary only |
| `--tor-download-url URL` | Explicit Expert-Bundle zip (implies `--download-tor`) |
| `--setup` / `--break` | Write torrc + (re)start Tor |
| `--update` | Update Python deps + Tor to latest |
| `--start` / `--stop` | Start / stop Tor |
| `--doctor` / `--status` | Diagnostics (incl. system-proxy state) |
| `--proxy-on` / `--proxy-off` | Route browsers through Tor / restore direct |
| `--proxy-status` | Show whether browsers route through Tor |
| `--proxy-service NAME` | macOS service to proxy (default: all enabled) |
| `--single` | Rotate once |
| `--continuous` / `--loop` | Rotate forever |
| `-i, --interval SECONDS` | Rotation interval (default 10, effective floor ~10) |
| `--unique-prefix BITS` | Exit must differ at `32` (IP) / `24` / `16` / `8` (default 32) |
| `--unique-retries N` | Extra rotations on subnet repeat, 0–10 (default 2) |
| `--socks-port PORT` | SOCKS port (default 9050) |
| `--control-port PORT` | Control port (default 9051) |
| `--torrc-path PATH` | Override torrc location |
| `--control-password PW` | Control auth (only if `HashedControlPassword` set) |
| `--timeout SECONDS` | IP-check timeout (default 15) |
| `--no-color` | Disable colored output |
| `--version` | Show version |

## File Structure

- `torIPChangerScript.py` — main single-file script (v2.2.0)
- `requirements.txt` — `requests>=2.31`, `stem>=1.8.2`, `PySocks>=1.7.1` (flexible pins avoid env conflicts)
- Tor configs (OS-specific, auto-detected):
  - Linux: `/etc/tor/torrc`
  - macOS: `/opt/homebrew/etc/tor/torrc` (Apple Silicon) or `/usr/local/etc/tor/torrc` (Intel)
  - Windows: `%APPDATA%/tor/torrc`

## Troubleshooting

1. **`ModuleNotFoundError: No module named 'stem'` after install** — `pip` vs `python3` mismatch. Always use `python3 -m pip install -r requirements.txt` (same interpreter you run with).
2. **PEP 668 `externally-managed-environment`** (Homebrew/Debian) — retry with `--break-system-packages`, or use a venv.
3. **Port closed / controller unreachable** — run `--doctor`, then `--setup --start`. First bootstrap can take 30–60s.
4. **Same IP after rotation** — with `--unique-prefix 32` (default) the script retries automatically; with strict prefixes it warns if Tor keeps dealing the same operator (exit bandwidth is concentrated — Tor picks big exits often).
5. **Browser shows old IP** — open a **fresh tab**, don't refresh. Refresh reuses the keep-alive connection on the old circuit.
6. **Custom `--torrc-path` ignored by services** — systemd/brew always use the default torrc. Apply custom files with `tor -f /path/to/torrc`.

## Security Considerations

- **Not a VPN**: without `--proxy-on`, only apps pointed at `127.0.0.1:9050` use Tor; there is no system-wide route or kill-switch. The exit node sees plaintext — still use HTTPS.
- **WebRTC leaks**: Chrome/Safari can expose your real IP via STUN even behind SOCKS — disable WebRTC or use Tor Browser for strong anonymity.
- `CookieAuthentication 0` lets any local user drive the ControlPort (convenient, not hardened).
- Aggressive rotation is fingerprintable; Tor pins guards deliberately for anonymity.
- For bug bounty: only test in-scope targets, Tor exits are often blocked/WAF-flagged, and rotating to evade bans may breach program rules. Record the exit IP used for reproducibility.
- Users are responsible for complying with local laws and program terms.

## License

Educational and research purposes. Users are responsible for complying with local laws and terms of service.
