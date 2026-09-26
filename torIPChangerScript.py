#!/usr/bin/env python3
"""
Tor IP Changer Script — cross-platform (Linux / macOS / Windows), single file.

What it does:
  - Installs Python deps (stem, requests + SOCKS) via --install / --update
  - Installs / downloads the Tor binary via OS package manager via --install / --download-tor
  - Configures torrc (SocksPort / ControlPort / CookieAuthentication) via --setup
  - Starts / restarts Tor via --setup / --start / --stop
  - Rotates identity (NEWNYM) once (--single, default) or continuously (--continuous)
  - Diagnoses everything via --doctor

OS support:
  Linux   : apt / dnf / yum / pacman / zypper / apk + systemctl/service, torrc /etc/tor/torrc
  macOS   : Homebrew (brew install tor, brew services), torrc /opt/homebrew/etc/tor/torrc
            or /usr/local/etc/tor/torrc (Intel)
  Windows : winget (TorProject.Tor) -> choco (tor) -> scoop (tor) fallback to manual
            Expert Bundle (https://www.torproject.org/download/tor/),
            torrc %APPDATA%/tor/torrc, tor run as background process (no systemd)

Legacy flags kept for backward compatibility:
  --break == --setup, --loop == --continuous

Exit codes: 0 ok, 1 runtime failure, 2 usage/validation error (argparse compatible).

Examples:
  python3 torIPChangerScript.py --install --setup
  sudo python3 torIPChangerScript.py --install --setup --single   # Linux (apt + /etc/tor/torrc)
  python3 torIPChangerScript.py --install --setup --single        # macOS (brew, no sudo)
  python torIPChangerScript.py --install --setup --single         # Windows (Admin for winget/choco)
  python3 torIPChangerScript.py --download-tor
  python3 torIPChangerScript.py --update
  python3 torIPChangerScript.py --single
  python3 torIPChangerScript.py --continuous -i 5
  python3 torIPChangerScript.py --check-ip
  python3 torIPChangerScript.py --doctor
"""

import argparse
import ctypes
import os
import platform
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import List, Optional, Tuple

try:
    import requests
    from stem import Signal
    from stem.control import Controller
    _DEPS_OK = True
    _DEPS_ERROR = ""
except Exception as e:  # stem/requests missing -> still allow --install/--doctor to run
    requests = None  # type: ignore
    Signal = None  # type: ignore
    Controller = None  # type: ignore
    _DEPS_OK = False
    _DEPS_ERROR = str(e)

SCRIPT_VERSION = "2.2.0"
SCRIPT_DIR = Path(__file__).resolve().parent
REQUIREMENTS_FILE = SCRIPT_DIR / "requirements.txt"
FALLBACK_PY_DEPS = ["requests[socks]", "stem", "PySocks"]

DEFAULT_SOCKS_PORT = 9050
DEFAULT_CONTROL_PORT = 9051
DEFAULT_IP_TIMEOUT = 15
DEFAULT_PORT_WAIT = 30
NEWNYM_WAIT = 5  # circuit rebuild pause after each signal
NEWNYM_MIN_INTERVAL = 10  # Tor ignores NEWNYM faster than ~10s; enforced between signals
MAX_CONSECUTIVE_FAILURES = 5
DEFAULT_UNIQUE_PREFIX = 32  # exact-IP must differ; use 24/16 for "very different" exits
DEFAULT_UNIQUE_RETRIES = 2
RECENT_SUBNET_MEMORY = 5  # continuous mode avoids subnets seen in last N rotations
MAX_ZIP_BYTES = 100 * 1024 * 1024  # 100 MB sanity cap for --tor-download-url bundles

EXIT_OK = 0
EXIT_ERR = 1
EXIT_USAGE = 2

_should_stop = False  # set by SIGTERM/SIGINT handler for continuous mode
_last_newnym_ts = 0.0  # pacing guard: Tor drops NEWNYM sent faster than ~10s apart

# ---------------------------------------------------------------------------
# Minimalist color: muted status tags only, never the message body.
# Auto-disabled when piped (non-TTY), on dumb terminals, with NO_COLOR set,
# or via --no-color. Keeps logs clean while looking good interactively.
# ---------------------------------------------------------------------------
import builtins as _builtins

_USE_COLOR = (
    sys.stdout.isatty()
    and os.environ.get("NO_COLOR") is None
    and os.environ.get("TERM") != "dumb"
    and "--no-color" not in sys.argv
)

_TAG_COLORS = {"[+]": "32", "[-]": "31", "[!]": "33", "[*]": "2"}  # green/red/yellow/dim


def _paint_first_arg(arg):
    if not _USE_COLOR or not isinstance(arg, str) or not arg:
        return arg
    for tag, code in _TAG_COLORS.items():
        if arg.startswith(tag):
            return "\033[%sm%s\033[0m%s" % (code, tag, arg[len(tag):])
    if arg.startswith("Tor IP Changer Script"):
        return "\033[1m%s\033[0m" % arg  # bold title only
    if arg[:8] == "=" * 8 or arg.startswith("---"):
        return "\033[2m%s\033[0m" % arg  # dim rules/cycle headers
    return arg


_print_orig = _builtins.print


def print(*args, **kwargs):  # noqa: A001 — intentional local shadow, this module only
    if args:
        args = (_paint_first_arg(args[0]),) + tuple(args[1:])
    _print_orig(*args, **kwargs)


def _handle_stop_signal(signum, frame):
    global _should_stop
    _should_stop = True


try:
    signal.signal(signal.SIGTERM, _handle_stop_signal)
except Exception:
    pass  # Windows / restricted envs may not support SIGTERM hook

# ---------------------------------------------------------------------------
# OS helpers
# ---------------------------------------------------------------------------

def get_os() -> str:
    """Return 'linux', 'macos', 'windows', or lowercase platform.system() fallback."""
    s = platform.system().lower()
    if s == "darwin":
        return "macos"
    return s  # linux / windows / ...


def is_admin() -> bool:
    """True if running as root (unix) or elevated admin (windows)."""
    try:
        if os.name == "nt":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception:
        return False


def run_cmd(cmd, check=False, capture=False, shell=False,
            timeout: Optional[int] = None, input_text: Optional[str] = None):
    """Run a command with optional timeout/stdin. Returns CompletedProcess or None.

    Never raises on missing binary (returns None + message). Timeout returns None.
    """
    if not cmd:
        return None
    try:
        return subprocess.run(
            cmd, check=check, shell=shell,
            capture_output=capture, text=True, timeout=timeout,
            input=input_text,
        )
    except FileNotFoundError as e:
        name = cmd[0] if isinstance(cmd, list) and cmd else cmd
        print("[-] Command not found: %s (%s)" % (name, e))
        return None
    except subprocess.TimeoutExpired:
        name = cmd[0] if isinstance(cmd, list) and cmd else cmd
        print("[-] Command timed out after %ss: %s" % (timeout, name))
        return None
    except Exception as e:
        name = " ".join(cmd) if isinstance(cmd, list) else cmd
        print("[-] Command failed %s: %s" % (name, e))
        return None


def sudo_prefix() -> List[str]:
    """Return ['sudo'] when on unix, not root, and sudo exists. Else []."""
    if os.name != "nt" and not is_admin() and shutil.which("sudo"):
        return ["sudo"]
    return []


def validate_ports(socks_port: int, control_port: int) -> Tuple[bool, str]:
    """Validate port numbers. Returns (ok, message)."""
    for name, p in (("socks-port", socks_port), ("control-port", control_port)):
        if not isinstance(p, int) or isinstance(p, bool):
            return False, "%s must be an integer, got %r" % (name, p)
        if p < 1 or p > 65535:
            return False, "%s must be 1-65535, got %d" % (name, p)
        if p < 1024:
            print("[!] Warning: %s=%d is privileged (<1024), may need root/admin." % (name, p))
    if socks_port == control_port:
        return False, "socks-port (%d) and control-port (%d) must differ" % (socks_port, control_port)
    return True, ""


def validate_interval(interval: int) -> Tuple[bool, str]:
    if not isinstance(interval, int) or isinstance(interval, bool):
        return False, "interval must be an integer seconds, got %r" % (interval,)
    if interval < 1:
        return False, "interval must be >= 1 second, got %d" % interval
    if interval < 10:
        print("[!] Note: Tor rate-limits NEWNYM (~10s). Intervals <10s may reuse circuits.")
    if interval > 86400:
        return False, "interval unreasonably large (>24h): %d" % interval
    return True, ""


# ---------------------------------------------------------------------------
# Tor discovery
# ---------------------------------------------------------------------------

def find_tor_binary() -> Optional[Path]:
    """Locate tor / tor.exe in PATH + well-known per-OS locations."""
    for name in ("tor", "tor.exe"):
        try:
            p = shutil.which(name)
        except Exception:
            p = None
        if p:
            cand = Path(p)
            try:
                if cand.is_file() and os.access(str(cand), os.X_OK):
                    return cand
                if cand.is_file():
                    return cand  # found but maybe not executable (checked later)
            except Exception:
                return cand

    candidates: List[Path] = []
    os_name = get_os()
    if os_name == "linux":
        candidates += [Path("/usr/bin/tor"), Path("/usr/local/bin/tor"),
                       Path("/snap/bin/tor")]
    elif os_name == "macos":
        candidates += [Path("/opt/homebrew/bin/tor"),
                       Path("/usr/local/bin/tor"),
                       Path("/opt/homebrew/opt/tor/bin/tor")]
    elif os_name == "windows":
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        appdata = os.environ.get("APPDATA", "")
        local = os.environ.get("LOCALAPPDATA", "")
        raw = [
            Path(pf) / "Tor" / "tor.exe",
            Path(pf) / "Tor Browser" / "Browser" / "TorBrowser" / "Tor" / "tor.exe",
            Path(pf86) / "Tor Browser" / "Browser" / "TorBrowser" / "Tor" / "tor.exe",
            Path(local) / "Tor" / "tor.exe" if local else None,
            Path(local) / "tor-bundle" / "tor" / "tor.exe" if local else None,
            Path(appdata) / "tor" / "tor.exe" if appdata else None,
            SCRIPT_DIR / "tor-bundle" / "tor" / "tor.exe",
            SCRIPT_DIR / "tor-win" / "tor" / "tor.exe",
        ]
        candidates += [c for c in raw if c is not None]
    for c in candidates:
        try:
            if c.is_file():
                return c
        except Exception:
            continue
    return None


def get_tor_version(tor_bin: Optional[Path] = None) -> str:
    tor_bin = tor_bin or find_tor_binary()
    if not tor_bin:
        return "not-installed"
    try:
        if not tor_bin.is_file():
            return "not-installed"
    except Exception:
        return "unknown"
    r = run_cmd([str(tor_bin), "--version"], capture=True, timeout=15)
    if r is not None and getattr(r, "returncode", 1) == 0 and getattr(r, "stdout", ""):
        try:
            line = r.stdout.strip().splitlines()[0]
            return line if line else "unknown"
        except Exception:
            return "unknown"
    return "unknown (tor --version failed)"


def default_torrc_path() -> Path:
    os_name = get_os()
    if os_name == "linux":
        return Path("/etc/tor/torrc")
    if os_name == "macos":
        for p in (Path("/opt/homebrew/etc/tor/torrc"),
                  Path("/usr/local/etc/tor/torrc")):
            try:
                if p.parent.is_dir():
                    return p
            except Exception:
                continue
        return Path("/opt/homebrew/etc/tor/torrc")
    if os_name == "windows":
        appdata = os.environ.get("APPDATA")
        if appdata:
            return Path(appdata) / "tor" / "torrc"
        return SCRIPT_DIR / "torrc"
    return Path("/etc/tor/torrc")


def existing_torrc_path(override: Optional[str] = None) -> Optional[Path]:
    """Return override if given, else first existing candidate, else None."""
    if override:
        try:
            return Path(override).expanduser()
        except Exception:
            return None
    os_name = get_os()
    cands: List[Path] = []
    if os_name == "linux":
        cands = [Path("/etc/tor/torrc")]
    elif os_name == "macos":
        cands = [Path("/opt/homebrew/etc/tor/torrc"),
                 Path("/usr/local/etc/tor/torrc")]
    elif os_name == "windows":
        appdata = os.environ.get("APPDATA", "")
        cands = [
            Path(appdata) / "tor" / "torrc" if appdata else SCRIPT_DIR / "torrc",
            SCRIPT_DIR / "torrc",
        ]
    else:
        cands = [Path("/etc/tor/torrc")]
    for c in cands:
        try:
            if c.is_file():
                return c
        except Exception:
            continue
    return None


def resolve_torrc_path(override: Optional[str] = None) -> Path:
    try:
        existing = existing_torrc_path(override)
        if existing is not None and existing.is_file():
            return existing
    except Exception:
        pass
    if override:
        try:
            return Path(override).expanduser()
        except Exception:
            pass
    return default_torrc_path()


# ---------------------------------------------------------------------------
# Ports / controller / IP
# ---------------------------------------------------------------------------

def is_port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    try:
        if not isinstance(port, int) or isinstance(port, bool) or port < 1 or port > 65535:
            return False
    except Exception:
        return False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            return s.connect_ex((host, port)) == 0
    except (OverflowError, ValueError, OSError):
        return False
    except Exception:
        return False


def wait_for_port(port: int, timeout: int = DEFAULT_PORT_WAIT) -> bool:
    try:
        timeout = max(1, int(timeout))
    except Exception:
        timeout = DEFAULT_PORT_WAIT
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _should_stop:
            break
        if is_port_in_use(port):
            return True
        time.sleep(1)
    return is_port_in_use(port)


def connect_to_tor(control_port: int = DEFAULT_CONTROL_PORT,
                   password: Optional[str] = None, retries: int = 3):
    """Connect to Tor controller with retries. Returns controller or None.

    Distinguishes fast-fail (port closed => Tor not running) from auth errors.
    """
    print("[*] Connecting to Tor controller...")
    if not _DEPS_OK:
        print("[-] Python deps missing (%s). Run: %s -m pip install -r requirements.txt"
              % (_DEPS_ERROR, sys.executable))
        return None
    try:
        retries = max(1, int(retries))
    except Exception:
        retries = 3
    if not is_port_in_use(control_port):
        print("[-] Control port %d is CLOSED — Tor is not running or ControlPort not set." % control_port)
        print("    Hint: run --setup --start, then --doctor. Check torrc ControlPort.")
        return None
    last_err = ""
    for attempt in range(1, retries + 1):
        try:
            controller = Controller.from_port(port=control_port)
            try:
                if password:
                    controller.authenticate(password=password)
                else:
                    controller.authenticate()
            except Exception:
                try:
                    controller.close()
                except Exception:
                    pass
                raise
            print("[+] Connected to Tor controller.")
            return controller
        except Exception as e:
            last_err = str(e)
            msg = last_err.lower()
            if "auth" in msg or "password" in msg or "cookie" in msg:
                print("[-] Controller authentication failed: %s" % last_err)
                print("    torrc must contain 'CookieAuthentication 0' (run --setup),")
                print("    or pass --control-password <pw> if HashedControlPassword is set.")
                return None
            if attempt < retries:
                print("[!] Attempt %d/%d failed (%s), retrying in 2s..." % (attempt, retries, last_err))
                time.sleep(2)
    print("[-] Could not connect to Tor controller on port %d after %d tries: %s"
          % (control_port, retries, last_err))
    print("    Hint: run --setup (and --start), check torrc ControlPort + CookieAuthentication 0")
    return None


def newnym_wait_remaining(now: Optional[float] = None) -> float:
    """Seconds to wait before the next NEWNYM is honored (0 = go ahead). Pure/testable."""
    try:
        t = float(now) if now is not None else time.time()
        return max(0.0, NEWNYM_MIN_INTERVAL - (t - float(_last_newnym_ts)))
    except Exception:
        return 0.0


def renew_identity(controller, wait: int = NEWNYM_WAIT) -> bool:
    global _last_newnym_ts
    if controller is None:
        print("[-] No Tor controller connected.")
        return False
    try:
        wait = max(1, int(wait))
    except Exception:
        wait = NEWNYM_WAIT
    try:
        gap = newnym_wait_remaining()
        if gap > 0:
            # Your `-i 2` log showed repeats for exactly this reason: Tor silently
            # drops signals sent <~10s apart, so the circuit (and IP) never changes.
            print("[*] Tor honors NEWNYM only every ~%ds; pacing %.0fs..." % (NEWNYM_MIN_INTERVAL, gap))
            deadline = time.time() + gap
            while time.time() < deadline:
                if _should_stop:
                    print("[!] Interrupted while pacing.")
                    return False
                time.sleep(min(1.0, deadline - time.time()))
        print("[*] Requesting new Tor circuit...")
        controller.signal(Signal.NEWNYM)
        _last_newnym_ts = time.time()
        time.sleep(wait)
        print("[+] New identity acquired.")
        return True
    except Exception as e:
        msg = str(e).lower()
        if "rate" in msg or "limited" in msg or "wait" in msg or "newnym" in msg:
            _last_newnym_ts = time.time()  # back off: don't hammer a throttled Tor
            print("[-] Tor rate-limited NEWNYM (too fast). Wait ~10s between rotations: %s" % e)
        else:
            print("[-] Error renewing identity: %s" % e)
        return False


_IP_ENDPOINTS_JSON = (
    "https://httpbin.org/ip",          # {"origin": "1.2.3.4"}
    "https://api.ipify.org?format=json",  # {"ip": "1.2.3.4"}
)
_IP_ENDPOINTS_TEXT = (
    "https://icanhazip.com",           # "1.2.3.4\n"
    "https://ifconfig.me/ip",
)


def _parse_ip_payload(text: str) -> str:
    """Extract first IP from JSON or plain-text payload. Returns '' if none."""
    import json as _json
    import re as _re
    text = (text or "").strip()
    if not text:
        return ""
    if text.startswith("{"):
        try:
            data = _json.loads(text)
            for key in ("origin", "ip"):
                val = data.get(key)
                if val:
                    # httpbin may return "a, b" — first is exit IP
                    return str(val).split(",")[0].strip()
        except Exception:
            pass
    m = _re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9a-fA-F:]{2,39})\b", text)
    return m.group(0) if m else ""


def _fetch_ip_endpoint(url: str, socks_port: int, timeout: int) -> str:
    """Fetch one IP endpoint via Tor (own session per thread). Returns IP or raises."""
    s = requests.session()
    proxy = "socks5h://127.0.0.1:%d" % socks_port  # socks5h = remote DNS, no leak
    s.proxies = {"http": proxy, "https": proxy}
    s.trust_env = False  # ignore HTTP(S)_PROXY env that would bypass Tor
    try:
        r = s.get(url, timeout=timeout)
        if getattr(r, "status_code", 500) != 200:
            raise ValueError("HTTP %s" % getattr(r, "status_code", "?"))
        ip = _parse_ip_payload(getattr(r, "text", ""))
        if not ip:
            raise ValueError("unparseable response")
        return ip
    finally:
        try:
            s.close()
        except Exception:
            pass


def get_ip(socks_port: int = DEFAULT_SOCKS_PORT, timeout: int = DEFAULT_IP_TIMEOUT) -> str:
    """Tor exit IP via SOCKS proxy — endpoints queried IN PARALLEL, first valid IP wins.

    Old sequential code waited timeout-per-endpoint (up to 4x). Parallel worst
    case is ~1x timeout, which is what made each cycle feel 'super slow'.
    """
    if not _DEPS_OK:
        return "Error: Python deps missing (%s)" % _DEPS_ERROR
    try:
        timeout = max(3, int(timeout))
    except Exception:
        timeout = DEFAULT_IP_TIMEOUT
    if not is_port_in_use(socks_port):
        return ("Error fetching IP: SOCKS port %d is CLOSED "
                "(Tor not running — run --setup --start)" % socks_port)
    urls = _IP_ENDPOINTS_JSON + _IP_ENDPOINTS_TEXT
    from concurrent.futures import ThreadPoolExecutor, as_completed  # stdlib since 3.2
    errors: List[str] = []
    try:
        with ThreadPoolExecutor(max_workers=min(4, len(urls))) as ex:
            futs = {ex.submit(_fetch_ip_endpoint, u, socks_port, timeout): u for u in urls}
            for fut in as_completed(futs, timeout=timeout + 5):
                try:
                    return fut.result()
                except Exception as e:
                    errors.append("%s: %s" % (futs[fut], e))
        # All futures done, none yielded an IP (or overall deadline hit with stragglers)
        for fut, u in futs.items():
            if not fut.done() and len(errors) < 4:
                errors.append("%s: timed out" % u)
        return "Error fetching IP via Tor (SOCKS %d): %s" % (socks_port, "; ".join(errors[:3]) or "no endpoint answered")
    except Exception as e:
        if errors:
            return "Error fetching IP via Tor (SOCKS %d): %s" % (socks_port, "; ".join(errors[:3]))
        return "Error fetching IP: %s" % e


def ip_subnet_key(ip: str, prefix: int) -> str:
    """Subnet bucket for uniqueness checks: /8, /16, /24 (IPv4 octets) or /32 exact.

    IPv6: compare leading groups (8→1, 16→2, 24→3 groups, 32→full). Garbage → itself.
    """
    ip = (ip or "").strip()
    try:
        prefix = int(prefix)
    except Exception:
        prefix = 32
    if prefix not in (8, 16, 24, 32):
        prefix = 32
    if prefix == 32 or not ip or ip.startswith("Error"):
        return ip
    if "." in ip:  # IPv4
        parts = ip.split(".")
        n = {8: 1, 16: 2, 24: 3}[prefix]
        return ".".join(parts[:n]) if len(parts) >= n else ip
    if ":" in ip:  # IPv6
        groups = [g for g in ip.split(":") if g]
        n = {8: 1, 16: 2, 24: 3}[prefix]
        return ":".join(groups[:n]) if len(groups) >= n else ip
    return ip


def validate_unique_flags(prefix: int, retries: int) -> Tuple[bool, str]:
    if prefix not in (8, 16, 24, 32):
        return False, "--unique-prefix must be one of 8, 16, 24, 32 (got %r)" % (prefix,)
    try:
        retries = int(retries)
    except Exception:
        return False, "--unique-retries must be an integer (got %r)" % (retries,)
    if retries < 0 or retries > 10:
        return False, "--unique-retries must be 0-10 (got %d)" % retries
    return True, ""


def rotate_until_unique(controller, socks_port: int, timeout: int,
                        avoid_subnets: List[str], prefix: int,
                        max_retries: int) -> Tuple[bool, str, bool]:
    """Rotate (paced) until the exit's subnet is new. Returns (readable, ip, unique).

    readable=False → Tor/IP broken (caller counts a failure). readable=True but
    unique=False → Tor works, but even after max_retries the exit shares a
    subnet with recent ones (exit bandwidth is concentrated in a few big
    operators like 185.220.x.x — Tor picks them often, we can't force the pick).
    """
    if not renew_identity(controller):
        return False, "renewal failed", False
    ip = get_ip(socks_port, timeout=timeout)
    if ip.startswith("Error"):
        return False, ip, False
    if prefix == 32:
        want = "a different IP"
    else:
        want = "an exit outside /%d of recent ones" % prefix
    if ip_subnet_key(ip, prefix) not in avoid_subnets:
        return True, ip, True
    for attempt in range(1, max_retries + 1):
        print("[!] Exit %s shares /%d with a recent one — retrying for %s (%d/%d)..."
              % (ip, prefix, want, attempt, max_retries))
        if not renew_identity(controller):
            return False, "renewal failed", False
        ip = get_ip(socks_port, timeout=timeout)
        if ip.startswith("Error"):
            return False, ip, False
        if ip_subnet_key(ip, prefix) not in avoid_subnets:
            return True, ip, True
    print("[!] Still same /%d after %d retr%s — Tor keeps picking that operator's exits"
          " (bandwidth-weighted). Accepting %s." % (prefix, max_retries, "y" if max_retries == 1 else "ies", ip))
    return True, ip, False


def get_direct_ip(timeout: int = 10) -> str:
    """Direct (non-Tor) IP, for --doctor comparison. Never uses proxy env."""
    if not _DEPS_OK:
        return "Error: Python deps missing (%s)" % _DEPS_ERROR
    try:
        timeout = max(3, int(timeout))
    except Exception:
        timeout = 10
    try:
        s = requests.Session()
        s.trust_env = False
        r = s.get("https://api.ipify.org?format=json", timeout=timeout)
        if r.status_code == 200:
            return r.json().get("ip", "?")
        return "Error: HTTP %s" % r.status_code
    except Exception as e:
        return "Error fetching direct IP: %s" % e


def single_ip_change(socks_port: int, control_port: int,
                     password: Optional[str] = None, timeout: int = DEFAULT_IP_TIMEOUT,
                     unique_prefix: int = DEFAULT_UNIQUE_PREFIX,
                     unique_retries: int = DEFAULT_UNIQUE_RETRIES) -> bool:
    """Rotate once. Returns True on success (exit 0), False otherwise."""
    print("[*] Single IP change mode (unique-prefix=/%d, retries=%d)"
          % (unique_prefix, unique_retries))
    controller = None
    try:
        controller = connect_to_tor(control_port, password=password)
        if not controller:
            print("[!] Tor controller unavailable. Exiting.")
            print("[!] Try: python3 torIPChangerScript.py --setup --start")
            print("[!] Diagnose with: python3 torIPChangerScript.py --doctor")
            return False
        before = get_ip(socks_port, timeout=timeout)
        print("[+] Current IP: %s" % before)
        if before.startswith("Error"):
            print("[!] Cannot read current Tor IP — aborting rotation. Run --doctor.")
            return False
        avoid = [ip_subnet_key(before, unique_prefix)]
        readable, after, unique = rotate_until_unique(
            controller, socks_port, timeout, avoid, unique_prefix, unique_retries)
        if not readable:
            print("[-] Failed to change IP: %s" % after)
            return False
        print("[+] New IP: %s%s" % (after, "" if unique else "  (same subnet as before — see above)"))
        print("    (Browser still on the old IP? Open a FRESH tab — refresh reuses the old connection.)")
        return True
    except KeyboardInterrupt:
        print("\n[!] Interrupted.")
        return False
    except Exception as e:
        print("[-] Error: %s" % e)
        return False
    finally:
        if controller:
            try:
                controller.close()
            except Exception:
                pass


def continuous_ip_change(interval: int = 10, socks_port: int = DEFAULT_SOCKS_PORT,
                         control_port: int = DEFAULT_CONTROL_PORT,
                         password: Optional[str] = None,
                         timeout: int = DEFAULT_IP_TIMEOUT,
                         unique_prefix: int = DEFAULT_UNIQUE_PREFIX,
                         unique_retries: int = DEFAULT_UNIQUE_RETRIES) -> bool:
    """Rotate forever. Returns True on clean Ctrl+C stop, False on fatal error."""
    global _should_stop
    _should_stop = False
    ok, msg = validate_interval(interval)
    if not ok:
        print("[-] Error: %s" % msg)
        return False
    controller = None
    cycle_count = 0
    failures = 0
    recent_subnets: List[str] = []
    try:
        controller = connect_to_tor(control_port, password=password)
        if not controller:
            print("[!] Tor controller unavailable. Exiting.")
            return False
        print("[+] Starting continuous IP rotation every %d seconds" % interval)
        first = get_ip(socks_port, timeout=timeout)
        print("[+] Initial IP: %s" % first)
        if first.startswith("Error"):
            print("[!] Cannot read Tor IP — aborting. Run --doctor.")
            return False
        recent_subnets.append(ip_subnet_key(first, unique_prefix))
        print("[+] BROWSER NOTE: Tor only rotates NEW connections. A refresh in the SAME")
        print("    tab reuses its keep-alive connection and shows the OLD IP.")
        print("    To see each new IP on whatismyip.com, open a FRESH tab/incognito window per check.")
        if interval < NEWNYM_MIN_INTERVAL:
            print("[!] Your interval (%ds) is below Tor's ~%ds NEWNYM limit — each cycle will"
                  % (interval, NEWNYM_MIN_INTERVAL))
            print("    pace itself to ~%ds. Use -i %d+ for one-signal-per-cycle."
                  % (NEWNYM_MIN_INTERVAL, NEWNYM_MIN_INTERVAL))
        print("[+] Uniqueness: each exit must differ at /%d from the last %d (retries=%d)."
              % (unique_prefix, RECENT_SUBNET_MEMORY, unique_retries))
        print("[+] Press Ctrl+C to stop\n")
        while not _should_stop:
            cycle_count += 1
            print("\n--- Cycle %d ---" % cycle_count)
            readable, new_ip, unique = rotate_until_unique(
                controller, socks_port, timeout, recent_subnets,
                unique_prefix, unique_retries)
            if readable:
                print("[+] New IP: %s%s  (fresh tab to see it in browser, not refresh)"
                      % (new_ip, "" if unique else " [same subnet — Tor favored that operator]"))
                failures = 0
                recent_subnets.append(ip_subnet_key(new_ip, unique_prefix))
                del recent_subnets[:-RECENT_SUBNET_MEMORY]
            else:
                failures += 1
                print("[-] Failed to renew identity: %s (%d/%d)"
                      % (new_ip, failures, MAX_CONSECUTIVE_FAILURES))
            if failures >= MAX_CONSECUTIVE_FAILURES:
                print("[-] %d consecutive failures — Tor may be down. Stopping. Run --doctor."
                      % MAX_CONSECUTIVE_FAILURES)
                return False
            print("[*] Waiting %d seconds before next change..." % interval)
            # Interruptible sleep (Ctrl+C / SIGTERM responsive)
            for _ in range(interval):
                if _should_stop:
                    break
                time.sleep(1)
        print("\n[!] Stopping IP rotation...")
        return True
    except KeyboardInterrupt:
        print("\n[!] Stopping IP rotation...")
        return True
    except Exception as e:
        print("[-] Unexpected error: %s" % e)
        return False
    finally:
        if controller:
            try:
                controller.close()
            except Exception:
                pass
        print("[+] Controller connection closed")


# ---------------------------------------------------------------------------
# Python dependencies (pip)
# ---------------------------------------------------------------------------

def pip_install(args_list: List[str]) -> bool:
    """Run `python -m pip install ...`, retrying with --break-system-packages only on PEP 668."""
    cmd = [sys.executable, "-m", "pip", "install"] + list(args_list)
    print("[*] Running: %s" % " ".join(cmd))
    r = run_cmd(cmd, capture=True, timeout=300)
    if r is not None:
        out = (getattr(r, "stdout", "") or "") + (getattr(r, "stderr", "") or "")
        if r.returncode == 0:
            if getattr(r, "stdout", ""):
                print(r.stdout[-2000:] if len(r.stdout) > 2000 else r.stdout)
            return True
        if "externally-managed-environment" not in out.lower():
            print("[-] pip failed (not a PEP 668 issue):")
            print((getattr(r, "stderr", "") or getattr(r, "stdout", "") or "")[-3000:])
            return False
        print("[*] Externally-managed environment detected, retrying with --break-system-packages...")
    else:
        print("[*] pip produced no result, retrying once with --break-system-packages...")
    if "--break-system-packages" in args_list:
        return False
    r2 = run_cmd(cmd + ["--break-system-packages"], timeout=300)
    return r2 is not None and r2.returncode == 0


def install_python_deps(update: bool = False) -> bool:
    """Install (or update with --upgrade) Python deps from requirements.txt."""
    print("[*] Updating Python dependencies..." if update else "[*] Installing Python dependencies...")
    if REQUIREMENTS_FILE.is_file():
        args = ["-r", str(REQUIREMENTS_FILE)] + (["--upgrade"] if update else [])
    else:
        print("[!] %s not found, installing fallback packages: %s"
              % (REQUIREMENTS_FILE.name, FALLBACK_PY_DEPS))
        args = (["--upgrade"] if update else []) + list(FALLBACK_PY_DEPS)
    ok = pip_install(args)
    if ok:
        print("[+] Python dependencies installed successfully")
        print("    (if 'import stem' still fails, restart your terminal — old экспорта env).")
    else:
        print("[-] Failed to install Python dependencies.")
        print("    Try manually: %s -m pip install --break-system-packages -r requirements.txt \"requests[socks]\""
              % sys.executable)
    return ok


# ---------------------------------------------------------------------------
# Tor binary install / download / update
# ---------------------------------------------------------------------------

def linux_pkg_manager() -> Optional[str]:
    for m in ("apt", "dnf", "yum", "pacman", "zypper", "apk"):
        if shutil.which(m):
            return m
    return None


def install_tor_linux(update: bool = False) -> bool:
    mgr = linux_pkg_manager()
    sp = sudo_prefix()
    if not mgr:
        print("[-] No supported Linux package manager found (apt/dnf/yum/pacman/zypper/apk).")
        print("    Install Tor manually: https://support.torproject.org/apt/")
        return False
    if not is_admin() and not shutil.which("sudo"):
        print("[-] Package install needs root, but neither root nor sudo found.")
        print("    Re-run as root or install sudo, or install Tor manually.")
        return False
    print("[*] %s Tor via %s..." % ("Updating" if update else "Installing", mgr))
    env_note = " (needs sudo — you may be prompted)" if sp else ""
    print("[*] Package step%s" % env_note)
    if mgr == "apt":
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        # apt update is required both for install and upgrade paths
        r = run_cmd(sp + ["apt", "update", "-y"], timeout=300)
        if r is None or r.returncode != 0:
            print("[-] 'apt update' failed — check network/sudo. Aborting.")
            return False
        if update:
            r = run_cmd(sp + ["apt", "install", "--only-upgrade", "-y", "tor"], timeout=600)
        else:
            r = run_cmd(sp + ["apt", "install", "-y", "tor"], timeout=600)
        ok = r is not None and r.returncode == 0
        print("[+] Tor %s via apt." % ("updated" if update else "installed") if ok
              else "[-] apt tor step failed.")
        return ok
    if mgr in ("dnf", "yum"):
        cmd = [mgr, "upgrade", "-y", "tor"] if update else [mgr, "install", "-y", "tor"]
        r = run_cmd(sp + cmd, timeout=600)
        ok = r is not None and r.returncode == 0
        print("[+] Tor %s via %s." % ("updated" if update else "installed", mgr) if ok
              else "[-] %s tor step failed." % mgr)
        return ok
    if mgr == "pacman":
        op = ["-Syu", "--noconfirm", "tor"] if update else ["-Sy", "--noconfirm", "tor"]
        r = run_cmd(sp + ["pacman"] + op, timeout=600)
        ok = r is not None and r.returncode == 0
        print("[+] Tor done via pacman." if ok else "[-] pacman tor step failed.")
        return ok
    if mgr == "zypper":
        cmd = ["zypper", "update", "-y", "tor"] if update else ["zypper", "install", "-y", "tor"]
        # zypper needs --non-interactive first
        r = run_cmd(sp + ["zypper", "--non-interactive"] + cmd[1:], timeout=600)
        ok = r is not None and r.returncode == 0
        print("[+] Tor done via zypper." if ok else "[-] zypper tor step failed.")
        return ok
    if mgr == "apk":
        cmd = ["apk", "upgrade", "tor"] if update else ["apk", "add", "tor"]
        r = run_cmd(sp + cmd, timeout=600)
        ok = r is not None and r.returncode == 0
        print("[+] Tor done via apk." if ok else "[-] apk tor step failed.")
        return ok
    return False


def install_tor_macos(update: bool = False) -> bool:
    if not shutil.which("brew"):
        print("[-] Homebrew not found. Install it first: https://brew.sh")
        print('    /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"')
        print("    Then re-run with --install.")
        return False
    if find_tor_binary() and not update:
        print("[+] Tor already installed (brew). Use --update to upgrade.")
        return True
    action = ["upgrade", "tor"] if update else ["install", "tor"]
    print("[*] Running: brew %s" % " ".join(action))
    r = run_cmd(["brew"] + action, timeout=600)
    ok = r is not None and r.returncode == 0
    if update and (r is None or r.returncode != 0):
        # `brew upgrade tor` exits non-zero when already latest; treat as ok if binary exists
        if find_tor_binary():
            print("[+] Tor already at latest version.")
            return True
    if r is None:
        print("[-] brew produced no result.")
        return False
    print("[+] Tor installed via Homebrew." if ok else "[-] brew tor step failed.")
    return ok


def install_tor_windows(update: bool = False) -> bool:
    existing = find_tor_binary()
    if existing and not update:
        print("[+] Tor already found: %s (use --update to upgrade)" % existing)
        return True
    verb = "Upgrading" if update else "Installing"
    print("[*] %s Tor on Windows (winget -> choco -> scoop)..." % verb)
    if not is_admin():
        print("[!] Note: winget/choco usually need an Administrator terminal.")
    # 1) winget (handles version resolution server-side, no hardcoded URL)
    if shutil.which("winget"):
        pkg = "TorProject.Tor"
        cmd = (["winget", "upgrade", "--id", pkg, "-e"] if update
               else ["winget", "install", "--id", pkg, "-e"])
        cmd += ["--accept-source-agreements", "--accept-package-agreements"]
        print("[*] Trying: %s" % " ".join(cmd))
        run_cmd(cmd, timeout=600)
        if find_tor_binary():
            print("[+] Tor installed via winget.")
            return True
        print("[!] winget did not yield a tor binary, trying next method...")
    # 2) chocolatey
    if shutil.which("choco"):
        cmd = ["choco", "upgrade", "tor", "-y"] if update else ["choco", "install", "tor", "-y"]
        print("[*] Trying: %s" % " ".join(cmd))
        run_cmd(cmd, timeout=600)
        if find_tor_binary():
            print("[+] Tor installed via Chocolatey.")
            return True
        print("[!] choco did not yield a tor binary, trying next method...")
    # 3) scoop
    if shutil.which("scoop"):
        cmd = ["scoop", "update", "tor"] if update else ["scoop", "install", "tor"]
        print("[*] Trying: %s" % " ".join(cmd))
        run_cmd(cmd, timeout=600)
        if find_tor_binary():
            print("[+] Tor installed via Scoop.")
            return True
    print("[-] Automatic install did not produce tor.exe.")
    print("    Manual options:")
    print("      1. winget install --id TorProject.Tor -e  (Admin terminal)")
    print("      2. choco install tor -y                   (Admin terminal)")
    print("      3. Download Tor Expert Bundle from https://www.torproject.org/download/tor/")
    print("         extract it, then either add its Tor/ folder to PATH or pass:")
    print("         python torIPChangerScript.py --download-tor --tor-download-url <zip-url>")
    print("      4. Or install Tor Browser (bundles tor.exe).")
    return False


def _safe_extract_zip(zip_path: Path, dest_dir: Path) -> None:
    """Extract zip with ZipSlip protection + size cap."""
    with zipfile.ZipFile(str(zip_path), "r") as z:
        total = 0
        for info in z.infolist():
            total += info.file_size
            if total > MAX_ZIP_BYTES:
                raise ValueError("zip exceeds %d MB cap, aborting" % (MAX_ZIP_BYTES // 1024 // 1024))
            # ZipSlip: reject absolute paths and .. traversal
            target = (dest_dir / info.filename).resolve()
            try:
                target.relative_to(dest_dir.resolve())
            except Exception:
                raise ValueError("unsafe zip entry blocked: %s" % info.filename)
        z.extractall(str(dest_dir))


def download_zip(url: str, dest_dir: Path, timeout: int = 120) -> Path:
    """Download + securely extract a Tor Expert Bundle zip. Returns dest_dir."""
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("URL must start with http:// or https://, got %r" % url)
    dest_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="tor-bundle-", suffix=".zip")
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        print("[*] Downloading %s ..." % url)
        import urllib.request as _url
        req = _url.Request(url, headers={"User-Agent": "Tor-IP-Changer/2.0"})
        with _url.urlopen(req, timeout=timeout) as resp, open(str(tmp), "wb") as out:
            total = 0
            while True:
                chunk = resp.read(1024 * 256)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_ZIP_BYTES:
                    raise ValueError("download exceeds %d MB cap, aborting"
                                     % (MAX_ZIP_BYTES // 1024 // 1024))
                out.write(chunk)
        if total == 0:
            raise ValueError("downloaded 0 bytes — bad URL?")
        if not zipfile.is_zipfile(str(tmp)):
            raise ValueError("downloaded file is not a zip (wrong URL or HTML error page?)")
        print("[*] Extracting to %s ..." % dest_dir)
        _safe_extract_zip(tmp, dest_dir)
        return dest_dir
    finally:
        try:
            if tmp.is_file():
                tmp.unlink()
        except Exception:
            pass


def _make_executable(path: Path) -> None:
    if os.name == "nt":
        return
    try:
        mode = path.stat().st_mode
        path.chmod(mode | 0o111)
    except Exception as e:
        print("[!] Could not chmod +x %s: %s" % (path, e))


def download_tor(custom_url: Optional[str] = None) -> bool:
    """Download/install Tor binary only (no Python deps). Cross-platform."""
    if find_tor_binary() and not custom_url:
        print("[+] Tor already installed: %s (%s)"
              % (find_tor_binary(), get_tor_version()))
        print("    Use --update to upgrade, or --tor-download-url <zip> to force a bundle download.")
        return True
    os_name = get_os()
    if custom_url:
        target = SCRIPT_DIR / "tor-bundle"
        try:
            download_zip(custom_url, target)
        except Exception as e:
            print("[-] Download/extract failed: %s" % e)
            return False
        found = find_tor_binary()
        if not found:
            exe = "tor.exe" if os.name == "nt" else "tor"
            try:
                for p in target.rglob(exe):
                    try:
                        if p.is_file():
                            found = p
                            break
                    except Exception:
                        continue
            except Exception as e:
                print("[-] Bundle search failed: %s" % e)
                return False
        if found:
            _make_executable(found)
            print("[+] Tor bundle ready: %s" % found)
            print("    Add its folder to PATH or re-run --setup to configure.")
            print("    Example: export PATH=%s:$PATH" % found.parent)
            return True
        print("[-] Extracted but no tor binary found. Check the zip layout.")
        return False
    if os_name == "linux":
        return install_tor_linux()
    if os_name == "macos":
        return install_tor_macos()
    if os_name == "windows":
        return install_tor_windows()
    print("[-] Unsupported OS for --download-tor: %s" % os_name)
    return False


def install_tor(update: bool = False) -> bool:
    os_name = get_os()
    if os_name == "linux":
        return install_tor_linux(update=update)
    if os_name == "macos":
        return install_tor_macos(update=update)
    if os_name == "windows":
        return install_tor_windows(update=update)
    print("[-] Unsupported OS: %s" % os_name)
    return False


def update_all() -> bool:
    """Update pip itself, then Python deps + Tor binary (refreshes old dependencies)."""
    print("[*] Updating all dependencies (pip, Python packages, Tor)...")
    ok_pip = pip_install(["--upgrade", "pip"])
    if not ok_pip:
        print("[!] pip self-upgrade failed (continuing with package updates)...")
    ok_py = install_python_deps(update=True)
    ok_tor = install_tor(update=True)
    if ok_py and ok_tor:
        print("[+] Everything is up to date.")
    else:
        print("[!] Update finished with warnings (see above). Run --doctor to verify.")
    return bool(ok_py and ok_tor)


# ---------------------------------------------------------------------------
# torrc configuration + service control
# ---------------------------------------------------------------------------

REQUIRED_TORRC_KEYS = ("SocksPort", "ControlPort", "CookieAuthentication")


def ensure_torrc_config(socks_port: int, control_port: int, torrc_path: Path) -> bool:
    """Merge required lines into torrc (backup .bak), preserving user content.

    - Replaces first occurrence of each key, removes later duplicates.
    - Never touches comments. Creates parent dirs. Backs up existing file.
    """
    print("[*] Configuring Tor (%s)..." % torrc_path)
    ok, msg = validate_ports(socks_port, control_port)
    if not ok:
        print("[-] Invalid ports: %s" % msg)
        return False
    wanted = {
        "SocksPort": "SocksPort %d" % socks_port,
        "ControlPort": "ControlPort %d" % control_port,
        "CookieAuthentication": "CookieAuthentication 0",
    }
    existing_text = ""
    if torrc_path.is_file():
        try:
            existing_text = torrc_path.read_text(encoding="utf-8", errors="replace")
        except PermissionError:
            existing_text = ""  # will retry via sudo below
        except Exception as e:
            print("[-] Could not read %s: %s" % (torrc_path, e))
            return False
    lines = existing_text.splitlines() if existing_text else []
    seen = set()
    merged: List[str] = []
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith("#"):
            merged.append(ln)
            continue
        matched = None
        for key in REQUIRED_TORRC_KEYS:
            if s.lower().startswith(key.lower()):
                # key match requires boundary: end, space, or = (avoid SocksPortX false hits)
                rest = s[len(key):len(key) + 1]
                if rest in ("", " ", "\t", "="):
                    matched = key
                    break
        if matched:
            if matched in seen:
                print("[*] Removing duplicate torrc line: %s" % ln.strip())
                continue  # drop duplicates
            seen.add(matched)
            if ln.strip() != wanted[matched]:
                print("[*] Updating torrc: '%s' -> '%s'" % (ln.strip(), wanted[matched]))
            merged.append(wanted[matched])
        else:
            merged.append(ln)
    for key in REQUIRED_TORRC_KEYS:
        if key not in seen:
            merged.append(wanted[key])
    new_text = "\n".join(merged).rstrip() + "\n"

    # Fast path: direct write
    try:
        torrc_path.parent.mkdir(parents=True, exist_ok=True)
        if torrc_path.is_file():
            try:
                current = torrc_path.read_text(encoding="utf-8", errors="replace")
                if current == new_text:
                    print("[+] torrc already correct, no change.")
                    return True
            except PermissionError:
                pass
            backup = torrc_path.parent / (torrc_path.name + ".bak")
            try:
                shutil.copy2(str(torrc_path), str(backup))
                print("[*] Backed up %s -> %s" % (torrc_path, backup))
            except Exception as e:
                print("[!] Backup failed (continuing): %s" % e)
        torrc_path.write_text(new_text, encoding="utf-8")
        print("[+] torrc written.")
        return True
    except PermissionError:
        print("[!] No write permission for %s, retrying with elevation..." % torrc_path)
    except OSError as e:
        print("[-] Error writing torrc (disk/permissions): %s" % e)
        return False
    except Exception as e:
        print("[-] Error writing torrc: %s" % e)
        return False

    # Elevated path (Linux/macOS via sudo cp; Windows needs Admin shell — no silent tee hang)
    if os.name == "nt":
        print("[-] Cannot write %s. Re-run terminal as Administrator," % torrc_path)
        print("    or use --torrc-path to pick a user-writable location.")
        return False
    if not shutil.which("sudo"):
        print("[-] Need root to write %s but sudo not found. Re-run as root." % torrc_path)
        return False
    with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as f:
        f.write(new_text)
        tmp = f.name
    try:
        r = run_cmd(sudo_prefix() + ["mkdir", "-p", str(torrc_path.parent)], timeout=60)
        if r is None or r.returncode != 0:
            print("[-] Could not create torrc directory (elevated).")
            return False
        if torrc_path.is_file():
            run_cmd(sudo_prefix() + ["cp", str(torrc_path), str(torrc_path.parent / (torrc_path.name + ".bak"))],
                    timeout=60)
        r = run_cmd(sudo_prefix() + ["cp", tmp, str(torrc_path)], timeout=60)
        ok = r is not None and r.returncode == 0
        if ok:
            try:
                run_cmd(sudo_prefix() + ["chmod", "644", str(torrc_path)], timeout=30)
            except Exception:
                pass
        print("[+] torrc written (elevated)." if ok else "[-] Elevated torrc write failed.")
        return ok
    finally:
        try:
            os.unlink(tmp)
        except Exception:
            pass


def restart_tor_service(socks_port: int = DEFAULT_SOCKS_PORT,
                        control_port: int = DEFAULT_CONTROL_PORT,
                        torrc_override: Optional[str] = None) -> bool:
    """Restart (or start) Tor via OS service manager / background process.

    Note: system service managers (systemd/brew services) always use the
    *default* torrc. A custom --torrc-path only applies to direct `tor -f`
    spawns (no service manager). We warn in that case.
    """
    if torrc_override:
        try:
            custom = Path(torrc_override).expanduser().resolve()
            default = default_torrc_path().resolve()
        except Exception:
            custom = default = None
        if custom is not None and default is not None and custom != default:
            print("[!] Note: custom --torrc-path is ignored by systemd/brew services")
            print("    (they use %s). Apply it with a direct spawn:" % default)
            print("    tor -f %s" % custom)
    os_name = get_os()
    tor_bin = find_tor_binary()
    if os_name == "linux":
        sp = sudo_prefix()
        if shutil.which("systemctl"):
            # Only use systemctl if a tor unit exists; else it errors noisily
            unit = run_cmd(sp + ["systemctl", "cat", "tor"], capture=True, timeout=30)
            if unit is not None and unit.returncode == 0:
                r = run_cmd(sp + ["systemctl", "restart", "tor"], timeout=120)
                if r is not None and r.returncode == 0:
                    return True
                print("[!] systemctl restart tor failed, trying 'service'...")
            else:
                print("[*] No systemd tor unit found, trying 'service'/direct start...")
        if shutil.which("service"):
            r = run_cmd(sp + ["service", "tor", "restart"], timeout=120)
            if r is not None and r.returncode == 0:
                return True
            print("[!] 'service tor restart' failed.")
        # Fallback: direct daemon (docker / WSL without systemd)
        if tor_bin and not (is_port_in_use(socks_port) or is_port_in_use(control_port)):
            torrc = resolve_torrc_path(torrc_override)
            cmd = [str(tor_bin), "-f", str(torrc)] if torrc.is_file() else [str(tor_bin)]
            print("[*] No service manager; starting tor directly: %s" % " ".join(cmd))
            try:
                subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
                return True
            except Exception as e:
                print("[-] Direct tor start failed: %s" % e)
                return False
        if not tor_bin:
            print("[-] tor binary not found. Run --install first.")
        return False
    if os_name == "macos":
        if shutil.which("brew"):
            r = run_cmd(["brew", "services", "restart", "tor"], timeout=120)
            if r is not None and r.returncode == 0:
                return True
            r2 = run_cmd(["brew", "services", "start", "tor"], timeout=120)
            ok = r2 is not None and r2.returncode == 0
            print("[-] brew services tor start failed." if not ok else "[+] Tor (re)started via brew.")
            return ok
        if tor_bin and not (is_port_in_use(socks_port) or is_port_in_use(control_port)):
            torrc = resolve_torrc_path(torrc_override)
            cmd = [str(tor_bin), "-f", str(torrc)] if torrc.is_file() else [str(tor_bin)]
            try:
                subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
                return True
            except Exception as e:
                print("[-] Direct tor start failed: %s" % e)
                return False
        return False
    if os_name == "windows":
        if not tor_bin:
            print("[-] tor.exe not found. Run --install / --download-tor first.")
            return False
        if is_port_in_use(socks_port) or is_port_in_use(control_port):
            print("[!] Tor ports already in use — assuming Tor is already running.")
            return True
        torrc = resolve_torrc_path(torrc_override)
        cmd = [str(tor_bin), "-f", str(torrc)] if torrc.is_file() else [str(tor_bin)]
        print("[*] Starting tor in background: %s" % " ".join(cmd))
        try:
            flags = 0
            if os.name == "nt":
                flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             creationflags=flags, close_fds=True)
            return True
        except Exception as e:
            print("[-] Could not start tor.exe: %s" % e)
            return False
    print("[-] Unsupported OS for service control: %s" % os_name)
    return False


def start_tor(socks_port: int = DEFAULT_SOCKS_PORT,
              control_port: int = DEFAULT_CONTROL_PORT,
              torrc_override: Optional[str] = None,
              wait_timeout: int = DEFAULT_PORT_WAIT) -> bool:
    if is_port_in_use(socks_port) and is_port_in_use(control_port):
        print("[+] Tor already running (both ports open).")
        return True
    if is_port_in_use(socks_port) != is_port_in_use(control_port):
        print("[!] Only one of SOCKS/CONTROL is open — Tor may be half-started or")
        print("    another app owns a port. Run --doctor. Attempting (re)start anyway...")
    print("[*] Starting Tor...")
    if restart_tor_service(socks_port, control_port, torrc_override):
        print("[+] Tor start command issued, waiting up to %ds for port %d..."
              % (wait_timeout, socks_port))
        if wait_for_port(socks_port, timeout=wait_timeout):
            print("[+] Tor SOCKS port %d is OPEN." % socks_port)
            return True
        print("[-] Tor did not open port %d in time. Run --doctor (bootstrap can take 30-60s)." % socks_port)
        return False
    print("[-] Tor start failed. Run --doctor for details.")
    return False


def stop_tor() -> bool:
    os_name = get_os()
    print("[*] Stopping Tor...")
    if os_name == "linux":
        sp = sudo_prefix()
        stopped = False
        if shutil.which("systemctl"):
            unit = run_cmd(sp + ["systemctl", "cat", "tor"], capture=True, timeout=30)
            if unit is not None and unit.returncode == 0:
                r = run_cmd(sp + ["systemctl", "stop", "tor"], timeout=120)
                if r is not None and r.returncode == 0:
                    print("[+] Tor stopped (systemctl).")
                    return True
        if shutil.which("service"):
            r = run_cmd(sp + ["service", "tor", "stop"], timeout=120)
            if r is not None and r.returncode == 0:
                print("[+] Tor stopped (service).")
                return True
        print("[!] System service stop failed or unavailable.")
        print("    Refusing blanket 'pkill tor' (could kill Tor Browser / other users).")
        print("    If you started tor directly, stop it with: pkill -f 'tor -f' (your own session).")
        return stopped
    if os_name == "macos":
        if shutil.which("brew"):
            r = run_cmd(["brew", "services", "stop", "tor"], timeout=120)
            if r is not None and r.returncode == 0:
                print("[+] Tor stopped (brew services).")
                return True
            print("[-] brew services stop failed (maybe Tor was started directly).")
            print("    Find it with: lsof -i :%d ; kill <pid>" % DEFAULT_SOCKS_PORT)
            return False
        print("[-] No brew found; if tor was started directly, kill its PID (lsof -i :%d)."
              % DEFAULT_SOCKS_PORT)
        return False
    if os_name == "windows":
        r = run_cmd(["taskkill", "/IM", "tor.exe", "/F"], timeout=60)
        if r is not None and r.returncode == 0:
            print("[+] tor.exe stopped.")
            return True
        print("[-] Could not stop tor.exe (maybe not running).")
        return False
    print("[-] No stop method available for this OS: %s" % os_name)
    return False


# ---------------------------------------------------------------------------
# System proxy — route BROWSER + all apps through Tor (so whatismyip changes)
# ---------------------------------------------------------------------------
# The script's own checks always use Tor's SOCKS port directly. But your
# browser does NOT — until the OS (or browser) is told to proxy through Tor.
# These helpers flip the OS-level SOCKS proxy to 127.0.0.1:<socks_port>:
#   macOS   : networksetup per network service (Safari + Chrome follow this)
#   Linux   : gsettings (GNOME) + env-var hints for other desktops
#   Windows : HKCU Internet Settings ProxyEnable/ProxyServer (Chrome/Edge follow)
# Firefox has its own proxy settings — set it to "Use system proxy" or manual
# SOCKS5 127.0.0.1:9050 with "Proxy DNS when using SOCKS v5" ticked.

def _macos_services() -> List[str]:
    r = run_cmd(["networksetup", "-listallnetworkservices"], capture=True, timeout=30)
    if r is None or r.returncode != 0:
        return []
    services: List[str] = []
    for ln in (getattr(r, "stdout", "") or "").splitlines():
        s = ln.strip()
        if not s or s.startswith("An asterisk"):
            continue
        if s.startswith("*"):  # disabled service — skip
            continue
        services.append(s)
    return services


def proxy_status(socks_port: int = DEFAULT_SOCKS_PORT) -> Tuple[bool, str]:
    """Report whether the OS routes apps through Tor's SOCKS port.

    Returns (through_tor, human-readable summary). Never raises.
    """
    os_name = get_os()
    try:
        if os_name == "macos":
            if not shutil.which("networksetup"):
                return False, "networksetup not found (not macOS?)"
            on, off, details = [], [], []
            for svc in _macos_services():
                r = run_cmd(["networksetup", "-getsocksfirewallproxy", svc],
                            capture=True, timeout=15)
                out = (getattr(r, "stdout", "") or "") if r else ""
                enabled = "Enabled: Yes" in out
                # parse Server/Port lines
                server, port = "", ""
                for ln in out.splitlines():
                    t = ln.strip()
                    if t.startswith("Server:"):
                        server = t.split(":", 1)[1].strip()
                    elif t.startswith("Port:"):
                        port = t.split(":", 1)[1].strip()
                match = enabled and server == "127.0.0.1" and port == str(socks_port)
                (on if match else off).append(svc)
                details.append("%s: %s (%s:%s)" % (svc, "ON->Tor" if match else ("ON->other" if enabled else "off"), server or "-", port or "-"))
            through = len(on) > 0
            return through, "macOS SOCKS proxy: %s | %s" % (
                ("ON for " + ", ".join(on)) if through else "OFF (browsers go direct)",
                "; ".join(details))
        if os_name == "linux":
            if shutil.which("gsettings"):
                r = run_cmd(["gsettings", "get", "org.gnome.system.proxy", "mode"],
                            capture=True, timeout=15)
                mode = ((getattr(r, "stdout", "") or "").strip().strip("'")) if r else "?"
                h = run_cmd(["gsettings", "get", "org.gnome.system.proxy.socks", "host"],
                            capture=True, timeout=15)
                p = run_cmd(["gsettings", "get", "org.gnome.system.proxy.socks", "port"],
                            capture=True, timeout=15)
                host = ((getattr(h, "stdout", "") or "").strip().strip("'")) if h else "?"
                port = ((getattr(p, "stdout", "") or "").strip()) if p else "?"
                through = (mode == "manual" and host == "127.0.0.1" and port == str(socks_port))
                return through, "GNOME proxy mode=%s socks=%s:%s" % (mode, host, port)
            return False, ("no gsettings (non-GNOME?). Set manually: "
                           "export http_proxy=socks5h://127.0.0.1:%d https_proxy=socks5h://127.0.0.1:%d"
                           % (socks_port, socks_port))
        if os_name == "windows":
            try:
                import winreg as _wr
                with _wr.OpenKey(_wr.HKEY_CURRENT_USER,
                                 r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
                    enabled, _ = _wr.QueryValueEx(k, "ProxyEnable")
                    server, _ = _wr.QueryValueEx(k, "ProxyServer")
                s = str(server or "")
                through = bool(enabled) and ("127.0.0.1:%d" % socks_port) in s
                return through, "Windows proxy: %s (%s)" % ("ON" if enabled else "OFF", s or "-")
            except Exception as e:
                return False, "Windows proxy unreadable: %s" % e
    except Exception as e:
        return False, "proxy status check failed: %s" % e
    return False, "unsupported OS for proxy status: %s" % os_name


def proxy_on(socks_port: int = DEFAULT_SOCKS_PORT,
             service: Optional[str] = None) -> bool:
    """Route OS/browser traffic through Tor SOCKS. Returns True on success."""
    if not isinstance(socks_port, int) or isinstance(socks_port, bool) or not 1 <= socks_port <= 65535:
        print("[-] Invalid socks port: %r (must be 1-65535)" % (socks_port,))
        return False
    if not is_port_in_use(socks_port):
        print("[-] Tor SOCKS port %d is CLOSED — start Tor first (--setup --start)." % socks_port)
        return False
    os_name = get_os()
    if os_name == "macos":
        if not shutil.which("networksetup"):
            print("[-] networksetup not found.")
            return False
        targets = [service] if service else _macos_services()
        if not targets:
            print("[-] No network services found.")
            return False
        all_ok = True
        for svc in targets:
            r1 = run_cmd(["networksetup", "-setsocksfirewallproxy", svc,
                          "127.0.0.1", str(socks_port)], timeout=30)
            r2 = run_cmd(["networksetup", "-setsocksfirewallproxystate", svc, "on"], timeout=30)
            ok_svc = (r1 is not None and r1.returncode == 0 and
                      r2 is not None and r2.returncode == 0)
            print("[%s] SOCKS proxy -> 127.0.0.1:%d on '%s'"
                  % ("+" if ok_svc else "-", socks_port, svc))
            all_ok = all_ok and ok_svc
        if all_ok:
            print("[+] Browser-wide Tor proxy ON. Open https://www.whatismyip.com in a FRESH tab.")
            print("    Each rotation needs a FRESH tab/incognito window — plain refresh reuses the")
            print("    tab's old connection and keeps showing the old IP (Tor only rotates new connections).")
            print("    Rotate while browsing: run `python3 torIPChangerScript.py --continuous -i 15` in another terminal.")
            print("    [!] Chrome/Safari can leak your real IP via WebRTC STUN — disable WebRTC or use Tor Browser for strong anonymity.")
        return all_ok
    if os_name == "linux":
        if shutil.which("gsettings"):
            # gsettings values must not be extra-quoted when passed as argv
            fixed = [
                ["gsettings", "set", "org.gnome.system.proxy", "mode", "manual"],
                ["gsettings", "set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"],
                ["gsettings", "set", "org.gnome.system.proxy.socks", "port", str(socks_port)],
            ]
            all_ok = True
            for cmd in fixed:
                r = run_cmd(cmd, timeout=30)
                all_ok = all_ok and (r is not None and r.returncode == 0)
            print("[+] GNOME SOCKS proxy ON (127.0.0.1:%d)." % socks_port if all_ok
                  else "[-] gsettings proxy setup failed.")
            print("    Terminal apps also need: export http_proxy=socks5h://127.0.0.1:%d https_proxy=socks5h://127.0.0.1:%d"
                  % (socks_port, socks_port))
            return all_ok
        print("[-] No gsettings (non-GNOME/KDE/server?). Set proxy manually:")
        print("    Chrome: --proxy-server='socks5://127.0.0.1:%d'" % socks_port)
        print("    Firefox: Settings -> Network -> Manual SOCKS5 127.0.0.1:%d + Proxy DNS" % socks_port)
        print("    Shell: export http_proxy=socks5h://127.0.0.1:%d https_proxy=socks5h://127.0.0.1:%d"
              % (socks_port, socks_port))
        return False
    if os_name == "windows":
        try:
            import winreg as _wr
            with _wr.OpenKey(_wr.HKEY_CURRENT_USER,
                             r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                             0, _wr.KEY_SET_VALUE) as k:
                _wr.SetValueEx(k, "ProxyEnable", 0, _wr.REG_DWORD, 1)
                _wr.SetValueEx(k, "ProxyServer", 0, _wr.REG_SZ,
                               "socks=127.0.0.1:%d" % socks_port)
                _wr.SetValueEx(k, "ProxyOverride", 0, _wr.REG_SZ, "<local>")
            print("[+] Windows system proxy ON (socks=127.0.0.1:%d). Chrome/Edge follow it." % socks_port)
            print("    Firefox: Settings -> Network -> 'Use system proxy' or manual SOCKS5 + Proxy DNS.")
            return True
        except Exception as e:
            print("[-] Could not set Windows proxy: %s" % e)
            return False
    print("[-] Unsupported OS for --proxy-on: %s" % os_name)
    return False


def proxy_off(service: Optional[str] = None) -> bool:
    """Restore direct connection (disable OS SOCKS proxy). Never fails loudly."""
    os_name = get_os()
    if os_name == "macos":
        if not shutil.which("networksetup"):
            print("[-] networksetup not found.")
            return False
        targets = [service] if service else _macos_services()
        all_ok = True
        for svc in targets:
            r = run_cmd(["networksetup", "-setsocksfirewallproxystate", svc, "off"], timeout=30)
            ok_svc = r is not None and r.returncode == 0
            print("[%s] SOCKS proxy off on '%s'" % ("+" if ok_svc else "-", svc))
            all_ok = all_ok and ok_svc
        if all_ok:
            print("[+] Browser traffic is direct again. Verify: https://www.whatismyip.com shows your real IP.")
        return all_ok
    if os_name == "linux":
        if shutil.which("gsettings"):
            r = run_cmd(["gsettings", "set", "org.gnome.system.proxy", "mode", "none"], timeout=30)
            ok = r is not None and r.returncode == 0
            print("[+] GNOME proxy off (direct)." if ok else "[-] gsettings proxy-off failed.")
            print("    Also unset: unset http_proxy https_proxy")
            return ok
        print("[+] Nothing system-wide to undo (non-GNOME). Unset env: unset http_proxy https_proxy")
        return True
    if os_name == "windows":
        try:
            import winreg as _wr
            with _wr.OpenKey(_wr.HKEY_CURRENT_USER,
                             r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                             0, _wr.KEY_SET_VALUE) as k:
                _wr.SetValueEx(k, "ProxyEnable", 0, _wr.REG_DWORD, 0)
            print("[+] Windows system proxy OFF (direct).")
            return True
        except Exception as e:
            print("[-] Could not disable Windows proxy: %s" % e)
            return False
    print("[-] Unsupported OS for --proxy-off: %s" % os_name)
    return False


def configure_tor(socks_port: int, control_port: int, torrc_override: Optional[str]) -> bool:
    ok, msg = validate_ports(socks_port, control_port)
    if not ok:
        print("[-] Invalid ports: %s" % msg)
        return False
    if not find_tor_binary():
        print("[!] Tor binary not found — config will be written, but Tor must be")
        print("    installed first (--install / --download-tor) and then --start.")
    torrc = resolve_torrc_path(torrc_override)
    if not ensure_torrc_config(socks_port, control_port, torrc):
        return False
    if is_port_in_use(socks_port) or is_port_in_use(control_port):
        print("[!] Tor ports already in use — skipping restart (config applies on next restart).")
        print("    Apply now with: --stop then --start, or: brew services restart tor | sudo systemctl restart tor")
        return True
    print("[*] (Re)starting Tor to apply configuration...")
    ok = restart_tor_service(socks_port, control_port, torrc_override)
    time.sleep(3)
    print("[+] Tor configured and (re)started." if ok else "[!] Config written but restart failed — start Tor manually (--start).")
    return ok


# ---------------------------------------------------------------------------
# Doctor / status
# ---------------------------------------------------------------------------

def doctor(socks_port: int, control_port: int, torrc_override: Optional[str],
           timeout: int = DEFAULT_IP_TIMEOUT) -> int:
    print("Tor IP Changer — diagnostics")
    print("=" * 40)
    healthy = True
    print("Script version: %s" % SCRIPT_VERSION)
    print("OS            : %s %s (%s)" % (platform.system(), platform.release(), platform.machine()))
    print("Python        : %s (%s)" % (sys.version.split()[0], sys.executable))
    print("Admin/root    : %s" % is_admin())
    print("Deps (py)     : %s" % ("OK" if _DEPS_OK else "MISSING: " + _DEPS_ERROR))
    if not _DEPS_OK:
        healthy = False
    tor_bin = find_tor_binary()
    print("Tor binary    : %s" % (tor_bin if tor_bin else "NOT FOUND"))
    print("Tor version   : %s" % get_tor_version(tor_bin))
    if not tor_bin:
        healthy = False
    torrc = resolve_torrc_path(torrc_override)
    try:
        exists = torrc.is_file()
    except Exception:
        exists = False
    print("torrc         : %s (%s)" % (torrc, "exists" if exists else "missing"))
    if exists:
        try:
            content = torrc.read_text(encoding="utf-8", errors="replace").strip()
            print("--- torrc content (tail) ---")
            for ln in content.splitlines()[-15:]:
                print("    %s" % ln)
            print("----------------------------")
            low = content.lower()
            if ("socksport %d" % socks_port).lower() not in low:
                print("[!] torrc missing 'SocksPort %d' — run --setup." % socks_port)
                healthy = False
            if ("controlport %d" % control_port).lower() not in low:
                print("[!] torrc missing 'ControlPort %d' — run --setup." % control_port)
                healthy = False
        except Exception as e:
            print("    (unreadable: %s)" % e)
            healthy = False
    else:
        print("[!] torrc missing — run --setup.")
        healthy = False
    socks_open = is_port_in_use(socks_port)
    ctrl_open = is_port_in_use(control_port)
    print("SOCKS %d     : %s" % (socks_port, "OPEN (Tor likely running)" if socks_open else "CLOSED"))
    print("Control %d : %s" % (control_port, "OPEN (Tor likely running)" if ctrl_open else "CLOSED"))
    if not (socks_open and ctrl_open):
        healthy = False
    c = connect_to_tor(control_port) if (socks_open and ctrl_open) else None
    if c:
        try:
            c.close()
        except Exception:
            pass
        tor_ip = get_ip(socks_port, timeout=timeout)
        print("Tor SOCKS IP  : %s" % tor_ip)
        if tor_ip.startswith("Error"):
            healthy = False
    else:
        if socks_open and ctrl_open:
            print("Tor SOCKS IP  : (skipped — controller unreachable)")
            healthy = False
        else:
            print("Tor SOCKS IP  : (skipped — Tor not running)")
    print("Direct IP     : %s" % get_direct_ip(timeout=min(timeout, 10)))
    try:
        proxied, summary = proxy_status(socks_port)
        print("System proxy  : %s" % summary)
        if not proxied:
            print("    Browsers go DIRECT until you run --proxy-on (then whatismyip.com shows Tor IP).")
    except Exception as e:
        print("System proxy  : (check failed: %s)" % e)
    print()
    if not tor_bin:
        print("Fix: python3 torIPChangerScript.py --install --setup")
    elif not (socks_open and ctrl_open):
        print("Fix: python3 torIPChangerScript.py --setup --start")
    elif healthy:
        print("Looks healthy. Try --single or --continuous.")
    else:
        print("Issues found above — follow the hints, then re-run --doctor.")
    return EXIT_OK if healthy else EXIT_ERR


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_arguments(argv: Optional[List[str]] = None):
    parser = argparse.ArgumentParser(
        description="Tor IP Changer Script v%s — single cross-platform script (Linux/macOS/Windows)"
                    % SCRIPT_VERSION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Setup / maintenance (run these first):
  python3 torIPChangerScript.py --install --setup            # first time: deps + tor + config + start
  python3 torIPChangerScript.py --download-tor               # tor binary only (auto via pkg manager)
  python3 torIPChangerScript.py --download-tor --tor-download-url <zip-url>
  python3 torIPChangerScript.py --update                     # refresh old Python deps + tor
  python3 torIPChangerScript.py --doctor                     # diagnose OS/tor/ports/IP

Daily use:
  python3 torIPChangerScript.py --single
  python3 torIPChangerScript.py --single --unique-prefix 16 --unique-retries 5   # very different exits
  python3 torIPChangerScript.py --continuous -i 15
  python3 torIPChangerScript.py --check-ip

Browser-wide Tor (so whatismyip.com changes on refresh):
  python3 torIPChangerScript.py --proxy-on                # route OS+browsers via Tor SOCKS
  python3 torIPChangerScript.py --continuous -i 15        # in another terminal: rotate while browsing
  python3 torIPChangerScript.py --proxy-off               # back to direct
  python3 torIPChangerScript.py --proxy-status            # check browser routing

Linux (apt + /etc/tor/torrc need root):
  sudo python3 torIPChangerScript.py --install --setup --single

macOS (brew, no sudo):
  python3 torIPChangerScript.py --install --setup --single

Windows (Admin terminal for winget/choco):
  python torIPChangerScript.py --install --setup --single
""",
    )
    parser.add_argument("--version", action="version", version="Tor IP Changer %s" % SCRIPT_VERSION)
    # Maintenance actions (not mutually exclusive — can combine)
    parser.add_argument("--install", action="store_true",
                        help="Install Python deps AND Tor binary (OS package manager)")
    parser.add_argument("--download-tor", action="store_true",
                        help="Download/install Tor binary only (no Python deps)")
    parser.add_argument("--tor-download-url", metavar="URL", default=None,
                        help="Explicit Expert-Bundle zip URL to download+extract (implies --download-tor)")
    parser.add_argument("--setup", "--break", dest="setup", action="store_true",
                        help="Write torrc (SocksPort/ControlPort) and (re)start Tor (--break = legacy alias)")
    parser.add_argument("--update", action="store_true",
                        help="Update Python deps (pip --upgrade) AND Tor binary to latest")
    parser.add_argument("--start", action="store_true", help="Start Tor (service / brew / background)")
    parser.add_argument("--stop", action="store_true", help="Stop Tor")
    parser.add_argument("--doctor", "--status", dest="doctor", action="store_true",
                        help="Show diagnostics (OS, tor, torrc, ports, IPs)")
    parser.add_argument("--proxy-on", action="store_true",
                        help="Route OS + browsers through Tor SOCKS (whatismyip.com shows Tor IP)")
    parser.add_argument("--proxy-off", action="store_true",
                        help="Restore direct connection (disable OS SOCKS proxy)")
    parser.add_argument("--proxy-status", action="store_true",
                        help="Show whether browsers route through Tor or direct")
    parser.add_argument("--proxy-service", default=None, metavar="NAME",
                        help="macOS network service to proxy (default: all enabled, e.g. --proxy-service Wi-Fi)")

    # Modes
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--single", action="store_true", help="Change IP once and exit (default)")
    mode.add_argument("--continuous", "--loop", dest="continuous", action="store_true",
                      help="Continuously rotate IP at intervals")
    mode.add_argument("--check-ip", action="store_true", help="Only show current Tor IP, no rotation")

    parser.add_argument("-i", "--interval", type=int, default=10, metavar="SECONDS",
                        help="Seconds between rotations in continuous mode (default: 10)")
    parser.add_argument("--socks-port", type=int, default=DEFAULT_SOCKS_PORT, metavar="PORT",
                        help="SOCKS port (default: %d)" % DEFAULT_SOCKS_PORT)
    parser.add_argument("--control-port", type=int, default=DEFAULT_CONTROL_PORT, metavar="PORT",
                        help="Control port (default: %d)" % DEFAULT_CONTROL_PORT)
    parser.add_argument("--torrc-path", default=None, metavar="PATH",
                        help="Override torrc location (default: OS-specific)")
    parser.add_argument("--control-password", default=None, metavar="PW",
                        help="ControlPort password (only if HashedControlPassword is set; default: cookie/none)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_IP_TIMEOUT, metavar="SECONDS",
                        help="Timeout for Tor IP checks (default: %d)" % DEFAULT_IP_TIMEOUT)
    parser.add_argument("--no-color", action="store_true",
                        help="Disable colored output (also auto-off when piped or NO_COLOR is set)")
    parser.add_argument("--unique-prefix", type=int, default=DEFAULT_UNIQUE_PREFIX, metavar="BITS",
                        help="Exit must differ at this subnet: 32=exact IP, 24/16/8=stricter (default: 32)")
    parser.add_argument("--unique-retries", type=int, default=DEFAULT_UNIQUE_RETRIES, metavar="N",
                        help="Extra rotations if exit repeats a recent subnet, 0-10 (default: 2)")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    raw = list(argv) if argv is not None else sys.argv[1:]
    if len(raw) == 0:
        parse_arguments(["--help"])  # prints help to stdout, raises SystemExit(0)
        return EXIT_OK  # unreachable; argparse exits first
    args = parse_arguments(argv)
    print("Tor IP Changer Script v%s" % SCRIPT_VERSION)
    print("=" * 40)

    # ---- global validation (usage errors => exit 2) ----
    ok, msg = validate_ports(args.socks_port, args.control_port)
    if not ok:
        print("[-] Error: %s" % msg)
        return EXIT_USAGE
    try:
        timeout = max(3, int(args.timeout))
    except Exception:
        print("[-] Error: --timeout must be an integer >= 3")
        return EXIT_USAGE
    if args.continuous:
        ok, msg = validate_interval(args.interval)
        if not ok:
            print("[-] Error: %s" % msg)
            return EXIT_USAGE
    ok, msg = validate_unique_flags(args.unique_prefix, args.unique_retries)
    if not ok:
        print("[-] Error: %s" % msg)
        return EXIT_USAGE

    did_maintenance = False
    overall_ok = True

    if args.install:
        did_maintenance = True
        overall_ok = install_python_deps(update=False) and overall_ok
        overall_ok = install_tor(update=False) and overall_ok
        print()

    if args.download_tor or args.tor_download_url:
        did_maintenance = True
        overall_ok = download_tor(args.tor_download_url) and overall_ok
        print()

    if args.update:
        did_maintenance = True
        overall_ok = update_all() and overall_ok
        print()

    if args.setup:
        did_maintenance = True
        overall_ok = configure_tor(args.socks_port, args.control_port, args.torrc_path) and overall_ok
        print()

    if args.start:
        did_maintenance = True
        if not start_tor(args.socks_port, args.control_port, args.torrc_path):
            overall_ok = False
        print()

    if args.stop:
        did_maintenance = True
        if not stop_tor():
            overall_ok = False
        print()
        # --stop alone means stop; don't fall through to single-change
        if not (args.single or args.continuous or args.check_ip or args.doctor
                or args.proxy_on or args.proxy_off or args.proxy_status):
            return EXIT_OK if overall_ok else EXIT_ERR

    if args.proxy_status:
        proxied, summary = proxy_status(args.socks_port)
        print("[*] %s" % summary)
        if proxied:
            print("[+] Browsers route through Tor. whatismyip.com shows the Tor exit IP.")
        else:
            print("[!] Browsers go DIRECT. Run --proxy-on to route them through Tor.")
        return EXIT_OK if proxied else EXIT_ERR

    if args.proxy_off:
        did_maintenance = True
        if not proxy_off(service=args.proxy_service):
            overall_ok = False
        print()
        if not (args.single or args.continuous or args.check_ip or args.doctor or args.proxy_on):
            return EXIT_OK if overall_ok else EXIT_ERR

    if args.proxy_on:
        did_maintenance = True
        if not proxy_on(args.socks_port, service=args.proxy_service):
            overall_ok = False
        else:
            try:
                proxied, summary = proxy_status(args.socks_port)
                print("[*] Verify: %s" % summary)
            except Exception:
                pass
        print()

    if args.doctor:
        return doctor(args.socks_port, args.control_port, args.torrc_path, timeout=timeout)

    if args.check_ip:
        ip = get_ip(args.socks_port, timeout=timeout)
        print("[+] Current IP: %s" % ip)
        return EXIT_OK if not ip.startswith("Error") else EXIT_ERR

    if args.continuous:
        print("[*] Continuous mode selected with %d second intervals" % args.interval)
        ok_run = continuous_ip_change(args.interval, args.socks_port, args.control_port,
                                      password=args.control_password, timeout=timeout,
                                      unique_prefix=args.unique_prefix,
                                      unique_retries=args.unique_retries)
        return EXIT_OK if ok_run else EXIT_ERR

    # --single explicitly, OR legacy default: bare --setup/--break rotates once
    # (preserves original behaviour). Pure new-style maintenance
    # (--install/--update/--download-tor) without a mode stops after maintenance.
    legacy_setup_only = (
        args.setup
        and not args.install
        and not args.update
        and not args.download_tor
        and not args.tor_download_url
        and not args.proxy_on
        and not args.proxy_off
        and not args.proxy_status
    )
    if args.single or legacy_setup_only:
        ok_run = single_ip_change(args.socks_port, args.control_port,
                                  password=args.control_password, timeout=timeout,
                                  unique_prefix=args.unique_prefix,
                                  unique_retries=args.unique_retries)
        return EXIT_OK if ok_run else EXIT_ERR

    if did_maintenance:
        # e.g. `--install` / `--update` / `--proxy-on` alone: maintenance done, don't rotate.
        print("[+] Done. Next: --single  |  --continuous -i 15  |  --check-ip  |  --doctor")
        print("    Browser-wide: --proxy-on, then open https://www.whatismyip.com (hard-refresh to see new IP)")
        return EXIT_OK if overall_ok else EXIT_ERR

    # Any other flag combo without an explicit mode defaults to one rotation
    # (e.g. --torrc-path alone). Bare invocation never reaches here — it shows --help.
    ok_run = single_ip_change(args.socks_port, args.control_port,
                              password=args.control_password, timeout=timeout,
                              unique_prefix=args.unique_prefix,
                              unique_retries=args.unique_retries)
    return EXIT_OK if ok_run else EXIT_ERR


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] Interrupted.")
        sys.exit(130)
