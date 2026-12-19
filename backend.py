"""System backends for m73mz: ufw, ClamAV, rootkit scanners and a small static web server.

Privileged commands run through pkexec, so the desktop shows its normal Polkit
password prompt and the app itself never runs as root.
"""
from __future__ import annotations

import functools
import os
import re
import shutil
import socket
import subprocess
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

QUARANTINE_DIR = "/var/lib/m73mz/quarantine"
PORT_RE = re.compile(r"^\d{1,5}(:\d{1,5})?$")


class ToolMissing(RuntimeError):
    def __init__(self, tool, package):
        super().__init__(f"{tool} is not installed. Install it with: sudo apt install {package}")
        self.tool = tool
        self.package = package


def has_tool(name):
    return shutil.which(name) is not None


def _require(tool, package):
    path = shutil.which(tool)
    if not path:
        raise ToolMissing(tool, package)
    return path


def _pkexec():
    path = shutil.which("pkexec")
    if not path:
        raise RuntimeError("pkexec is not installed. Install it with: sudo apt install pkexec")
    return path


def run(argv, elevated=False, timeout=300):
    """Run a command to completion and return its CompletedProcess."""
    if elevated:
        argv = [_pkexec(), *argv]
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


def stream(argv, emit, elevated=False):
    """Run a command, pass each output line to emit() and return the exit code."""
    if elevated:
        argv = [_pkexec(), *argv]
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    try:
        for line in proc.stdout:
            emit(line.rstrip("\n"))
        return proc.wait()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def report(emit, proc):
    """Print a finished command's output and exit code through emit()."""
    for line in (proc.stdout or "").splitlines():
        emit(line)
    for line in (proc.stderr or "").splitlines():
        emit(line)
    emit(f"[exit code {proc.returncode}]")
    return proc.returncode


# --------------------------------------------------------------- firewall

def _ufw(args, emit, show_status=False):
    """Run one ufw command as root; with show_status=True print the rules after it."""
    ufw = _require("ufw", "ufw")
    emit("$ ufw " + " ".join(args))
    if show_status:
        script = 'ufw_bin=$1; shift; "$ufw_bin" "$@" && "$ufw_bin" status verbose'
        argv = ["/bin/sh", "-c", script, "sh", ufw, *args]
    else:
        argv = [ufw, *args]
    return report(emit, run(argv, elevated=True))


def firewall_enabled():
    """Read ufw's saved state without prompting for a password: True, False or None."""
    try:
        with open("/etc/ufw/ufw.conf", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line.startswith("ENABLED="):
                    value = line.split("=", 1)[1].strip().strip('"').lower()
                    return value == "yes"
    except OSError:
        return None
    return None


def firewall_status(emit):
    return _ufw(["status", "verbose"], emit)


def firewall_set(enable, emit):
    return _ufw(["--force", "enable" if enable else "disable"], emit, show_status=True)


def firewall_default_incoming(policy, emit):
    if policy not in ("allow", "deny", "reject"):
        raise ValueError(f"unknown incoming policy: {policy}")
    return _ufw(["default", policy, "incoming"], emit, show_status=True)


def _rule_spec(port, proto):
    port = port.strip()
    if not PORT_RE.match(port):
        raise ValueError("Port must be a number such as 22, or a range such as 6000:6010.")
    for part in port.split(":"):
        if not 1 <= int(part) <= 65535:
            raise ValueError("Port numbers must be between 1 and 65535.")
    if proto not in ("tcp", "udp", "any"):
        raise ValueError(f"unknown protocol: {proto}")
    return port if proto == "any" else f"{port}/{proto}"


def _rule_action(action):
    if action not in ("allow", "deny", "reject", "limit"):
        raise ValueError(f"unknown rule action: {action}")
    return action


def firewall_add_rule(action, port, proto, emit):
    return _ufw([_rule_action(action), _rule_spec(port, proto)], emit, show_status=True)


def firewall_delete_rule(action, port, proto, emit):
    return _ufw(["--force", "delete", _rule_action(action), _rule_spec(port, proto)],
                emit, show_status=True)


# -------------------------------------------------------------- antivirus

def clamav_version():
    path = shutil.which("clamscan")
    if not path:
        return None
    try:
        return run([path, "--version"]).stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def update_signatures(emit):
    freshclam = _require("freshclam", "clamav")
    emit("$ freshclam")
    code = stream([freshclam], emit, elevated=True)
    emit(f"[exit code {code}]")
    return code


def scan(paths, emit, quarantine=False):
    clamscan = _require("clamscan", "clamav")
    args = [clamscan, "-r"]
    if quarantine:
        prep = run(["install", "-d", "-m", "0700", QUARANTINE_DIR], elevated=True)
        if prep.returncode != 0:
            return report(emit, prep)
        args += ["--move", QUARANTINE_DIR]
    args += list(paths)
    emit("$ clamscan " + " ".join(args[1:]))
    code = stream(args, emit, elevated=quarantine)
    emit(f"[exit code {code}]")
    if code == 1:
        emit("clamscan found infected files.")
    return code


# ------------------------------------------------------------ antimalware

def rkhunter_check(emit):
    path = _require("rkhunter", "rkhunter")
    emit("$ rkhunter --check --sk --rwo")
    code = stream([path, "--check", "--sk", "--rwo"], emit, elevated=True)
    emit(f"[exit code {code}]")
    return code


def chkrootkit_check(emit):
    path = _require("chkrootkit", "chkrootkit")
    emit("$ chkrootkit -q")
    code = stream([path, "-q"], emit, elevated=True)
    emit(f"[exit code {code}]")
    return code


# --------------------------------------------------------- website hosting

def default_site_folder():
    """The folder the Website tab starts with: ~/Sites, else ~/Public, else ~/Sites."""
    home = os.path.expanduser("~")
    for name in ("Sites", "Public"):
        path = os.path.join(home, name)
        if os.path.isdir(path):
            return path
    return os.path.join(home, "Sites")


def lan_address():
    """Best guess at this machine's LAN IPv4 address (no packets are sent)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.255.255.255", 1))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


class WebsiteServer:
    """Serves a folder of static files over HTTP on every interface, in a daemon thread."""

    def __init__(self):
        self._httpd = None

    @property
    def running(self):
        return self._httpd is not None

    def start(self, folder, port, on_line):
        if self._httpd is not None:
            raise RuntimeError("The web server is already running.")
        if not 1 <= port <= 65535:
            raise ValueError("Port must be between 1 and 65535.")
        folder = os.path.abspath(os.path.expanduser(folder))
        if not os.path.isdir(folder):
            os.makedirs(folder, exist_ok=True)
            on_line(f"Created folder {folder}")

        class Handler(SimpleHTTPRequestHandler):
            def log_message(self, fmt, *args):
                on_line(f"{self.address_string()} - {fmt % args}")

        httpd = ThreadingHTTPServer(("", port), functools.partial(Handler, directory=folder))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self._httpd = httpd
        return folder

    def stop(self):
        httpd, self._httpd = self._httpd, None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
