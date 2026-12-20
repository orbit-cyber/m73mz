"""System backends for m73mz: ufw, ClamAV, rootkit scanners, a static web server and Minecraft.

Privileged commands run through pkexec, so the desktop shows its normal Polkit
password prompt and the app itself never runs as root.
"""
from __future__ import annotations

import base64
import datetime
import functools
import getpass
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

QUARANTINE_DIR = "/var/lib/m73mz/quarantine"
QUARANTINE_RECORD = "quarantine.json"
INFECTED_LINE_RE = re.compile(r"^(?P<path>.+): (?P<signature>.+) FOUND$")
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


RULE_ACTION_WORDS = {"ALLOW": "Allows", "DENY": "Blocks", "REJECT": "Refuses",
                      "LIMIT": "Allows slowly"}
RULE_DIRECTION_WORDS = {"IN": "in", "OUT": "out", "FWD": "through"}


def describe_rule_action(action):
    """Plain words for a ufw action column: "ALLOW IN" becomes "Allows in"."""
    parts = str(action or "").split()
    if not parts:
        return str(action or "")
    word = RULE_ACTION_WORDS.get(parts[0].upper(), parts[0].title())
    if len(parts) > 1:
        word += " " + RULE_DIRECTION_WORDS.get(parts[1].upper(), parts[1].lower())
    return word


def parse_rule_target(target):
    """The port and protocol of a ufw "To" column: "22/tcp" becomes ("22", "tcp")."""
    text = str(target or "").strip()
    if text.endswith(" (v6)"):
        text = text[:-len(" (v6)")].strip()
    if "/" in text:
        port, _sep, proto = text.rpartition("/")
        return port.strip(), proto.strip().lower()
    return text, "any"


def _strip_v6(text):
    return text.replace(" (v6)", "").strip()


def _without_v6_twins(rules):
    """Leave out the "(v6)" copy of a rule, because ufw deletes both copies together."""
    plain = {(_strip_v6(rule["to"]), rule["action"], _strip_v6(rule["from"]))
             for rule in rules if " (v6)" not in rule["to"] and " (v6)" not in rule["from"]}
    kept = []
    for rule in rules:
        is_v6 = " (v6)" in rule["to"] or " (v6)" in rule["from"]
        key = (_strip_v6(rule["to"]), rule["action"], _strip_v6(rule["from"]))
        if is_v6 and key in plain:
            continue
        kept.append(rule)
    return kept


def parse_firewall_status(text):
    """The default policy and the numbered rules in the output of ufw status verbose/numbered."""
    default = ""
    rules = []
    numbered = False
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if line.startswith("@@"):
            numbered = line == "@@numbered@@"
            continue
        if not line:
            continue
        if not numbered:
            if line.startswith("Default:"):
                default = " ".join(line[len("Default:"):].split())
            continue
        match = re.match(r"^\[\s*(\d+)\]\s+(.+)$", line)
        if not match:
            continue
        fields = re.split(r"\s{2,}", match.group(2).strip())
        if len(fields) < 3:
            continue
        to, action, source = fields[0], fields[1], " ".join(fields[2:])
        port, protocol = parse_rule_target(to)
        rules.append({
            "number": int(match.group(1)),
            "to": to,
            "port": port,
            "protocol": protocol,
            "action": describe_rule_action(action),
            "from": source,
        })
    return {"default": default, "rules": _without_v6_twins(rules)}


def firewall_rules(emit=None):
    """Read the rules ufw has with ufw status, which asks for a password."""
    ufw = _require("ufw", "ufw")
    say = emit if emit is not None else (lambda _line: None)
    say("$ ufw status verbose · ufw status numbered")
    script = '"$1" status verbose; echo "@@numbered@@"; "$1" status numbered'
    proc = run(["/bin/sh", "-c", script, "sh", ufw], elevated=True)
    report(say, proc)
    if proc.returncode != 0:
        raise RuntimeError("The firewall rules could not be read.")
    return parse_firewall_status(proc.stdout)


def firewall_remove_rule(number, emit=None):
    """Delete a numbered ufw rule, then print the list that is left."""
    ufw = _require("ufw", "ufw")
    say = emit if emit is not None else (lambda _line: None)
    try:
        number = int(number)
    except (TypeError, ValueError):
        raise ValueError("The rule number must be a whole number.")
    if number < 1:
        raise ValueError("The rule number must be 1 or more.")
    say(f"$ ufw --force delete {number}")
    script = ('"$1" --force delete "$2" || exit 1; "$1" status verbose; echo "@@numbered@@"; '
              '"$1" status numbered')
    proc = run(["/bin/sh", "-c", script, "sh", ufw, str(number)], elevated=True)
    report(say, proc)
    if proc.returncode != 0:
        raise RuntimeError("The rule could not be removed.")
    return parse_firewall_status(proc.stdout)


def hosting_preset_commands(website_port, minecraft_port, rcon_port, allow_ssh):
    """What the hosting firewall preset will do, as (description, ufw arguments) pairs."""
    try:
        website_port, minecraft_port, rcon_port = (
            int(website_port), int(minecraft_port), int(rcon_port))
    except (TypeError, ValueError):
        raise ValueError("The website, Minecraft and RCON ports must be numbers such as 8000.")
    for name, port in (("website", website_port), ("Minecraft server", minecraft_port),
                       ("RCON", rcon_port)):
        if not 1 <= port <= 65535:
            raise ValueError(f"The {name} port must be between 1 and 65535.")
    steps = [
        ("Refuse incoming connections unless a rule below allows them",
         ["default", "deny", "incoming"]),
        (f"Allow the website on port {website_port}", ["allow", f"{website_port}/tcp"]),
        (f"Allow the Minecraft server on port {minecraft_port}",
         ["allow", f"{minecraft_port}/tcp"]),
    ]
    if allow_ssh:
        steps.append(("Allow SSH logins on port 22", ["allow", "22/tcp"]))
    steps.append((f"Stop other computers reaching the RCON port {rcon_port}",
                  ["--force", "delete", "allow", f"{rcon_port}/tcp"]))
    steps.append((f"Block the RCON port {rcon_port} from other computers",
                  ["deny", f"{rcon_port}/tcp"]))
    steps.append(("Turn the firewall on", ["--force", "enable"]))
    return steps


def apply_hosting_preset(website_port, minecraft_port, rcon_port, allow_ssh, emit):
    """Run the preset's ufw commands with one password prompt and print the ufw status."""
    steps = hosting_preset_commands(website_port, minecraft_port, rcon_port, allow_ssh)
    ufw = _require("ufw", "ufw")
    lines = ["ufw_bin=$1", "ok=0"]
    for _description, args in steps:
        emit("$ ufw " + " ".join(args))
        command = '"$ufw_bin" ' + " ".join(args)
        if args[:2] == ["--force", "delete"]:
            lines.append(f"{command} || true")  # nothing to remove is not a failure
        else:
            lines.append(f"{command} || ok=1")
    lines.append('"$ufw_bin" status verbose')
    lines.append("exit $ok")
    return report(emit, run(["/bin/sh", "-c", "\n".join(lines), "sh", ufw], elevated=True))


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


def parse_infected_line(line):
    """The file path in a clamscan "… FOUND" line, or "" for any other line."""
    match = INFECTED_LINE_RE.match(str(line or "").strip())
    return match.group("path") if match else ""


def scan(paths, emit, quarantine=False):
    clamscan = _require("clamscan", "clamav")
    args = [clamscan, "-r"]
    if quarantine:
        # The folder stays the user's own (mode 0700), so the Quarantine page can list
        # and put files back without asking for a password again.
        script = 'set -e; install -d -m 700 -o "$1" -g "$2" "$3"; chown "$1:$2" "$3"'
        prep = run(["/bin/sh", "-c", script, "sh", str(os.getuid()), str(os.getgid()),
                    QUARANTINE_DIR], elevated=True)
        if prep.returncode != 0:
            return report(emit, prep)
        args += ["--move", QUARANTINE_DIR]
    args += list(paths)
    emit("$ clamscan " + " ".join(args[1:]))
    infected = []

    def watch(line):
        emit(line)
        path = parse_infected_line(line)
        if path:
            infected.append(path)

    code = stream(args, watch if quarantine else emit, elevated=quarantine)
    emit(f"[exit code {code}]")
    if code == 1:
        emit("clamscan found infected files.")
    if quarantine and infected:
        remember_quarantined(infected, emit)
    return code


# ------------------------------------------------- quarantine

def quarantine_record_file():
    return os.path.join(CONFIG_DIR, QUARANTINE_RECORD)


def read_quarantine_record():
    """What the scans wrote down about the files they moved: name -> from, moved, when."""
    try:
        with open(quarantine_record_file(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {name: entry for name, entry in data.items() if isinstance(entry, dict)}


def save_quarantine_record(record):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    part = quarantine_record_file() + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=1)
    os.replace(part, quarantine_record_file())


def remember_quarantined(infected_paths, emit=None):
    """Write down where each file the scan just moved came from, when, and how big it is."""
    say = emit if emit is not None else (lambda _line: None)
    record = read_quarantine_record()
    stamp = time.time()
    for path in infected_paths:
        path = os.path.abspath(str(path))
        name = os.path.basename(path.rstrip("/"))
        if not name:
            continue
        stored = os.path.join(QUARANTINE_DIR, name)
        try:
            size = os.path.getsize(stored)
        except OSError:
            say(f"Could not find {name} in {QUARANTINE_DIR} after the scan.")
            continue
        record[name] = {"from": path, "moved": format_time(stamp), "when": stamp,
                        "size": size}
        say(f"Moved {name} to the quarantine folder (it came from {path}).")
    if record:
        save_quarantine_record(record)
    return record


def list_quarantined():
    """The files in the quarantine folder, newest first, with where they came from.

    The names and sizes are read from the folder and when they moved from the scan's
    record, falling back to the file's own date when there is no record.
    """
    record = read_quarantine_record()
    try:
        names = os.listdir(QUARANTINE_DIR)
    except FileNotFoundError:
        return []
    except PermissionError as exc:
        raise PermissionError(
            "The quarantine folder can only be read after a scan moves something there. "
            "Run a virus scan with “Move harmful files to a safe place” ticked, then press "
            "Refresh.") from exc
    items = []
    for name in names:
        path = os.path.join(QUARANTINE_DIR, name)
        try:
            info = os.stat(path)
        except OSError:
            continue
        if not os.path.isfile(path):
            continue
        entry = record.get(name) or {}
        items.append({
            "name": name,
            "path": path,
            "from": entry.get("from") or "",
            "when": entry.get("when") or info.st_mtime,
            "moved": entry.get("moved") or format_time(info.st_mtime),
            "size": info.st_size,
            "size_text": format_size(info.st_size),
        })
    items.sort(key=lambda item: item["when"], reverse=True)
    return items


def restore_quarantined(name, emit=None):
    """Put a quarantined file back where the scan moved it from. Returns where it went."""
    say = emit if emit is not None else (lambda _line: None)
    name = os.path.basename(str(name))
    source = os.path.join(QUARANTINE_DIR, name)
    if not os.path.isfile(source):
        raise FileNotFoundError(f"{name} is no longer in the quarantine folder.")
    record = read_quarantine_record()
    origin = (record.get(name) or {}).get("from") or ""
    if not origin:
        raise RuntimeError(f"The scan did not write down where {name} came from, so it stays "
                           "in the quarantine folder.")
    origin = os.path.abspath(origin)
    if os.path.exists(origin):
        raise FileExistsError(f"There is already a file at {origin}, so {name} was not put "
                              "back. Move or delete that file first, then try again.")
    parent = os.path.dirname(origin)
    if parent:
        os.makedirs(parent, exist_ok=True)
    say(f"Putting {name} back at {origin}")
    shutil.move(source, origin)
    record.pop(name, None)
    save_quarantine_record(record)
    say(f"Put {name} back at {origin}.")
    return origin


def delete_quarantined(name, emit=None):
    """Delete a quarantined file for good. Returns its name."""
    say = emit if emit is not None else (lambda _line: None)
    name = os.path.basename(str(name))
    source = os.path.join(QUARANTINE_DIR, name)
    if not os.path.isfile(source):
        raise FileNotFoundError(f"{name} is no longer in the quarantine folder.")
    os.remove(source)
    say(f"Deleted {name} for good.")
    record = read_quarantine_record()
    if name in record:
        del record[name]
        save_quarantine_record(record)
    return name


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


WEBSITE_FILE = "website.json"
WEBSITE_DEFAULTS = {"no_listings": True, "headers": True, "local_only": False, "auth": None}
PASSWORD_ROUNDS = 210_000


def website_config_path():
    return os.path.join(CONFIG_DIR, WEBSITE_FILE)


def website_settings():
    """The Lock down options saved for the website, with sensible defaults for anything missing."""
    try:
        with open(website_config_path(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    settings = dict(WEBSITE_DEFAULTS)
    for key in ("no_listings", "headers", "local_only"):
        if key in data:
            settings[key] = bool(data[key])
    auth = data.get("auth")
    if isinstance(auth, dict) and auth.get("username") and auth.get("hash"):
        settings["auth"] = {"username": str(auth["username"]), "hash": str(auth["hash"])}
    return settings


def save_website_settings(settings):
    """Keep the Lock down options in the user's config; the password stays a hash there."""
    state = dict(WEBSITE_DEFAULTS)
    for key in ("no_listings", "headers", "local_only"):
        state[key] = bool(settings.get(key))
    auth = settings.get("auth")
    state["auth"] = ({"username": str(auth["username"]), "hash": str(auth["hash"])}
                     if isinstance(auth, dict) and auth.get("username") and auth.get("hash")
                     else None)
    os.makedirs(CONFIG_DIR, exist_ok=True)
    path = website_config_path()
    part = path + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1)
    os.chmod(part, stat.S_IRUSR | stat.S_IWUSR)
    os.replace(part, path)
    return state


def hash_password(password, salt=None, rounds=PASSWORD_ROUNDS):
    """A salted PBKDF2-SHA256 hash as text: pbkdf2_sha256$rounds$salt$digest."""
    if not password:
        raise ValueError("The password cannot be empty.")
    salt = salt if salt is not None else os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    return f"pbkdf2_sha256${rounds}${salt.hex()}${digest.hex()}"


def verify_password(stored, password):
    """True when password matches the hash made by hash_password()."""
    try:
        algorithm, rounds, salt_hex, digest_hex = str(stored).split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", str(password or "").encode("utf-8"),
                                     bytes.fromhex(salt_hex), int(rounds))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)


def website_is_protected(settings=None):
    """A password or the home-network-only option keeps people out, so the site is locked."""
    settings = website_settings() if settings is None else settings
    return bool(settings.get("auth")) or bool(settings.get("local_only"))


def set_website_password(username, password):
    """Store a name and the hash of its password; the password itself is never written."""
    username = " ".join(str(username or "").split())
    if not username:
        raise ValueError("Type the user name people should enter, as well as the password.")
    if not password:
        raise ValueError("Type a password first.")
    settings = website_settings()
    settings["auth"] = {"username": username, "hash": hash_password(password)}
    save_website_settings(settings)
    return settings


def clear_website_password():
    settings = website_settings()
    settings["auth"] = None
    save_website_settings(settings)
    return settings


class WebsiteServer:
    """Serves a folder of static files over HTTP on every interface, in a daemon thread."""

    def __init__(self):
        self._httpd = None
        self._host = ""
        self._log_file = None

    @property
    def running(self):
        return self._httpd is not None

    @property
    def host(self):
        """The address this site listens on: the home-network address when it is locked to the
        local network, else an empty string meaning every interface."""
        return self._host

    def start(self, folder, port, on_line, settings=None):
        if self._httpd is not None:
            raise RuntimeError("The web server is already running.")
        if not 1 <= port <= 65535:
            raise ValueError("Port must be between 1 and 65535.")
        folder = os.path.abspath(os.path.expanduser(folder))
        if not os.path.isdir(folder):
            os.makedirs(folder, exist_ok=True)
            on_line(f"Created folder {folder}")
        settings = settings or website_settings()
        auth = settings.get("auth") or {}
        username = str(auth.get("username") or "")
        password_hash = str(auth.get("hash") or "")
        no_listings = bool(settings.get("no_listings"))
        headers = bool(settings.get("headers"))

        # Every visit is written to a file too, because fail2ban reads that file to spot a
        # computer that keeps asking for pages it may not have.
        log_path = ensure_access_log()
        try:
            access_log = open(log_path, "a", encoding="utf-8", buffering=1)
        except OSError as exc:
            access_log = None
            on_line(f"Could not write the access log {log_path}: {exc}")
        self._log_file = access_log

        def note(line):
            if access_log is not None:
                try:
                    access_log.write(line + "\n")
                except OSError:
                    pass
            on_line(line)

        class Handler(SimpleHTTPRequestHandler):
            def log_message(self, fmt, *args):
                # Apache's shape, one line per request, so the fail2ban filter can read it:
                # 203.0.113.9 - - [20/Dec/2026 09:41:02] "GET /missing HTTP/1.1" 404 -
                note("{} - - [{}] {}".format(self.address_string(),
                                             self.log_date_time_string(), fmt % args))

            def _may_use(self):
                """Ask for the name and password when the site is locked with one."""
                if not (username and password_hash):
                    return True
                header = self.headers.get("Authorization") or ""
                if header.startswith("Basic "):
                    try:
                        given = base64.b64decode(header[6:].strip()).decode("utf-8", "replace")
                    except (ValueError, UnicodeDecodeError):
                        given = ""
                    name, _, password = given.partition(":")
                    if (hmac.compare_digest(name.encode("utf-8"), username.encode("utf-8"))
                            and verify_password(password_hash, password)):
                        return True
                on_line(f"{self.address_string()} - wrong name or password")
                body = b"Wrong name or password.\n"
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="My website", charset="UTF-8"')
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
                return False

            def do_GET(self):
                if self._may_use():
                    super().do_GET()

            def do_HEAD(self):
                if self._may_use():
                    super().do_HEAD()

            def list_directory(self, path):
                if no_listings:
                    self.send_error(403, "Directory listing is turned off")
                    return None
                return super().list_directory(path)

            def end_headers(self):
                if headers:
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("X-Frame-Options", "SAMEORIGIN")
                    self.send_header("Referrer-Policy", "no-referrer")
                super().end_headers()

        host = lan_address() if settings.get("local_only") else ""
        try:
            httpd = ThreadingHTTPServer((host, port), functools.partial(Handler, directory=folder))
        except OSError as exc:
            if host:
                raise RuntimeError(
                    f"Could not accept connections only from the home network ({host}): {exc}"
                ) from exc
            raise
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self._httpd = httpd
        self._host = host
        return folder

    def stop(self):
        httpd, self._httpd = self._httpd, None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        log_file, self._log_file = self._log_file, None
        if log_file is not None:
            try:
                log_file.close()
            except OSError:
                pass


# ------------------------------------------------------ minecraft server

PAPER_API = "https://fill.papermc.io/v3/projects/paper"
PAPER_USER_AGENT = "m73mz/1.0 (Debian desktop app; https://github.com/orbit-cyber/m73mz)"
_ADOPTIUM_URL = "https://api.adoptium.net/v3"
SERVER_JAR = "server.jar"


def _paper_get(url, emit):
    emit(f"GET {url}")
    request = urllib.request.Request(url, headers={"User-Agent": PAPER_USER_AGENT})
    with urllib.request.urlopen(request, timeout=25) as response:
        return json.load(response)


def paper_latest_version(emit):
    """The newest Minecraft version Paper publishes a stable build for."""
    data = _paper_get(PAPER_API, emit)
    versions = data.get("versions") or {}
    latest = []
    for group in versions.values():
        if isinstance(group, list):
            latest.extend(group)
    if not latest:
        raise RuntimeError("Paper's download service did not list any Minecraft versions.")
    for version in latest:
        if _paper_stable_build_url(version, emit, quiet=True):
            return version
    return latest[0]


def paper_versions(emit):
    """Every Minecraft version with a Paper build, newest first."""
    data = _paper_get(PAPER_API, emit)
    groups = data.get("versions") or {}
    versions = []
    for group in groups.values():
        if isinstance(group, list):
            versions.extend(item for item in group if isinstance(item, str))
    if not versions:
        raise RuntimeError("Paper's download service did not list any Minecraft versions.")
    return versions


def _paper_stable_build_url(version, emit, quiet=False):
    url = f"{PAPER_API}/versions/{urllib.parse.quote(str(version), safe='')}/builds"
    if quiet:
        request = urllib.request.Request(url, headers={"User-Agent": PAPER_USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=25) as response:
                builds = json.load(response)
        except Exception:
            return None
    else:
        try:
            builds = _paper_get(url, emit)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise ValueError(
                    f"Paper does not have a build for Minecraft {version}.") from exc
            raise RuntimeError(f"Paper's download service answered HTTP {exc.code}.") from exc
    if not isinstance(builds, list):
        return None
    newest = None
    for build in builds:
        download = (build.get("downloads") or {}).get("server:default") or {}
        if not download.get("url"):
            continue
        if build.get("channel") == "STABLE":
            return download
        if newest is None:
            newest = download
    return newest


def default_java_major(mc_version):
    """The Java version Paper needs: 25 for 26.x, 21 for 1.20.5+, 17 for 1.17-1.20.4,
    16 for 1.16.5, 11 for 1.12-1.16.4 and 8 for older versions."""
    parts = re.findall(r"\d+", mc_version or "")
    if not parts:
        return 21
    major = int(parts[0])
    minor = int(parts[1]) if len(parts) > 1 else 0
    patch = int(parts[2]) if len(parts) > 2 else 0
    if major >= 26:
        return 25
    if major > 1 or (major == 1 and (minor, patch) >= (20, 5)):
        return 21
    if major == 1 and minor >= 17:
        return 17
    if major == 1 and (minor, patch) >= (16, 5):
        return 16
    if major == 1 and minor >= 12:
        return 11
    return 8


def _find_path_java():
    """A Java runtime we installed first, then one on PATH."""
    java_dir = os.path.join(os.path.expanduser("~"), ".local", "share", "m73mz", "java")
    for root, _dirs, files in os.walk(java_dir):
        if "java" in files and os.path.basename(root) == "bin":
            bundled = os.path.join(root, "java")
            if os.access(bundled, os.X_OK):
                return bundled
    return shutil.which("java")


def java_major_version(java_path):
    """Return the major version number of a java binary, or None."""
    try:
        proc = run([java_path, "-version"], timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    text = (proc.stderr or "") + (proc.stdout or "")
    match = re.search(r'version "([^"]+)"', text)
    if not match:
        return None
    parts = re.findall(r"\d+", match.group(1))
    if not parts:
        return None
    first = int(parts[0])
    if first == 1 and len(parts) > 1:
        return int(parts[1])
    return first


def ensure_java(needed_major, emit, progress=None):
    """Download a matching Eclipse Temurin JRE into the user's data folder if Java is missing or too old."""
    current = _find_path_java()
    if current:
        major = java_major_version(current)
        if major is not None and major >= needed_major:
            emit(f"Using Java {major} at {current}")
            return current
        emit(f"Java {major or 'unknown'} is too old for Minecraft; downloading Java {needed_major}.")

    machine = os.uname().machine
    arch = {"x86_64": "x64", "aarch64": "aarch64", "arm64": "aarch64"}.get(machine, "x64")
    url = (f"{_ADOPTIUM_URL}/assets/latest/{needed_major}/hotspot"
           f"?architecture={arch}&image_type=jre&os=linux&vendor=eclipse")
    emit(f"Looking up Java {needed_major} for {arch}…")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        assets = json.load(response)
    link = ""
    if isinstance(assets, list):
        for asset in assets:
            link = (((asset.get("binary") or {}).get("package") or {}).get("link")) or ""
            if link:
                break
    if not link:
        raise RuntimeError(f"Could not find a Java {needed_major} download for this computer.")
    base = os.path.join(os.path.expanduser("~"), ".local", "share", "m73mz")
    os.makedirs(base, exist_ok=True)
    archive = os.path.join(base, f"temurin-{needed_major}-{arch}.tar.gz")
    emit(f"Downloading Java {needed_major}…")
    _download(link, archive, emit, progress=progress)
    java_dir = os.path.join(base, "java")
    shutil.rmtree(java_dir, ignore_errors=True)
    os.makedirs(java_dir, exist_ok=True)
    import tarfile
    with tarfile.open(archive, "r:gz") as tar:
        tar.extractall(java_dir, filter="data")
    for root, _dirs, files in os.walk(java_dir):
        if "java" in files and os.path.basename(root) == "bin":
            java = os.path.join(root, "java")
            os.chmod(java, 0o755)
            try:
                os.remove(archive)
            except OSError:
                pass
            emit(f"Java {needed_major} installed at {root}")
            return java
    raise RuntimeError("The Java download did not contain a java program.")


def _accept_eula(server_folder, emit):
    """Agree to the Minecraft EULA by writing eula=true, as every server first start needs."""
    folder = os.path.expanduser(server_folder)
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "eula.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# Accepted through m73mz (https://aka.ms/MinecraftEULA)\n"
                 "eula=true\n")
    emit(f"Accepted the Minecraft EULA: {path}")


def install_paper_server(server_folder, mc_version, emit, progress=None):
    """Download the latest stable Paper jar for mc_version and accept the EULA. Returns its path."""
    folder = os.path.abspath(os.path.expanduser(server_folder))
    os.makedirs(folder, exist_ok=True)
    if not mc_version:
        emit("No Minecraft version given, asking Paper for the newest one.")
        mc_version = paper_latest_version(emit)
    download = _paper_stable_build_url(mc_version, emit)
    if not download:
        show_version = paper_latest_version(emit)
        raise RuntimeError(
            f"Paper has no stable build for Minecraft {mc_version}. "
            f"The newest version with a build is {show_version}.")
    needed_java = default_java_major(mc_version)
    emit(f"Checking Java {needed_java}…")
    ensure_java(needed_java, emit, progress=progress)
    emit(f"Installing Paper for Minecraft {mc_version}…")
    target = os.path.join(folder, SERVER_JAR)
    _download(download["url"], target, emit, progress=progress)
    _accept_eula(folder, emit)
    emit(f"Installed {download.get('name') or SERVER_JAR} in {folder}")
    return target


def server_properties(server_folder):
    """Read server.properties as a dict (missing file gives {})."""
    values = {}
    try:
        with open(os.path.join(os.path.expanduser(server_folder), "server.properties"),
                  encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    except OSError:
        pass
    return values


def server_port(server_folder):
    try:
        return int(server_properties(server_folder).get("server-port", "25565") or "25565")
    except ValueError:
        return 25565


class MinecraftServer:
    """Runs the Paper server jar in a folder and lets the app stream output and send commands."""

    def __init__(self):
        self._proc = None
        self._folder = None

    @property
    def running(self):
        return self._proc is not None and self._proc.poll() is None

    def jar_path(self, server_folder):
        return os.path.join(os.path.abspath(os.path.expanduser(server_folder)), SERVER_JAR)

    def start(self, server_folder, mc_version, on_line, progress=None, on_exit=None):
        if self.running:
            raise RuntimeError("The Minecraft server is already running.")
        folder = os.path.abspath(os.path.expanduser(server_folder))
        jar = self.jar_path(folder)
        if not os.path.isfile(jar):
            raise RuntimeError("The server is not installed yet. Press “Install the server” first.")
        needed = default_java_major(mc_version or detect_minecraft_version(folder))
        java = ensure_java(needed, on_line, progress=progress)
        proc = subprocess.Popen(
            [java, "-Xmx2G", "-Xms1G", "-jar", jar, "--nogui"],
            cwd=folder,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        self._proc = proc
        self._folder = folder

        def pump():
            try:
                for line in proc.stdout:
                    on_line(line.rstrip("\n"))
            finally:
                code = proc.wait()
                on_line(f"[server stopped — exit code {code}]")
                if on_exit is not None:
                    on_exit(code)

        threading.Thread(target=pump, daemon=True).start()
        return proc

    def say(self, command):
        if not self.running or self._proc.stdin is None:
            raise RuntimeError("The server is not running.")
        self._proc.stdin.write(command + "\n")
        self._proc.stdin.flush()

    def stop(self, on_line=None):
        """Ask the server to save and quit, then force it if it does not stop."""
        proc, self._proc = self._proc, None
        if proc is None:
            return
        if proc.poll() is None:
            try:
                if proc.stdin is not None:
                    proc.stdin.write("stop\n")
                    proc.stdin.flush()
            except OSError:
                pass
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if on_line is not None:
            on_line("Server stopped.")


MODRINTH_API = "https://api.modrinth.com/v2"
MODRINTH_LOADERS = ["paper", "spigot", "bukkit"]
USER_AGENT = "m73mz/1.0 (Debian desktop app; https://github.com/orbit-cyber/m73mz)"
PLUGIN_INDEX = ".m73mz-plugins.json"


def default_minecraft_folder():
    return os.path.join(os.path.expanduser("~"), "minecraft-server")


def detect_minecraft_version(folder):
    """Return the Minecraft version a server folder runs, or None if it cannot be found."""
    folder = os.path.expanduser(folder or "")
    try:
        with open(os.path.join(folder, "version_history.json"), encoding="utf-8") as fh:
            version = json.load(fh).get("currentVersion")
            if isinstance(version, str) and version:
                return version
    except (OSError, ValueError, AttributeError):
        pass
    try:
        with open(os.path.join(folder, "logs", "latest.log"), encoding="utf-8",
                  errors="replace") as fh:
            for line in fh:
                match = re.search(r"Starting minecraft server version (\S+)", line)
                if match:
                    return match.group(1)
    except OSError:
        pass
    return None


def _modrinth_get(url, emit):
    emit(f"GET {url}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=25) as response:
        return json.load(response)


def _download(url, destination, emit, progress=None):
    emit(f"GET {url}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    part = destination + ".part"
    with urllib.request.urlopen(request, timeout=120) as response, open(part, "wb") as out:
        total = int(response.headers.get("Content-Length") or 0)
        done = 0
        last = 0
        while True:
            chunk = response.read(65536)
            if not chunk:
                break
            out.write(chunk)
            done += len(chunk)
            if progress is not None and (total == 0 or done - last >= 5 * 1024 * 1024 or done == total):
                last = done
                if total:
                    progress(done, total)
                else:
                    progress(done, 0)
    os.replace(part, destination)
    if progress is not None:
        progress(done, total or done)


def modrinth_search_plugins(query, mc_version, emit):
    """Search Modrinth for server plugins that work with mc_version. Returns a list of dicts."""
    facets = [
        ["project_type:plugin"],
        [f"versions:{mc_version}"],
        [f"categories:{loader}" for loader in MODRINTH_LOADERS],
    ]
    params = {"query": query, "facets": json.dumps(facets), "limit": "15"}
    url = f"{MODRINTH_API}/search?" + urllib.parse.urlencode(params)
    data = _modrinth_get(url, emit)
    hits = []
    for hit in data.get("hits", []):
        hits.append({
            "id": hit.get("project_id") or "",
            "title": hit.get("title") or "",
            "description": " ".join((hit.get("description") or "").split()),
            "downloads": int(hit.get("downloads") or 0),
        })
    emit(f"{len(hits)} plugin(s) found.")
    return hits


def modrinth_plugin_files(project_id, mc_version, emit):
    """Return downloadable .jar files of a Modrinth project for mc_version, releases first."""
    params = {"game_versions": json.dumps([mc_version]),
              "loaders": json.dumps(MODRINTH_LOADERS)}
    url = f"{MODRINTH_API}/project/{project_id}/version?" + urllib.parse.urlencode(params)
    versions = _modrinth_get(url, emit)
    versions.sort(key=lambda v: 0 if v.get("version_type") == "release" else 1)
    files = []
    for version in versions:
        for item in version.get("files", []):
            filename = os.path.basename(item.get("filename") or "")
            url_ = item.get("url") or ""
            if filename.endswith(".jar") and url_.startswith("https://"):
                files.append({"filename": filename, "url": url_,
                              "size": int(item.get("size") or 0)})
    return files


def _plugin_name(filename):
    """The plugin's name without the .jar or .disabled endings."""
    for ending in (".jar.disabled", ".jar"):
        if filename.endswith(ending):
            return filename[:-len(ending)]
    return filename


def _plugin_index(plugins_dir):
    """Remember which Modrinth project each installed jar came from."""
    try:
        with open(os.path.join(plugins_dir, PLUGIN_INDEX), encoding="utf-8") as fh:
            data = json.load(fh)
            if isinstance(data, dict):
                return data
    except (OSError, ValueError):
        pass
    return {}


def _save_plugin_index(plugins_dir, index):
    try:
        with open(os.path.join(plugins_dir, PLUGIN_INDEX), "w", encoding="utf-8") as fh:
            json.dump(index, fh, indent=1)
    except OSError:
        pass


def install_modrinth_plugin(project_id, mc_version, server_folder, emit):
    """Download the newest compatible .jar into <server>/plugins. Returns its filename."""
    plugins_dir = os.path.join(os.path.expanduser(server_folder), "plugins")
    os.makedirs(plugins_dir, exist_ok=True)
    files = modrinth_plugin_files(project_id, mc_version, emit)
    if not files:
        raise RuntimeError(f"No version of this plugin works with Minecraft {mc_version}.")
    choice = files[0]
    filename = choice["filename"]
    emit(f"Downloading {filename} ({choice['size'] // 1024} KB)…")
    _download(choice["url"], os.path.join(plugins_dir, filename), emit)

    deleted = os.path.join(plugins_dir, filename + ".disabled")
    if os.path.exists(deleted):
        os.remove(deleted)
    index = _plugin_index(plugins_dir)
    for other in list(index):
        if index[other] == project_id and other != filename:
            try:
                os.remove(os.path.join(plugins_dir, other))
                emit(f"Removed older copy {other}")
            except OSError:
                pass
            del index[other]
    index[filename] = project_id
    _save_plugin_index(plugins_dir, index)
    emit(f"Saved {os.path.join(plugins_dir, filename)}")
    log_action("plugin", f"Installed plugin {_plugin_name(filename)}")
    return filename


def list_installed_plugins(server_folder):
    """Return the plugin jars in <server>/plugins, with .jar.disabled counted as switched off."""
    plugins_dir = os.path.join(os.path.expanduser(server_folder), "plugins")
    items = []
    try:
        names = os.listdir(plugins_dir)
    except OSError:
        return items
    for name in names:
        if not os.path.isfile(os.path.join(plugins_dir, name)):
            continue
        if name.endswith(".jar.disabled"):
            items.append({"name": name[:-len(".jar.disabled")], "filename": name,
                          "enabled": False})
        elif name.endswith(".jar"):
            items.append({"name": name[:-len(".jar")], "filename": name, "enabled": True})
    items.sort(key=lambda item: item["name"].lower())
    return items


def set_plugin_enabled(server_folder, filename, enabled):
    """Switch a plugin jar on or off by renaming it. Returns the resulting filename."""
    plugins_dir = os.path.join(os.path.expanduser(server_folder), "plugins")
    source = os.path.join(plugins_dir, filename)
    if not os.path.isfile(source):
        raise FileNotFoundError(f"{filename} is not in the plugins folder.")
    if enabled:
        if filename.endswith(".jar.disabled"):
            new_name = filename[:-len(".disabled")]
        elif filename.endswith(".jar"):
            return filename
        else:
            raise ValueError(f"{filename} is not a plugin jar.")
    else:
        if filename.endswith(".jar.disabled"):
            return filename
        if not filename.endswith(".jar"):
            raise ValueError(f"{filename} is not a plugin jar.")
        new_name = filename + ".disabled"
    destination = os.path.join(plugins_dir, new_name)
    if os.path.exists(destination):
        raise FileExistsError(f"{new_name} already exists in the plugins folder.")
    os.rename(source, destination)
    index = _plugin_index(plugins_dir)
    if filename in index:
        index[new_name] = index.pop(filename)
        _save_plugin_index(plugins_dir, index)
    log_action("plugin", f"Switched {'on' if enabled else 'off'} plugin "
                        f"{_plugin_name(new_name)}")
    return new_name


def remove_plugin(server_folder, filename):
    """Delete a plugin jar (switched on or off) from <server>/plugins."""
    plugins_dir = os.path.join(os.path.expanduser(server_folder), "plugins")
    if not (filename.endswith(".jar") or filename.endswith(".jar.disabled")):
        raise ValueError(f"{filename} is not a plugin jar.")
    os.remove(os.path.join(plugins_dir, filename))
    index = _plugin_index(plugins_dir)
    if filename in index:
        del index[filename]
        _save_plugin_index(plugins_dir, index)
    log_action("plugin", f"Removed plugin {_plugin_name(filename)}")


# ------------------------------------------------------ minecraft players

PLAYER_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,16}$")
GAMEMODES = {0: "Survival", 1: "Creative", 2: "Adventure", 3: "Spectator"}
PLAYER_COMMANDS = {
    "whitelist_add": "whitelist add {}",
    "whitelist_remove": "whitelist remove {}",
    "op": "op {}",
    "deop": "deop {}",
    "kick": "kick {}",
    "ban": "ban {}",
    "unban": "pardon {}",
}
_REPLY_ERROR_WORDS = ("could not", "unknown", "does not exist", "not online", "no player",
                      "not found", "cannot", "invalid", "error", "unable", "offline")
ACTION_LOG_WORDS = {"op": "op", "deop": "deop", "kick": "kick", "ban": "ban",
                    "unban": "unban"}


class RconError(RuntimeError):
    pass


def rcon_settings(server_folder):
    """(enabled, port, password) from the server's server.properties."""
    props = {}
    try:
        with open(os.path.join(os.path.expanduser(server_folder), "server.properties"),
                  encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, value = line.split("=", 1)
                    props[key.strip()] = value.strip()
    except OSError:
        pass
    enabled = props.get("enable-rcon", "false").strip().lower() == "true"
    password = props.get("rcon.password", "").strip()
    try:
        port = int(props.get("rcon.port", "25575").strip())
    except ValueError:
        port = 25575
    return enabled, port, password


def _recv_exact(sock, count):
    chunks = []
    while count > 0:
        chunk = sock.recv(count)
        if not chunk:
            raise RconError("The server closed the RCON connection.")
        chunks.append(chunk)
        count -= len(chunk)
    return b"".join(chunks)


def _rcon_send(sock, req_id, req_type, payload):
    body = struct.pack("<ii", req_id, req_type) + payload.encode("utf-8") + b"\x00\x00"
    sock.sendall(struct.pack("<i", len(body)) + body)


def _rcon_read(sock):
    (length,) = struct.unpack("<i", _recv_exact(sock, 4))
    if length < 10 or length > 1024 * 1024:
        raise RconError("The server sent a malformed RCON reply.")
    body = _recv_exact(sock, length)
    req_id, req_type = struct.unpack("<ii", body[:8])
    return req_id, req_type, body[8:-2].decode("utf-8", errors="replace")


def rcon_command(server_folder, command, timeout=10):
    """Send one command to the server's RCON port on this machine and return the reply text."""
    enabled, port, password = rcon_settings(server_folder)
    if not enabled:
        raise RconError("RCON is switched off in server.properties (enable-rcon=true is needed).")
    if not password:
        raise RconError("server.properties has no rcon.password, so RCON cannot be used.")
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            _rcon_send(sock, 1, 3, password)
            while True:  # the server may send an empty packet before the auth answer
                req_id, req_type, _ = _rcon_read(sock)
                if req_type == 2:
                    break
            if req_id == -1:
                raise RconError("The RCON password in server.properties is not right.")
            _rcon_send(sock, 2, 2, command)
            _, _, first = _rcon_read(sock)
            parts = [first]
            # Long replies arrive in packets of about 4 kB; keep reading while they look full.
            while len(parts[-1]) >= 4000:
                sock.settimeout(0.5)
                try:
                    _, _, more = _rcon_read(sock)
                except socket.timeout:
                    break
                parts.append(more)
            return "".join(parts).strip()
    except socket.timeout as exc:
        raise RconError("The server did not answer in time.") from exc
    except OSError as exc:
        raise RconError(f"Could not reach the server's RCON port {port}. "
                        f"Is the server running? ({exc})") from exc


def check_player_name(name):
    name = (name or "").strip()
    if not PLAYER_NAME_RE.match(name):
        raise ValueError("That does not look like a Minecraft player name "
                         "(1 to 16 letters, numbers, _ . or -).")
    return name


def reply_looks_like_error(reply):
    text = (reply or "").lower()
    return any(word in text for word in _REPLY_ERROR_WORDS)


def rcon_player_action(server_folder, action, name, emit=None):
    """Run a whitelist/op/kick/ban command over RCON. Returns the server's reply."""
    if action not in PLAYER_COMMANDS:
        raise ValueError(f"unknown player action: {action}")
    name = check_player_name(name)
    command = PLAYER_COMMANDS[action].format(name)
    if emit is not None:
        emit(f"(RCON) {command}")
    reply = rcon_command(server_folder, command)
    if emit is not None:
        emit(reply or "(no reply)")
    if action in ACTION_LOG_WORDS and not reply_looks_like_error(reply):
        log_action(ACTION_LOG_WORDS[action], name)
    return reply


def parse_online_players(reply):
    """Player names from the reply to the 'list' command."""
    names_part = reply.split(":", 1)[1] if ":" in reply else ""
    return [name.strip() for name in names_part.split(",") if name.strip()]


def online_players(server_folder, emit=None):
    """Who is online: name, gamemode and ping, as far as the server tells us over RCON.

    The gamemode comes from the player's data; ping only exists when the server has a
    plugin that answers the 'ping <player>' command, otherwise it is shown as "—".
    """
    reply = rcon_command(server_folder, "list")
    if emit is not None:
        emit(f"(RCON) list → {reply}")
    players = []
    ping_works = True
    for name in parse_online_players(reply):
        gamemode = "—"
        try:
            answer = rcon_command(server_folder, f"data get entity {name} playerGameType")
            value = answer.rsplit(":", 1)[-1].strip().rstrip("bB")
            gamemode = GAMEMODES.get(int(value), value)
        except (RconError, ValueError):
            pass
        ping = "—"
        if ping_works:
            try:
                answer = rcon_command(server_folder, f"ping {name}")
            except RconError:
                answer = ""
                ping_works = False
            plain = re.sub(r"§.", "", answer)
            match = re.search(r"(\d+)\s*ms", plain)
            if match:
                ping = f"{match.group(1)} ms"
            elif not plain.strip() or "unknown" in plain.lower():
                ping_works = False
        players.append({"name": name, "gamemode": gamemode, "ping": ping})
    return players


def _read_json_list(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    return data if isinstance(data, list) else []


def server_player_lists(server_folder):
    """(whitelisted names, operator names) read from whitelist.json and ops.json."""
    folder = os.path.expanduser(server_folder)

    def names(filename):
        entries = _read_json_list(os.path.join(folder, filename))
        return sorted({str(e["name"]) for e in entries
                       if isinstance(e, dict) and e.get("name")}, key=str.lower)

    return names("whitelist.json"), names("ops.json")


def server_address(server_folder):
    """The address friends on the same home network type into Minecraft to join."""
    return f"{lan_address()}:{server_port(server_folder)}"


# ------------------------------------------------ making the server safer

SAFE_SERVER_SETTINGS = (
    ("online-mode", "true"),
    ("white-list", "true"),
    ("enforce-whitelist", "true"),
    ("spawn-protection", "16"),
    ("view-distance", "8"),
    ("max-players", "10"),
    ("enable-rcon", "false"),
)
SERVER_PROPERTIES_BACKUP = "server.properties.bak-{}"


def strong_password(length=24):
    """A long random password for RCON, made from letters, digits, - and _."""
    return secrets.token_urlsafe(length)


def harden_plan(server_folder):
    """The safe values hardening would write, and the new RCON password.

    Returns {"changes": [{"key", "now", "new"}, …], "password": str}. Settings that already
    have the safe value are left out; the RCON password is renewed every time.
    """
    folder = os.path.expanduser(server_folder)
    if not os.path.isfile(os.path.join(folder, "server.properties")):
        raise FileNotFoundError(
            "That folder has no server.properties yet. Start the server once so it writes one, "
            "stop it, and then harden it.")
    props = server_properties(folder)
    password = strong_password()
    wanted = list(SAFE_SERVER_SETTINGS) + [("rcon.password", password)]
    changes = []
    for key, new in wanted:
        now = props.get(key, "")
        if now == new:
            continue
        changes.append({"key": key, "now": now, "new": new})
    return {"changes": changes, "password": password}


def apply_server_hardening(server_folder, plan, emit=None):
    """Write the planned values into server.properties, keeping a backup copy first.

    Comments and settings hardening does not touch stay as they are. Returns the backup path.
    """
    say = emit if emit is not None else (lambda _line: None)
    folder = os.path.expanduser(server_folder)
    path = os.path.join(folder, "server.properties")
    if not os.path.isfile(path):
        raise FileNotFoundError("There is no server.properties in that folder.")
    backup = os.path.join(
        folder, SERVER_PROPERTIES_BACKUP.format(time.strftime("%Y%m%d-%H%M%S")))
    shutil.copy2(path, backup)
    say(f"Kept the old settings in {backup}")

    wanted = {change["key"]: change["new"] for change in plan.get("changes", [])}
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()
    for index, raw in enumerate(lines):
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key = line.split("=", 1)[0].strip()
        if key in wanted:
            lines[index] = f"{key}={wanted.pop(key)}"
    for key, value in wanted.items():
        lines.append(f"{key}={value}")

    part = path + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    os.replace(part, path)

    for change in plan.get("changes", []):
        say(f"{change['key']}: {change['now'] or '(not set)'} → {change['new']}")
    say("The new settings are saved. Restart the server for them to apply.")
    log_action("harden", "Made the Minecraft server safer: "
                         + ", ".join(change["key"] for change in plan.get("changes", [])))
    return backup


# ------------------------------------------------ editing the server settings

SERVER_SETTINGS_FIELDS = (
    {"key": "motd", "label": "Message of the day", "kind": "text",
     "default": "A Minecraft Server"},
    {"key": "max-players", "label": "Maximum players", "kind": "number",
     "min": 1, "max": 100, "default": "20"},
    {"key": "view-distance", "label": "View distance", "kind": "number",
     "min": 3, "max": 32, "default": "10"},
    {"key": "difficulty", "label": "Difficulty", "kind": "choice",
     "choices": ("peaceful", "easy", "normal", "hard"), "default": "easy"},
    {"key": "gamemode", "label": "Gamemode", "kind": "choice",
     "choices": ("survival", "creative", "adventure", "spectator"), "default": "survival"},
    {"key": "server-port", "label": "Server port", "kind": "number",
     "min": 1024, "max": 65535, "default": "25565"},
)


def read_server_settings(server_folder):
    """The settings shown for editing, from server.properties with defaults where unset."""
    props = server_properties(server_folder)
    values = {}
    for field in SERVER_SETTINGS_FIELDS:
        values[field["key"]] = props.get(field["key"], field["default"])
    return values


def validate_server_settings(values):
    """Problems with the edited values, said in plain words. An empty list means they are fine."""
    problems = []
    for field in SERVER_SETTINGS_FIELDS:
        value = str(values.get(field["key"], "")).strip()
        if field["kind"] == "number":
            try:
                number = int(value)
            except ValueError:
                problems.append(f"{field['label']} must be a whole number, not “{value}”.")
                continue
            if not field["min"] <= number <= field["max"]:
                problems.append(f"{field['label']} must be between {field['min']} and "
                                f"{field['max']}.")
        elif field["kind"] == "choice":
            if value not in field["choices"]:
                allowed = ", ".join(field["choices"])
                problems.append(f"{field['label']} must be one of: {allowed}.")
    return problems


def save_server_settings(server_folder, values, emit=None):
    """Write only the editable settings back into server.properties, keeping everything else.

    Comments, other settings and the order of the lines stay as they are. Returns the list of
    keys that changed. Refuses when there is no server.properties yet.
    """
    folder = os.path.expanduser(server_folder)
    path = os.path.join(folder, "server.properties")
    if not os.path.isfile(path):
        raise FileNotFoundError(
            "That folder has no server.properties yet. Start the server once so it writes one, "
            "stop it, and then edit the settings.")
    wanted = {field["key"]: str(values.get(field["key"], "")).strip()
              for field in SERVER_SETTINGS_FIELDS}
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()
    changed = []
    for index, raw in enumerate(lines):
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key = line.split("=", 1)[0].strip()
        if key in wanted:
            if lines[index] != f"{key}={wanted[key]}":
                changed.append(key)
            lines[index] = f"{key}={wanted.pop(key)}"
    for key, value in wanted.items():
        lines.append(f"{key}={value}")
        changed.append(key)
    if not changed:
        say = emit if emit is not None else (lambda _line: None)
        say("Nothing to change — the settings are already saved like this.")
        return []
    part = path + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    os.replace(part, path)
    log_action("settings", "Changed the Minecraft server settings: " + ", ".join(changed))
    return changed


# ------------------------------------------------- sharing links (tunnels)

CLOUDFLARED_DIR = os.path.join(os.path.expanduser("~"), ".local", "share", "m73mz")
CLOUDFLARED_ASSETS = {
    "x86_64": "cloudflared-linux-amd64",
    "aarch64": "cloudflared-linux-arm64",
    "armv7l": "cloudflared-linux-arm",
    "i686": "cloudflared-linux-386",
}
CLOUDFLARED_DOWNLOAD = "https://github.com/cloudflare/cloudflared/releases/latest/download/{}"
PUBLIC_ADDRESS_RE = re.compile(r"https://[A-Za-z0-9][A-Za-z0-9-]*\.trycloudflare\.com")


def cloudflared_path():
    """The cloudflared we downloaded before, else one on PATH, else None."""
    downloaded = os.path.join(CLOUDFLARED_DIR, "cloudflared")
    if os.path.isfile(downloaded) and os.access(downloaded, os.X_OK):
        return downloaded
    return shutil.which("cloudflared")


def ensure_cloudflared(emit, progress=None):
    """Download Cloudflare's cloudflared into the user's data folder when it is missing."""
    found = cloudflared_path()
    if found:
        emit(f"Using cloudflared at {found}")
        return found
    asset = CLOUDFLARED_ASSETS.get(os.uname().machine)
    if asset is None:
        raise RuntimeError("There is no cloudflared download for this kind of computer. "
                           "Install it with: sudo apt install cloudflared")
    os.makedirs(CLOUDFLARED_DIR, exist_ok=True)
    target = os.path.join(CLOUDFLARED_DIR, "cloudflared")
    emit("Downloading cloudflared, the program that makes the sharing link…")
    _download(CLOUDFLARED_DOWNLOAD.format(asset), target, emit, progress=progress)
    os.chmod(target, 0o755)
    emit(f"cloudflared is ready at {target}")
    return target


def _reap(proc):
    """Give a stopped process a moment to quit on its own, then make sure it is gone."""
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


class Tunnel:
    """A public Cloudflare quick tunnel in front of one local address."""

    def __init__(self):
        self._proc = None
        self.address = ""

    @property
    def running(self):
        return self._proc is not None and self._proc.poll() is None

    def start(self, local_address, on_line, on_address):
        """Open a tunnel to local_address; on_address gets the public address once it exists."""
        if self.running:
            raise RuntimeError("A sharing link is already on.")
        binary = cloudflared_path()
        if not binary:
            raise RuntimeError("cloudflared is not installed yet.")
        proc = subprocess.Popen(
            [binary, "tunnel", "--url", local_address, "--no-autoupdate"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        self._proc = proc
        self.address = ""

        def pump():
            try:
                for line in proc.stdout:
                    text = line.rstrip("\n")
                    on_line(text)
                    if not self.address:
                        match = PUBLIC_ADDRESS_RE.search(text)
                        if match:
                            self.address = match.group(0)
                            on_address(self.address)
            finally:
                proc.wait()

        threading.Thread(target=pump, daemon=True).start()
        return proc

    def stop(self, on_line=None):
        """Close the tunnel; the public address stops working straight away."""
        proc, self._proc = self._proc, None
        self.address = ""
        if proc is not None and proc.poll() is None:
            proc.terminate()  # cloudflared shuts its connections down on SIGTERM
            threading.Thread(target=_reap, args=(proc,), daemon=True).start()
        if on_line is not None:
            on_line("Sharing stopped. The address no longer works.")


# -------------------------------------------------- minecraft moderation

CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".config", "m73mz")
MODERATION_FILE = "moderation.json"
ACTION_LOG_LIMIT = 300
MODERATION_LOCK = threading.Lock()


def operator_name():
    """The person using the app; kept in the action log next to every change."""
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


def format_time(timestamp):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(timestamp))


def _rcon(server_folder, command, emit=None, strict=False):
    """Send one console command over RCON, showing it and the answer under Details."""
    command = " ".join(str(command).split())
    if emit is not None:
        emit(f"(RCON) {command}")
    reply = rcon_command(server_folder, command)
    if emit is not None:
        emit(reply or "(no reply)")
    if strict and reply_looks_like_error(reply):
        raise RconError(f"The server answered: {reply}")
    return reply


def _moderation_file():
    return os.path.join(CONFIG_DIR, MODERATION_FILE)


def _read_moderation():
    try:
        with open(_moderation_file(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    for key in ("bans", "mutes"):
        if not isinstance(data.get(key), dict):
            data[key] = {}
    if not isinstance(data.get("log"), list):
        data["log"] = []
    return data


def _write_moderation(state):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    path = _moderation_file()
    part = path + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1)
    os.replace(part, path)


def log_action(action, detail, operator=None, when=None):
    """Record one thing done from the app: what, by whom and when."""
    entry = {
        "time": format_time(when if when is not None else time.time()),
        "action": str(action),
        "detail": str(detail),
        "operator": operator or operator_name(),
    }
    with MODERATION_LOCK:
        state = _read_moderation()
        state["log"].append(entry)
        del state["log"][:-ACTION_LOG_LIMIT]
        _write_moderation(state)
    return entry


def read_action_log():
    """Everything the app has done, newest first."""
    with MODERATION_LOCK:
        return list(reversed(_read_moderation()["log"]))


def log_line(entry):
    return f"{entry['time']}  {entry['action']}: {entry['detail']}  (by {entry['operator']})"


def _clean_text(text):
    return " ".join(str(text or "").split())


def _set_moderation_entry(kind, player, until, reason, operator):
    with MODERATION_LOCK:
        state = _read_moderation()
        if until:
            state[kind][player] = {"until": until, "reason": reason, "by": operator}
        else:
            state[kind].pop(player, None)
        _write_moderation(state)


def _drop_moderation_entry(kind, player):
    with MODERATION_LOCK:
        state = _read_moderation()
        if state[kind].pop(player, None) is not None:
            _write_moderation(state)


def _parse_ban_time(text):
    if not isinstance(text, str):
        return None
    text = text.strip()
    if not text or text.lower() == "forever":
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S %z", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.datetime.strptime(text, fmt).timestamp()
        except ValueError:
            continue
    return None


def read_moderation_list(server_folder):
    """Banned players (reason, expiry) and muted players, sorted by name."""
    with MODERATION_LOCK:
        state = _read_moderation()
    rows = []
    bans_path = os.path.join(os.path.expanduser(server_folder), "banned-players.json")
    for entry in _read_json_list(bans_path):
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "").strip()
        if not name:
            continue
        until = _parse_ban_time(entry.get("expires"))
        if until is None:
            stored = state["bans"].get(name) or {}
            until = stored.get("until") or None
        rows.append({
            "kind": "ban",
            "name": name,
            "reason": _clean_text(entry.get("reason")) or "No reason given",
            "until": until,
            "by": _clean_text(entry.get("source")),
        })
    for name, stored in state["mutes"].items():
        rows.append({
            "kind": "mute",
            "name": name,
            "reason": _clean_text(stored.get("reason")) or "No reason given",
            "until": stored.get("until") or None,
            "by": _clean_text(stored.get("by")),
        })
    rows.sort(key=lambda item: (item["kind"], item["name"].lower()))
    return rows


def kick_player(server_folder, player, reason="", operator=None, emit=None):
    player = check_player_name(player)
    reason = _clean_text(reason)
    command = f"kick {player}" + (f" {reason}" if reason else "")
    reply = _rcon(server_folder, command, emit, strict=True)
    log_action("kick", f"{player}" + (f" — {reason}" if reason else ""), operator)
    return reply


def ban_player(server_folder, player, reason="", hours=None, operator=None, emit=None):
    """Ban a player, temporarily when hours is given. Returns when the ban ends, or None."""
    player = check_player_name(player)
    reason = _clean_text(reason)
    operator = operator or operator_name()
    command = f"ban {player}" + (f" {reason}" if reason else "")
    _rcon(server_folder, command, emit, strict=True)
    until = time.time() + float(hours) * 3600 if hours else None
    _set_moderation_entry("bans", player, until, reason, operator)
    detail = f"{player}" + (f" — {reason}" if reason else "")
    detail += f" (until {format_time(until)})" if until else " (until unbanned)"
    log_action("ban", detail, operator)
    return until


def pardon_player(server_folder, player, operator=None, emit=None):
    player = check_player_name(player)
    reply = _rcon(server_folder, f"pardon {player}", emit, strict=True)
    _drop_moderation_entry("bans", player)
    log_action("unban", player, operator)
    return reply


def mute_player(server_folder, player, reason="", hours=None, operator=None, emit=None):
    """Mute a player, temporarily when hours is given. Returns when the mute ends, or None."""
    player = check_player_name(player)
    reason = _clean_text(reason)
    operator = operator or operator_name()
    command = f"mute {player}" + (f" {reason}" if reason else "")
    _rcon(server_folder, command, emit)
    until = time.time() + float(hours) * 3600 if hours else None
    _set_moderation_entry("mutes", player, until, reason, operator)
    detail = f"{player}" + (f" — {reason}" if reason else "")
    detail += f" (until {format_time(until)})" if until else " (until unmuted)"
    log_action("mute", detail, operator)
    return until


def unmute_player(server_folder, player, operator=None, emit=None):
    player = check_player_name(player)
    reply = _rcon(server_folder, f"unmute {player}", emit)
    _drop_moderation_entry("mutes", player)
    log_action("unmute", player, operator)
    return reply


def broadcast(server_folder, message, operator=None, emit=None):
    """Show a message to everyone on the server."""
    message = _clean_text(message)
    if not message:
        raise ValueError("Type the message to announce.")
    reply = _rcon(server_folder, f"say {message}", emit)
    log_action("announce", message, operator)
    return reply


def overdue_moderation():
    """Temporary bans and mutes whose time is up, as (kind, name) pairs."""
    with MODERATION_LOCK:
        state = _read_moderation()
    now = time.time()
    return [
        (kind, name)
        for kind in ("bans", "mutes")
        for name, entry in sorted(state[kind].items())
        if entry.get("until") and entry["until"] <= now
    ]


def expire_moderation(server_folder, operator=None, emit=None):
    """Lift temporary bans and mutes whose time is up. Returns what was lifted."""
    lifted = []
    for kind, name in overdue_moderation():
        if kind == "bans":
            command, action, word = f"pardon {name}", "unban", "unbanned"
        else:
            command, action, word = f"unmute {name}", "unmute", "unmuted"
        try:
            _rcon(server_folder, command, emit)
        except RconError:
            if emit is not None:
                emit(f"Could not run “{command}”: the server is not answering.")
            continue
        _drop_moderation_entry(kind, name)
        log_action(action, f"{name} — time ran out", operator)
        lifted.append(f"{word} {name}")
    return lifted


# ------------------------------------------------------- security checkup

PASS = "pass"
WARN = "warn"
FAIL = "fail"
UFW_DEFAULTS = "/etc/default/ufw"
UFW_RULE_FILES = ("/etc/ufw/user.rules", "/etc/ufw/user6.rules")
SSHD_CONFIG = "/etc/ssh/sshd_config"
UPDATE_TIMEOUT = 180


def _read_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _config_values(path):
    """KEY="value" pairs from a shell-style config file."""
    values = {}
    for line in _read_text(path).splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def firewall_default_policy():
    """DEFAULT_INPUT_POLICY from /etc/default/ufw: DROP, ACCEPT, REJECT or None."""
    return _config_values(UFW_DEFAULTS).get("DEFAULT_INPUT_POLICY")


def firewall_open_ports():
    """Ports ufw lets in from the network, as sorted 'port/proto' strings."""
    found = set()
    for path in UFW_RULE_FILES:
        for line in _read_text(path).splitlines():
            line = line.strip()
            if not line.startswith("-A ufw-user-input") or "-j ACCEPT" not in line:
                continue
            match = re.search(r"-p (\w+)", line)
            proto = match.group(1) if match else "any"
            match = re.search(r"--dport (\d+)", line)
            if match:
                ports = [match.group(1)]
            else:
                match = re.search(r"--dports ([\d,]+)", line)
                ports = match.group(1).split(",") if match else []
            for port in ports:
                found.add(f"{port}/{proto}")
    return sorted(found, key=lambda item: (int(item.split("/")[0]), item))


def folder_permissions(path):
    """(exists, mode) for a folder; mode is None when the folder is not there."""
    try:
        return True, stat.S_IMODE(os.stat(os.path.expanduser(path)).st_mode)
    except OSError:
        return False, None


def ssh_login_settings():
    """(installed, permit_root_login, password_authentication) from sshd_config."""
    if not has_tool("sshd") and not os.path.exists(SSHD_CONFIG):
        return False, None, None
    values = {}
    for line in _read_text(SSHD_CONFIG).splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.replace("=", " ").split()
        if len(parts) >= 2 and parts[0].lower() in ("permitrootlogin", "passwordauthentication"):
            values[parts[0].lower()] = parts[1].lower()
    return (True,
            values.get("permitrootlogin", "prohibit-password"),
            values.get("passwordauthentication", "yes"))


def minecraft_security_settings(server_folder):
    """online-mode and white-list for a server folder, or None when there is no server there."""
    if not server_folder:
        return None
    folder = os.path.expanduser(server_folder)
    if not os.path.isfile(os.path.join(folder, "server.properties")):
        return None
    props = server_properties(folder)
    return {
        "online-mode": props.get("online-mode", "true").strip().lower() == "true",
        "white-list": props.get("white-list", "false").strip().lower() == "true",
    }


def pending_security_updates(timeout=UPDATE_TIMEOUT):
    """How many Debian security updates are waiting, or None when it cannot be told."""
    apt_get = shutil.which("apt-get")
    if not apt_get:
        return None
    try:
        proc = run([apt_get, "-s", "-o", "Debug::NoLocking=1", "upgrade"], timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return sum(1 for line in proc.stdout.splitlines()
               if line.startswith("Inst ") and "security" in line.lower())


def _check(key, title, status, detail, fix=None):
    return {"key": key, "title": title, "status": status, "detail": detail, "fix": fix}


def _page_fix(label, page):
    return {"label": label, "kind": "page", "page": page}


def _command_fix(label, commands):
    return {"label": label, "kind": "command", "commands": [list(c) for c in commands]}


def run_fix_commands(commands, emit=None):
    """Run each fix command as root, showing its output; returns the last exit code."""
    say = emit if emit is not None else (lambda _line: None)
    code = 0
    for command in commands:
        say("$ " + " ".join(command))
        proc = run(list(command), elevated=True, timeout=1800)
        code = report(say, proc)
        if code != 0:
            return code
    return code


def security_checkup(server_folder=None, site_folder=None, emit=None):
    """Run every hardening check and return one result dict per item."""
    def say(line):
        if emit is not None:
            emit(line)

    results = []

    say("Checking the firewall…")
    ufw = shutil.which("ufw")
    enabled = firewall_enabled() if ufw else None
    if not ufw:
        results.append(_check(
            "firewall", "Firewall", FAIL,
            "The firewall program (ufw) is not installed, so nothing is blocking "
            "connections from the network.",
            _command_fix("Install the firewall", [["apt-get", "install", "-y", "ufw"]])))
    elif enabled is False:
        results.append(_check(
            "firewall", "Firewall", FAIL,
            "The firewall is switched off, so everything on this computer is reachable.",
            _command_fix("Turn the firewall on", [["ufw", "--force", "enable"]])))
    elif enabled is None:
        results.append(_check(
            "firewall", "Firewall", WARN,
            "The firewall is installed but its state could not be read."))
    else:
        results.append(_check("firewall", "Firewall", PASS, "The firewall is on."))

    say("Checking the default incoming policy…")
    policy = firewall_default_policy()
    if policy is None:
        results.append(_check(
            "policy", "Default incoming policy", WARN,
            "The default policy could not be read from /etc/default/ufw."))
    elif policy.upper() in ("DROP", "REJECT"):
        results.append(_check(
            "policy", "Default incoming policy", PASS,
            "Incoming connections are refused unless a rule allows them."))
    else:
        results.append(_check(
            "policy", "Default incoming policy", FAIL,
            f"The default is {policy}, so anything may connect from the network.",
            _command_fix("Refuse by default", [["ufw", "default", "deny", "incoming"]])))

    say("Checking which ports are open…")
    ports = firewall_open_ports()
    if not ufw or enabled is False:
        results.append(_check(
            "ports", "Ports open to the network", FAIL,
            "With no firewall running, every port on this computer is reachable from the network.",
            _page_fix("Open Firewall", "firewall")))
    elif not ports:
        results.append(_check(
            "ports", "Ports open to the network", PASS,
            "No port accepts connections from the network."))
    else:
        shown = ", ".join(ports[:8]) + (" …" if len(ports) > 8 else "")
        results.append(_check(
            "ports", "Ports open to the network", WARN,
            f"These ports accept connections: {shown}. Remove any you do not need.",
            _page_fix("Open Firewall", "firewall")))

    say("Checking the website folder…")
    folder = os.path.expanduser(site_folder or default_site_folder())
    exists, mode = folder_permissions(folder)
    if not exists:
        results.append(_check(
            "site", "Website folder permissions", PASS,
            "There is no website folder yet, so there is nothing to protect."))
    elif mode & 0o002:
        results.append(_check(
            "site", "Website folder permissions", FAIL,
            f"Anyone on this computer can change the web pages in {folder}.",
            _command_fix("Make the folder private", [["chmod", "go-w", folder]])))
    elif mode & 0o020:
        results.append(_check(
            "site", "Website folder permissions", WARN,
            f"Other people with an account here can change the web pages in {folder}.",
            _command_fix("Make the folder private", [["chmod", "go-w", folder]])))
    else:
        results.append(_check(
            "site", "Website folder permissions", PASS,
            f"Only you can change the web pages in {folder}."))

    say("Checking the Minecraft server…")
    settings = minecraft_security_settings(server_folder)
    rcon_enabled, rcon_port, rcon_password = (False, 0, "")
    if server_folder:
        rcon_enabled, rcon_port, rcon_password = rcon_settings(server_folder)
    if settings is None:
        results.append(_check(
            "minecraft", "Minecraft server settings", PASS,
            "There is no Minecraft server folder to check."))
        results.append(_check(
            "rcon", "Minecraft RCON", PASS, "There is no Minecraft server to check."))
    else:
        problems = []
        status = PASS
        if not settings["online-mode"]:
            problems.append("online-mode is off, so players are not checked with Mojang and "
                            "anyone can join under any name")
            status = FAIL
        if not settings["white-list"]:
            problems.append("the whitelist is off, so anyone who can reach the server may join")
            status = WARN if status == PASS else status
        if problems:
            results.append(_check(
                "minecraft", "Minecraft server settings", status,
                "In server.properties, " + "; ".join(problems) + ".",
                _page_fix("Open Minecraft server", "server")))
        else:
            results.append(_check(
                "minecraft", "Minecraft server settings", PASS,
                "Online mode and the whitelist are both on."))

        say("Checking RCON…")
        if not rcon_enabled:
            results.append(_check(
                "rcon", "Minecraft RCON", PASS,
                "RCON is switched off, so the server cannot be controlled from the network."))
        elif not rcon_password:
            results.append(_check(
                "rcon", "Minecraft RCON", WARN,
                "RCON is on with no password in server.properties.",
                _page_fix("Open Minecraft server", "server")))
        elif enabled is not True or f"{rcon_port}/tcp" in ports or f"{rcon_port}/udp" in ports:
            results.append(_check(
                "rcon", "Minecraft RCON", FAIL,
                f"RCON on port {rcon_port} can be reached from the network; whoever finds the "
                "password can control the server.",
                _command_fix("Block RCON from outside", [[
                    "/bin/sh", "-c",
                    f"ufw --force delete allow {rcon_port}/tcp || true; "
                    f"ufw deny {rcon_port}/tcp"]])))
        else:
            results.append(_check(
                "rcon", "Minecraft RCON", PASS,
                f"RCON is on, but the firewall does not let anyone outside reach port "
                f"{rcon_port}."))

    say("Checking remote login (SSH)…")
    installed, permit_root, password_auth = ssh_login_settings()
    if not installed:
        results.append(_check(
            "ssh", "Remote login (SSH)", PASS,
            "Remote login is not installed, so nobody can log in from the network."))
    else:
        problems = []
        status = PASS
        if permit_root == "yes":
            problems.append("PermitRootLogin is yes, so the root account can log in from the network")
            status = FAIL
        elif permit_root not in ("no", "prohibit-password"):
            problems.append(f"PermitRootLogin is {permit_root}")
            status = WARN
        if password_auth == "yes":
            problems.append("PasswordAuthentication is yes, so a guessed password is enough")
            status = WARN if status == PASS else status
        if problems:
            results.append(_check(
                "ssh", "Remote login (SSH)", status,
                "In /etc/ssh/sshd_config, " + "; ".join(problems) + "."))
        else:
            results.append(_check(
                "ssh", "Remote login (SSH)", PASS,
                "Root cannot log in over the network and passwords are not accepted."))

    say("Checking for Debian security updates (this can take a moment)…")
    updates = pending_security_updates()
    if updates is None:
        results.append(_check(
            "updates", "Debian security updates", WARN,
            "The list of updates could not be read."))
    elif updates == 0:
        results.append(_check(
            "updates", "Debian security updates", PASS,
            "No security updates are waiting."))
    else:
        word = "update" if updates == 1 else "updates"
        results.append(_check(
            "updates", "Debian security updates", FAIL,
            f"{updates} security {word} {'is' if updates == 1 else 'are'} waiting to be installed.",
            _command_fix("Install the updates", [[
                "/bin/sh", "-c",
                "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade"]])))

    say("Checkup finished.")
    return results


def security_score(results):
    """0–100: a pass counts fully, a warning half, a failure nothing."""
    if not results:
        return 0
    weights = {PASS: 1.0, WARN: 0.5, FAIL: 0.0}
    total = sum(weights.get(item["status"], 0.0) for item in results)
    return int(round(100 * total / len(results)))


# ------------------------------------------------------- sharing a report

REPORT_NAME = "m73mz-report-{}.txt"
RESULT_WORDS = {PASS: "Pass", WARN: "Warning", FAIL: "Fail"}
SCAN_TITLES = {"virus": "Virus scan", "spyware": "Spyware check"}
SCAN_WORDS = {
    "virus": {"clean": "No viruses were found", "found": "Viruses were found"},
    "spyware": {"clean": "Nothing suspicious was found",
                "warn": "The check finished with warnings"},
}


def report_path(folder=None, now=None):
    """Where a new report goes: the home folder, with the date and time in its name."""
    home = os.path.expanduser(folder or "~")
    stamp = time.strftime("%Y-%m-%d-%H%M",
                         time.localtime(now if now is not None else time.time()))
    path = os.path.join(home, REPORT_NAME.format(stamp))
    counter = 2
    while os.path.exists(path):
        path = os.path.join(home, REPORT_NAME.format(f"{stamp}-{counter}"))
        counter += 1
    return path


def _report_scan_line(kind, findings):
    result = findings.get(kind)
    text = SCAN_WORDS[kind].get(result, "Not run since the app was opened")
    when = findings.get(kind + "_at")
    if when:
        text += f" (on {format_time(when)})"
    return f"{SCAN_TITLES[kind]}: {text}."


def security_report_text(results, findings, backups, now=None):
    """The plain text of “Save a report”: what a helper needs to know, and no secrets.

    Only these fields go in: the date, the score, the checks with their result and
    explanation, the last scan summaries and the names, dates and sizes of the backups.
    """
    when = now if now is not None else time.time()
    findings = findings or {}
    lines = ["m73mz security report", f"Date: {format_time(when)}", ""]
    lines.append(f"Score: {security_score(results)} / 100")
    lines.append("")
    lines.append("Checks:")
    if not results:
        lines.append("  The checkup has not been run yet.")
    for item in results or []:
        word = RESULT_WORDS.get(item.get("status"), "Unknown")
        lines.append(f"  [{word}] {item.get('title', '')}: {item.get('detail', '')}")
    lines.append("")
    lines.append("Last scans:")
    lines.append("  " + _report_scan_line("virus", findings))
    lines.append("  " + _report_scan_line("spyware", findings))
    lines.append("")
    if backups:
        lines.append(f"Backups ({len(backups)}):")
        for backup in backups:
            lines.append(f"  {backup['name']} — {backup['created']}, {backup['size_text']}")
    else:
        lines.append("Backups: there are none yet.")
    lines.append("")
    lines.append("This report is safe to send to a helper: it has no passwords, keys or "
                 "tokens in it.")
    return "\n".join(lines) + "\n"


def save_security_report(results, findings, backups, folder=None, now=None):
    """Write the report into the home folder and return where it was saved."""
    path = report_path(folder, now)
    text = security_report_text(results, findings, backups, now)
    part = path + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(part, path)
    return path


# ------------------------------------------------------- file integrity

INTEGRITY_FILE = "integrity.json"
INTEGRITY_LIMIT = 20000


def integrity_file():
    return os.path.join(CONFIG_DIR, INTEGRITY_FILE)


def file_checksums(folder, emit=None):
    """{path inside the folder: sha256} for every regular file under it."""
    folder = os.path.abspath(os.path.expanduser(folder))
    found = {}
    for root, dirs, names in os.walk(folder):
        dirs.sort()
        for name in sorted(names):
            path = os.path.join(root, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            digest = hashlib.sha256()
            try:
                with open(path, "rb") as fh:
                    for chunk in iter(lambda: fh.read(65536), b""):
                        digest.update(chunk)
            except OSError:
                continue
            found[os.path.relpath(path, folder).replace(os.sep, "/")] = digest.hexdigest()
            if len(found) >= INTEGRITY_LIMIT:
                if emit is not None:
                    emit(f"Stopped after {INTEGRITY_LIMIT} files in {folder}: "
                         "the folder is very large.")
                return found
    return found


def read_integrity_baseline():
    """The saved trusted copy: {'made': str, 'folders': {path: {name: hash}}}, or None."""
    try:
        with open(integrity_file(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("folders"), dict):
        return None
    if not isinstance(data.get("made"), str):
        data["made"] = ""
    return data


def integrity_summary():
    """(made, folders, files) for the saved trusted copy, or None when there is none."""
    data = read_integrity_baseline()
    if data is None:
        return None
    folders = [entry for entry in data["folders"].values() if isinstance(entry, dict)]
    return data["made"], len(folders), sum(len(entry) for entry in folders)


def build_integrity_baseline(folders, emit=None):
    """Remember the current checksums of the files in these folders as the trusted state."""
    say = emit if emit is not None else (lambda _line: None)
    state = {"made": format_time(time.time()), "folders": {}}
    for folder in folders:
        path = os.path.abspath(os.path.expanduser(folder))
        if not os.path.isdir(path):
            say(f"Skipping {path}: there is no such folder.")
            continue
        say(f"Reading the files in {path}…")
        state["folders"][path] = file_checksums(path, say)
        say(f"{len(state['folders'][path])} files recorded in {path}")
    os.makedirs(CONFIG_DIR, exist_ok=True)
    part = integrity_file() + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1)
    os.replace(part, integrity_file())
    say(f"Saved the trusted copy of {len(state['folders'])} folder(s).")
    return state


def integrity_changes(folders, emit=None):
    """Compare these folders with the saved trusted copy.

    Returns one dict per difference: {'folder': path, 'path': name, 'kind': added|removed|changed}.
    """
    say = emit if emit is not None else (lambda _line: None)
    baseline = read_integrity_baseline()
    if baseline is None:
        raise RuntimeError("There is no trusted copy of the files yet. Press “Remember how the "
                           "files are now” first.")
    changes = []
    for folder in folders:
        path = os.path.abspath(os.path.expanduser(folder))
        recorded = baseline["folders"].get(path)
        if recorded is None:
            say(f"No trusted copy for {path} yet; press “Remember how the files are now”.")
            continue
        if not os.path.isdir(path):
            say(f"{path} is gone.")
            continue
        say(f"Checking the files in {path}…")
        current = file_checksums(path, say)
        for name in sorted(set(current) - set(recorded)):
            changes.append({"folder": path, "path": name, "kind": "added"})
        for name in sorted(set(recorded) - set(current)):
            changes.append({"folder": path, "path": name, "kind": "removed"})
        for name in sorted(set(current) & set(recorded)):
            if current[name] != recorded[name]:
                changes.append({"folder": path, "path": name, "kind": "changed"})
    say(f"{len(changes)} differences from the trusted copy.")
    return changes


# --------------------------------------------------------- app updates

APP_VERSION = "1.0.0"           # keep in step with VERSION in build-deb.sh
GITHUB_REPO = "orbit-cyber/m73mz"
RELEASES_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
RELEASES_PAGE = f"https://github.com/{GITHUB_REPO}/releases"
UPDATE_FILE = "update-check.json"
UPDATE_CHECK_SECONDS = 24 * 60 * 60


def installed_version():
    """The version of this copy: what dpkg installed, else the one built into the app."""
    if has_tool("dpkg-query"):
        try:
            proc = run(["dpkg-query", "-W", "-f=${Version}", "m73mz"], timeout=20)
            name = (proc.stdout or "").strip()
            if proc.returncode == 0 and name:
                return name
        except (OSError, subprocess.SubprocessError):
            pass
    return APP_VERSION


def version_numbers(text):
    """The numbers in a version string, so 1.10 is newer than 1.9; 'v1.2.0' becomes (1, 2, 0)."""
    return tuple(int(part) for part in re.findall(r"\d+", str(text or "")))


def is_newer(candidate, current):
    """True when version candidate is newer than current."""
    left = version_numbers(candidate)
    right = version_numbers(current)
    if not left or not right:
        return False
    width = max(len(left), len(right))
    return left + (0,) * (width - len(left)) > right + (0,) * (width - len(right))


def update_file():
    return os.path.join(CONFIG_DIR, UPDATE_FILE)


def read_update_cache():
    """The result of the last check: {'time': epoch, 'version', 'date', 'page', 'deb_url',
    'deb_name'}, or None when there has never been one."""
    try:
        with open(update_file(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("time"), (int, float)):
        return None
    for key in ("version", "date", "page", "deb_url", "deb_name"):
        if not isinstance(data.get(key), str):
            data[key] = ""
    return data


def save_update_cache(data):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    part = update_file() + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
    os.replace(part, update_file())


def latest_release(emit=None):
    """The newest published release on the project's GitHub page."""
    say = emit if emit is not None else (lambda _line: None)
    say(f"Looking up the newest release at {RELEASES_API}")
    request = urllib.request.Request(RELEASES_API, headers={
        "User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            data = json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise RuntimeError("There are no published releases yet, so there is nothing to "
                               "compare this copy with.") from exc
        raise RuntimeError(f"GitHub answered with error {exc.code}.") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError("Could not reach GitHub. Check the internet connection, then try "
                           "again.") from exc
    version = str(data.get("tag_name") or data.get("name") or "").strip().lstrip("vV")
    if not version:
        raise RuntimeError("The newest release on GitHub has no version number.")
    deb = {}
    for asset in data.get("assets") or []:
        if str(asset.get("name") or "").endswith(".deb"):
            deb = asset
            break
    release = {
        "version": version,
        "date": str(data.get("published_at") or ""),
        "page": str(data.get("html_url") or RELEASES_PAGE),
        "deb_url": str(deb.get("browser_download_url") or ""),
        "deb_name": os.path.basename(str(deb.get("name") or "")),
    }
    say(f"Newest release: {version}" + (f" ({release['date'][:10]})" if release["date"] else ""))
    return release


def check_for_update(emit=None, force=False):
    """Compare this copy with the newest release, asking GitHub at most once a day.

    Returns {'current', 'latest', 'date', 'page', 'deb_url', 'deb_name', 'newer',
    'checked_at', 'from_cache'}. With force=True the day-old answer is ignored.
    """
    say = emit if emit is not None else (lambda _line: None)
    current = installed_version()
    cache = read_update_cache()
    now = time.time()
    from_cache = False
    if cache and not force and now - cache["time"] < UPDATE_CHECK_SECONDS:
        release = {key: cache[key] for key in ("version", "date", "page", "deb_url", "deb_name")}
        checked_at = cache["time"]
        from_cache = True
        say("Using the answer from the last check, which was less than a day ago.")
    else:
        release = latest_release(say)
        checked_at = now
        save_update_cache({"time": now, **release})
    say(f"This copy is {current}; the newest release is {release['version']}.")
    return {
        "current": current,
        "latest": release["version"],
        "date": release["date"],
        "page": release["page"],
        "deb_url": release["deb_url"],
        "deb_name": release["deb_name"],
        "newer": is_newer(release["version"], current),
        "checked_at": checked_at,
        "from_cache": from_cache,
    }


def release_date(text):
    """A GitHub timestamp as plain words: '2026-12-20T10:11:12Z' becomes '20 December 2026'."""
    try:
        when = datetime.datetime.strptime(str(text or "")[:10], "%Y-%m-%d")
    except ValueError:
        return ""
    return f"{when.day} {when.strftime('%B %Y')}"


def downloads_folder():
    """Where a downloaded .deb goes: ~/Downloads, made when it is not there yet."""
    folder = os.path.join(os.path.expanduser("~"), "Downloads")
    os.makedirs(folder, exist_ok=True)
    return folder


def download_update(deb_url, deb_name="", emit=None, progress=None):
    """Save the newest release's .deb into ~/Downloads and return its path."""
    if not deb_url.startswith("https://"):
        raise RuntimeError("This release does not have a .deb file to download. Open its page "
                           "on GitHub instead.")
    name = os.path.basename(deb_name or "") or os.path.basename(
        urllib.parse.urlparse(deb_url).path) or "m73mz.deb"
    if not name.endswith(".deb"):
        name += ".deb"
    target = os.path.join(downloads_folder(), name)
    download = emit if emit is not None else (lambda _line: None)
    _download(deb_url, target, download, progress=progress)
    download(f"Saved {target}")
    return target


def _open_with_desktop(path, what):
    opener = shutil.which("xdg-open") or shutil.which("gio")
    if not opener:
        raise RuntimeError(f"There is no program here to open a {what}.")
    argv = [opener, path] if os.path.basename(opener) == "xdg-open" else [opener, "open", path]
    subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def open_folder(path):
    """Show a folder in the desktop's file manager."""
    _open_with_desktop(path, "folder")


def open_file(path):
    """Open a file in the desktop's usual program for it (a text editor for a report)."""
    _open_with_desktop(path, "file")


# ---------------------------------------------------- intrusion blocking

DATA_DIR = os.path.join(os.path.expanduser("~"), ".local", "share", "m73mz")
ACCESS_LOG_FILE = "website-access.log"
FAIL2BAN_CONF = "/etc/fail2ban/jail.conf"
FAIL2BAN_JAIL_DIR = "/etc/fail2ban/jail.d"
FAIL2BAN_JAIL_FILE = os.path.join(FAIL2BAN_JAIL_DIR, "m73mz.local")
FAIL2BAN_FILTER_FILE = "/etc/fail2ban/filter.d/m73mz-website.conf"
INTRUSION_JAILS = (("sshd", "Remote login (SSH)"), ("m73mz-website", "My website"))

FAIL2BAN_FILTER_TEXT = (
    "# Written by m73mz: counts the wrong password and not-found answers of the website\n"
    "# this app serves, so a computer that keeps asking for pages it may not have is blocked.\n"
    "[Definition]\n"
    "failregex = ^<HOST> - - \\[[^]]*\\] \"[^\"]*\" (?:401|403|404)\\b\n"
    "ignoreregex =\n"
)

# One root script gathers everything the panel shows, so a look costs one password prompt.
FAIL2BAN_SCRIPT = r"""set +e
echo '@@client'
command -v fail2ban-client
echo '@@status'
fail2ban-client status 2>&1
for jail in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' '); do
    echo "@@jail $jail"
    fail2ban-client status "$jail" 2>&1
done
echo '@@expiry'
python3 - <<'PY'
import json
try:
    import sqlite3
    con = sqlite3.connect('file:/var/lib/fail2ban/fail2ban.sqlite3?mode=ro', uri=True)
    ends = {}
    for jail, ip, started, length in con.execute('select jail, ip, timeofban, bantime from bans'):
        if started is None:
            continue
        length = 0 if length is None else int(length)
        ends['%s|%s' % (jail, ip)] = None if length < 0 else int(started) + length
    print(json.dumps(ends))
except Exception:
    print('{}')
PY
echo '@@end'
"""


def website_access_log():
    """The file the website server writes each visit to, and that fail2ban watches."""
    return os.path.join(DATA_DIR, ACCESS_LOG_FILE)


def ensure_access_log():
    """Make the access log exist, because a jail will not start while its log file is missing."""
    os.makedirs(DATA_DIR, exist_ok=True)
    path = website_access_log()
    if not os.path.exists(path):
        with open(path, "a", encoding="utf-8"):
            pass
    return path


def _enabled_flags(text):
    """{section: True/False} from the “enabled = …” lines of a fail2ban config file."""
    flags = {}
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if section and "=" in line:
            key, value = line.split("=", 1)
            if key.strip().lower() == "enabled":
                flags[section] = value.strip().lower() in ("true", "yes", "1", "on")
    return flags


def intrusion_jail_flags():
    """Which of the two jails are on, read the way fail2ban reads its files: last one wins."""
    flags = {name: False for name, _label in INTRUSION_JAILS}
    paths = [FAIL2BAN_CONF]
    try:
        paths += [os.path.join(FAIL2BAN_JAIL_DIR, name)
                  for name in sorted(os.listdir(FAIL2BAN_JAIL_DIR)) if name.endswith(".conf")]
    except OSError:
        pass
    paths += [os.path.join(os.path.dirname(FAIL2BAN_JAIL_DIR), "jail.local"), FAIL2BAN_JAIL_FILE]
    for path in paths:
        for section, value in _enabled_flags(_read_text(path)).items():
            if section in flags:
                flags[section] = value
    return flags


def _fail2ban_jail_text(flags):
    """The jail file the panel keeps up to date: watching the SSH login and the website."""
    log_path = ensure_access_log()
    lines = [
        "# Written by m73mz — the Intrusion blocking panel keeps this file up to date.",
        "",
        "[sshd]",
        "enabled = {}".format("true" if flags.get("sshd") else "false"),
        "findtime = 10m",
        "maxretry = 5",
        "bantime = 1h",
        "",
        "[m73mz-website]",
        "enabled = {}".format("true" if flags.get("m73mz-website") else "false"),
        "filter = m73mz-website",
        "logpath = {}".format(log_path),
        "findtime = 10m",
        "maxretry = 10",
        "bantime = 1h",
    ]
    return "\n".join(lines) + "\n"


def _split_sections(text):
    """Split the root script's answer on its @@ markers."""
    sections = []
    marker, body = None, []
    for line in text.splitlines():
        if line.startswith("@@"):
            if marker is not None:
                sections.append((marker, "\n".join(body)))
            marker, body = line[2:].strip(), []
        elif marker is not None:
            body.append(line)
    if marker is not None:
        sections.append((marker, "\n".join(body)))
    return sections


def _jail_numbers(text):
    """The banned addresses and the wrong-try count from one jail's status answer."""
    banned, failed = [], None
    for line in text.splitlines():
        plain = line.strip().lstrip("|-` ").strip()
        if plain.startswith("Total failed:"):
            value = plain.split(":", 1)[1].strip()
            failed = int(value) if value.isdigit() else None
        elif plain.startswith("Banned IP list:"):
            banned = plain.split(":", 1)[1].split()
    return {"banned": banned, "failed": failed}


def parse_fail2ban_report(text):
    """Turn the root script's answer into what the panel shows."""
    installed, running = False, False
    blocks, expiry = {}, {}
    for marker, chunk in _split_sections(text):
        if marker == "client":
            installed = chunk.strip().startswith("/")
        elif marker == "status":
            running = "Jail list:" in chunk
        elif marker.startswith("jail "):
            blocks[marker[5:].strip()] = _jail_numbers(chunk)
        elif marker == "expiry":
            try:
                expiry = json.loads(chunk.strip() or "{}")
            except ValueError:
                expiry = {}
    jails = {name: {"enabled": False, "banned": [], "failed": None}
             for name, _label in INTRUSION_JAILS}
    for name, numbers in blocks.items():
        jails[name] = {
            "enabled": True,
            "banned": [{"ip": ip, "until": expiry.get("{}|{}".format(name, ip))}
                       for ip in numbers["banned"]],
            "failed": numbers["failed"],
        }
    return {"installed": installed, "running": running, "jails": jails}


def fail2ban_report(emit=None):
    """Ask fail2ban what it watches and blocks, and what it blocked before, in one prompt."""
    say = emit if emit is not None else (lambda _line: None)
    if not has_tool("fail2ban-client"):
        say("fail2ban is not installed.")
        return {"installed": False, "running": False,
                "jails": {name: {"enabled": False, "banned": [], "failed": None}
                          for name, _label in INTRUSION_JAILS}}
    say("$ fail2ban-client status")
    proc = run(["/bin/sh", "-c", FAIL2BAN_SCRIPT], elevated=True, timeout=120)
    output = (proc.stdout or "") + (proc.stderr or "")
    if "@@client" not in output:
        raise RuntimeError((proc.stderr or "").strip() or
                           "fail2ban could not be asked. Please enter your password when the "
                           "window asks for it.")
    report = parse_fail2ban_report(output)
    labels = dict(INTRUSION_JAILS)
    for name, info in report["jails"].items():
        say("{}: {}, {} blocked".format(labels.get(name, name),
                                        "on" if info["enabled"] else "off",
                                        len(info["banned"])))
        for ban in info["banned"]:
            until = format_time(ban["until"]) if ban["until"] else "no end time"
            say("  {} until {}".format(ban["ip"], until))
    return report


def _run_elevated_script(script, args=(), emit=None, timeout=300):
    """Run one shell script as root, printing everything it says; returns its exit code."""
    say = emit if emit is not None else (lambda _line: None)
    proc = run(["/bin/sh", "-c", script, "sh", *args], elevated=True, timeout=timeout)
    for line in (proc.stdout or "").splitlines() + (proc.stderr or "").splitlines():
        say(line)
    say("[exit code {}]".format(proc.returncode))
    return proc.returncode


def write_intrusion_settings(flags, emit=None):
    """Save the two jails and switch them on or off; returns the exit code."""
    say = emit if emit is not None else (lambda _line: None)
    work = tempfile.mkdtemp(prefix="m73mz-fail2ban-")
    try:
        jail_tmp = os.path.join(work, "m73mz.local")
        filter_tmp = os.path.join(work, "m73mz-website.conf")
        with open(jail_tmp, "w", encoding="utf-8") as fh:
            fh.write(_fail2ban_jail_text(flags))
        with open(filter_tmp, "w", encoding="utf-8") as fh:
            fh.write(FAIL2BAN_FILTER_TEXT)
        say("Watching the website visits in {}".format(ensure_access_log()))
        script = (
            "set -e\n"
            'install -m 0644 "$1" ' + FAIL2BAN_JAIL_FILE + "\n"
            'install -m 0644 "$2" ' + FAIL2BAN_FILTER_FILE + "\n"
            "systemctl enable fail2ban >/dev/null 2>&1 || true\n"
            "if fail2ban-client ping >/dev/null 2>&1; then fail2ban-client reload; "
            "else systemctl restart fail2ban || service fail2ban restart; fi\n"
        )
        return _run_elevated_script(script, (jail_tmp, filter_tmp), say, timeout=180)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def install_intrusion_blocking(emit=None):
    """Install fail2ban, then turn on the SSH and website jails. Returns the exit code."""
    say = emit if emit is not None else (lambda _line: None)
    say("Installing fail2ban, the program that blocks computers which keep trying…")
    code = _run_elevated_script(
        "DEBIAN_FRONTEND=noninteractive apt-get install -y fail2ban\n", (), say, timeout=1800)
    if code != 0:
        say("fail2ban could not be installed. Check the details, then try again.")
        return code
    return write_intrusion_settings({"sshd": True, "m73mz-website": True}, say)


def check_jail(name):
    """One of the two jails the app knows how to watch."""
    if name not in dict(INTRUSION_JAILS):
        raise ValueError("Unknown watcher: {}".format(name))
    return name


def check_ip(text):
    """A tidy IPv4 or IPv6 address, or a ValueError saying what to type."""
    text = (text or "").strip()
    if not text:
        raise ValueError("Type the address to block, for example 203.0.113.9")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise ValueError("“{}” is not an address. It should look like 203.0.113.9.".format(
            text)) from exc


def _fail2ban_client(args, emit=None):
    """Run fail2ban-client as root; returns (exit code, its answer)."""
    say = emit if emit is not None else (lambda _line: None)
    client = _require("fail2ban-client", "fail2ban")
    say("$ fail2ban-client " + " ".join(args))
    proc = run([client, *args], elevated=True, timeout=120)
    for line in (proc.stdout or "").splitlines() + (proc.stderr or "").splitlines():
        say(line)
    say("[exit code {}]".format(proc.returncode))
    return proc.returncode, ((proc.stdout or "") + (proc.stderr or "")).strip()


def fail2ban_ban(ip, jail, emit=None):
    """Block one address by hand. Returns (exit code, fail2ban's answer)."""
    return _fail2ban_client(["set", check_jail(jail), "banip", check_ip(ip)], emit)


def fail2ban_unban(ip, jail, emit=None):
    """Let one address in again. Returns (exit code, fail2ban's answer)."""
    return _fail2ban_client(["set", check_jail(jail), "unbanip", check_ip(ip)], emit)


# ------------------------------------------------------------- backups

BACKUP_DIR = os.path.join(os.path.expanduser("~"), "Backups")
BACKUP_KEEP = 5
BACKUP_PREFIX = "m73mz-backup-"
BACKUP_MANIFEST = "backup.json"


def backup_folder():
    """Where the .tar.gz files go: ~/Backups, made when the first one is written."""
    return BACKUP_DIR


def _backup_size_text(size):
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


def list_backups():
    """The backups on disk, newest first: name, date, size and the file it lives in."""
    folder = backup_folder()
    items = []
    try:
        names = os.listdir(folder)
    except OSError:
        return items
    for name in names:
        if not (name.startswith(BACKUP_PREFIX) and name.endswith(".tar.gz")):
            continue
        path = os.path.join(folder, name)
        try:
            info = os.stat(path)
        except OSError:
            continue
        items.append({
            "path": path,
            "name": name,
            "created": format_time(info.st_mtime),
            "when": info.st_mtime,
            "size": info.st_size,
            "size_text": _backup_size_text(info.st_size),
        })
    items.sort(key=lambda item: item["when"], reverse=True)
    return items


def _prune_backups(emit):
    """Keep only the newest backups, as the page promises."""
    for old in list_backups()[BACKUP_KEEP:]:
        try:
            os.remove(old["path"])
        except OSError as exc:
            emit(f"Could not remove the old backup {old['name']}: {exc}")
            continue
        emit(f"Removed the oldest backup {old['name']} (only the {BACKUP_KEEP} newest are kept).")


def _folder_size(folder):
    total = 0
    for root, _dirs, files in os.walk(folder):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return total


def create_backup(site_folder, server_folder, emit, operator=None):
    """Pack the website folder and the Minecraft server folder into one dated .tar.gz.

    Returns the path of the new backup. The two folders go in as website/ and minecraft/,
    and a small backup.json says where they came from so a restore knows where to put them.
    """
    folder = backup_folder()
    os.makedirs(folder, exist_ok=True)
    stamp = time.strftime("%Y-%m-%d-%H%M%S", time.localtime())
    path = os.path.join(folder, f"{BACKUP_PREFIX}{stamp}.tar.gz")
    counter = 2
    while os.path.exists(path):
        path = os.path.join(folder, f"{BACKUP_PREFIX}{stamp}-{counter}.tar.gz")
        counter += 1

    site = os.path.abspath(os.path.expanduser(site_folder)) if site_folder else ""
    server = os.path.abspath(os.path.expanduser(server_folder)) if server_folder else ""
    sources = [("website", site), ("minecraft", server)]
    if not any(source and os.path.isdir(source) for _name, source in sources):
        raise RuntimeError("There is no website folder and no Minecraft server folder to save yet.")

    manifest = {
        "created": format_time(time.time()),
        "operator": operator or operator_name(),
        "website": site,
        "minecraft": server,
    }
    emit(f"Writing {path}")
    with tarfile.open(path, "w:gz") as tar:
        for name, source in sources:
            if not source:
                continue
            if not os.path.isdir(source):
                emit(f"There is no {name} folder at {source} yet, so it is left out.")
                continue
            emit(f"Adding the {name} folder {source} ({_backup_size_text(_folder_size(source))})…")
            tar.add(source, arcname=name)
        data = json.dumps(manifest, indent=1).encode("utf-8")
        info = tarfile.TarInfo(BACKUP_MANIFEST)
        info.size = len(data)
        info.mtime = int(time.time())
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(data))
    size = os.path.getsize(path)
    emit(f"Saved {path} ({_backup_size_text(size)})")
    log_action("backup", f"Saved {os.path.basename(path)} ({_backup_size_text(size)})", operator)
    _prune_backups(emit)
    return path


def read_backup_manifest(path):
    """The backup.json stored in a backup: when it was made and which folders it holds."""
    try:
        with tarfile.open(path, "r:gz") as tar:
            member = tar.extractfile(BACKUP_MANIFEST)
            if member is None:
                return {}
            data = json.loads(member.read().decode("utf-8"))
    except (OSError, ValueError, tarfile.TarError):
        return {}
    return data if isinstance(data, dict) else {}


def restore_backup(path, site_folder=None, server_folder=None, emit=None, operator=None):
    """Put a backup's files back into the folders it was made from. Returns how many went back.

    The folders recorded in the backup are used unless the caller passes others.
    """
    say = emit if emit is not None else (lambda _line: None)
    manifest = read_backup_manifest(path)
    targets = {
        "website": site_folder or manifest.get("website") or "",
        "minecraft": server_folder or manifest.get("minecraft") or "",
    }
    say(f"Reading {path}")
    counts = {}
    with tempfile.TemporaryDirectory(prefix="m73mz-restore-") as work:
        try:
            with tarfile.open(path, "r:gz") as tar:
                tar.extractall(work, filter="data")
        except (OSError, tarfile.TarError) as exc:
            raise RuntimeError(f"That backup cannot be read: {exc}") from exc
        for name, target in targets.items():
            source = os.path.join(work, name)
            if not os.path.isdir(source):
                say(f"The backup has no {name} folder, so it is skipped.")
                continue
            if not target:
                say(f"There is no {name} folder to put the files back into, so it is skipped.")
                continue
            target = os.path.abspath(os.path.expanduser(target))
            os.makedirs(target, exist_ok=True)
            files = sum(len(names) for _root, _dirs, names in os.walk(source))
            say(f"Putting {files} file(s) back into {target}…")
            shutil.copytree(source, target, dirs_exist_ok=True)
            counts[name] = files
    detail = ", ".join(f"{counts[name]} {name} file(s)" for name in ("website", "minecraft")
                       if name in counts) or "nothing"
    say(f"Restored {os.path.basename(path)}: {detail}.")
    log_action("restore", f"{os.path.basename(path)} — {detail}", operator)
    return counts


# -------------------------------------------------------------- storage

LOW_SPACE_BYTES = 2 * 1024 ** 3
LOW_SPACE_PERCENT = 10.0


def format_size(size):
    """Bytes in plain units: 512 B, 4.2 KB, 12.4 MB, 1.3 GB, 2.0 TB."""
    size = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def storage_is_low(free, total):
    """True when less than 2 GB remain or less than ten percent of the disk is left."""
    return free < LOW_SPACE_BYTES or (total > 0 and free < total * LOW_SPACE_PERCENT / 100.0)


def storage_report(folder):
    """Free room on the disk holding a folder, and how much space that folder takes up.

    A folder that is not there yet is looked up from its nearest parent that exists,
    so the panel still says how much room is left on its disk.
    """
    path = os.path.abspath(os.path.expanduser(folder or "~"))
    probe = path
    while not os.path.exists(probe):
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    try:
        usage = shutil.disk_usage(probe)
    except OSError as exc:
        raise RuntimeError(f"The free space on the disk holding {path} could not be read: {exc}") from exc
    exists = os.path.isdir(path)
    size = _folder_size(path) if exists else 0
    total = usage.total
    free = usage.free
    return {
        "folder": path,
        "exists": exists,
        "free": free,
        "total": total,
        "percent": (free / total * 100.0) if total else 0.0,
        "folder_size": size,
        "low": storage_is_low(free, total),
        "free_text": format_size(free),
        "total_text": format_size(total),
        "folder_text": format_size(size),
    }


def describe_storage(report):
    """The storage report in plain words, for the storage panel."""
    folder = report["folder"]
    if report["exists"]:
        text = (f"{report['free_text']} free of {report['total_text']} on the disk holding "
                f"{folder} ({report['percent']:.0f}% free). This folder takes up "
                f"{report['folder_text']}.")
    else:
        text = (f"There is no folder at {folder} yet. The disk holding it has "
                f"{report['free_text']} free of {report['total_text']} "
                f"({report['percent']:.0f}% free).")
    if report["low"]:
        if report["free"] < LOW_SPACE_BYTES:
            text += " Less than 2 GB is left, so free some space soon."
        else:
            text += " Less than a tenth of the disk is left, so free some space soon."
    return text


# ------------------------------------------------------------- schedule

SCHEDULE_FILE = "schedule.json"
SCHEDULE_JOB_ORDER = ("scan", "checkup", "backup")
SCHEDULE_JOB_NAMES = {"scan": "Virus scan", "checkup": "Security checkup", "backup": "Backup"}
WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
WEEKDAY_UNITS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
SCHEDULE_TIME_RE = re.compile(r"^(\d{1,2}):(\d{2})$")
TIMER_UNIT = "m73mz-schedule"
SYSTEMD_USER_DIR = os.path.join(os.path.expanduser("~"), ".config", "systemd", "user")


def schedule_file():
    return os.path.join(CONFIG_DIR, SCHEDULE_FILE)


def default_schedule():
    return {
        "enabled": False,
        "frequency": "weekly",
        "weekday": 0,
        "time": "03:00",
        "jobs": {job: True for job in SCHEDULE_JOB_ORDER},
        "notify": False,
        "last": {},
        "next": "",
        "site_folder": "",
        "server_folder": "",
    }


def parse_schedule_time(text):
    """(hour, minute) from "HH:MM"; raises ValueError in plain words when it is not a time."""
    match = SCHEDULE_TIME_RE.match(str(text or "").strip())
    if not match:
        raise ValueError("Please type the time as HH:MM, for example 03:30.")
    hour, minute = int(match.group(1)), int(match.group(2))
    if not 0 <= hour <= 23:
        raise ValueError("The hour has to be between 00 and 23.")
    if not 0 <= minute <= 59:
        raise ValueError("The minutes have to be between 00 and 59.")
    return hour, minute


def read_schedule():
    """The saved schedule, with defaults for anything missing or not understood."""
    state = default_schedule()
    try:
        with open(schedule_file(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return state
    if not isinstance(data, dict):
        return state
    state["enabled"] = bool(data.get("enabled"))
    state["notify"] = bool(data.get("notify"))
    if data.get("frequency") in ("daily", "weekly"):
        state["frequency"] = data["frequency"]
    try:
        weekday = int(data.get("weekday", 0))
        if 0 <= weekday <= 6:
            state["weekday"] = weekday
    except (TypeError, ValueError):
        pass
    try:
        parse_schedule_time(data.get("time"))
        state["time"] = str(data["time"]).strip()
    except ValueError:
        pass
    jobs = data.get("jobs")
    if isinstance(jobs, dict):
        state["jobs"] = {job: bool(jobs.get(job, True)) for job in SCHEDULE_JOB_ORDER}
    last = data.get("last")
    if isinstance(last, dict):
        state["last"] = {job: entry for job, entry in last.items()
                         if job in SCHEDULE_JOB_ORDER and isinstance(entry, dict)}
    for key in ("next", "site_folder", "server_folder"):
        if isinstance(data.get(key), str):
            state[key] = data[key]
    return state


def write_schedule(state):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    part = schedule_file() + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1)
    os.replace(part, schedule_file())


def schedule_jobs(state):
    """The ticked jobs, in the order they run."""
    return [job for job in SCHEDULE_JOB_ORDER if state.get("jobs", {}).get(job)]


def schedule_next_run(state, now=None):
    """When the schedule runs next, as a datetime; None when it is switched off."""
    if not state.get("enabled") or not schedule_jobs(state):
        return None
    try:
        hour, minute = parse_schedule_time(state.get("time"))
    except ValueError:
        return None
    now = now or datetime.datetime.now()
    moment = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if state.get("frequency") == "daily":
        return moment if moment > now else moment + datetime.timedelta(days=1)
    try:
        weekday = int(state.get("weekday", 0))
    except (TypeError, ValueError):
        weekday = 0
    moment += datetime.timedelta(days=(weekday - now.weekday()) % 7)
    if moment <= now:
        moment += datetime.timedelta(days=7)
    return moment


def schedule_next_text(state, now=None):
    """The next run as an ISO timestamp, or "" when nothing is scheduled."""
    moment = schedule_next_run(state, now)
    return moment.isoformat(timespec="seconds") if moment else ""


def describe_next_run(state, now=None):
    """When it runs next, in plain words, for the page and the status line."""
    if not state.get("enabled"):
        return "Automatic care is off."
    if not schedule_jobs(state):
        return "Off: nothing is ticked in “What it does”."
    moment = schedule_next_run(state, now)
    if moment is None:
        return "Off: the time is not a valid time of day."
    now = now or datetime.datetime.now()
    days = (moment.date() - now.date()).days
    if days == 0:
        day = f"today at {moment:%H:%M}"
    elif days == 1:
        day = f"tomorrow at {moment:%H:%M}"
    elif days < 7:
        day = f"on {moment:%A} at {moment:%H:%M}"
    else:
        day = f"on {moment:%A} {moment.day} {moment:%B} at {moment:%H:%M}"
    return f"Next run: {day}."


def save_schedule(state, now=None):
    """Store the settings and work out when the next run is."""
    state["next"] = schedule_next_text(state, now)
    write_schedule(state)
    return state


def schedule_due(state, now=None):
    """True when the jobs are switched on and their time has come."""
    if not state.get("enabled") or not schedule_jobs(state):
        return False
    text = state.get("next") or ""
    if not text:
        return False
    try:
        moment = datetime.datetime.fromisoformat(text)
    except ValueError:
        return False
    return moment <= (now or datetime.datetime.now())


def record_schedule_run(state, results, now=None):
    """Remember how each job went and work out the next run."""
    last = dict(state.get("last") or {})
    last.update(results or {})
    state["last"] = last
    return save_schedule(state, now)


def _run_schedule_job(job, site_folder, server_folder, say):
    """Run one job. Returns (worked, a sentence about how it went)."""
    if job == "scan":
        code = scan([os.path.expanduser("~")], say, quarantine=True)
        if code == 0:
            return True, "No viruses were found."
        if code == 1:
            return True, "Viruses were found and moved to a safe place."
        return False, "The scan could not finish."
    if job == "checkup":
        results = security_checkup(server_folder, site_folder, say)
        score = security_score(results)
        failed = [item["title"] for item in results if item["status"] == FAIL]
        warned = [item["title"] for item in results if item["status"] == WARN]
        if failed:
            return False, (f"Score {score} / 100. Needs a look: {', '.join(failed[:3])}.")
        if warned:
            return True, f"Score {score} / 100, with a warning about {', '.join(warned[:3])}."
        return True, f"Score {score} / 100. Everything passed."
    if job == "backup":
        path = create_backup(site_folder, server_folder, say)
        return True, f"Saved {os.path.basename(path)}."
    raise ValueError(f"unknown scheduled job: {job}")


def run_scheduled_jobs(jobs, site_folder, server_folder, emit=None):
    """Run the given jobs now and return {job: {'when', 'ok', 'detail'}}."""
    say = emit if emit is not None else (lambda _line: None)
    results = {}
    for job in SCHEDULE_JOB_ORDER:
        if job not in jobs:
            continue
        say(f"Running the {SCHEDULE_JOB_NAMES[job].lower()}…")
        try:
            worked, detail = _run_schedule_job(job, site_folder, server_folder, say)
        except Exception as exc:  # one job failing must not stop the others
            worked, detail = False, f"It could not run: {exc}"
        results[job] = {"when": format_time(time.time()), "ok": worked, "detail": detail}
        say(f"{SCHEDULE_JOB_NAMES[job]}: {detail}")
    return results


def run_schedule_now(emit=None, now=None):
    """Run the schedule if its time has come: what the app and the timer both call."""
    say = emit if emit is not None else (lambda _line: None)
    state = read_schedule()
    if not schedule_due(state, now):
        say("Nothing is due right now.")
        return {}
    jobs = schedule_jobs(state)
    site = state.get("site_folder") or default_site_folder()
    server = state.get("server_folder") or default_minecraft_folder()
    results = run_scheduled_jobs(jobs, site, server, say)
    record_schedule_run(state, results, now)
    try:
        notify_schedule_run(results, say)
    except Exception as exc:  # a message that cannot be shown must not undo the run
        say(f"The desktop message could not be shown: {exc}")
    return results


# ------------------------------------------------- schedule: systemd timer

def timer_path(suffix):
    return os.path.join(SYSTEMD_USER_DIR, f"{TIMER_UNIT}.{suffix}")


def timer_installed():
    """Whether the background timer that runs the schedule without the window is set up."""
    return os.path.isfile(timer_path("timer"))


def schedule_command():
    """The command the timer runs: this app, in its no-window schedule mode."""
    return f"{shlex.quote(sys.executable)} {shlex.quote(os.path.abspath(__file__))} --run-schedule"


def timer_units(state):
    """(service text, timer text) for the saved schedule."""
    hour, minute = parse_schedule_time(state.get("time"))
    if state.get("frequency") == "daily":
        calendar = f"*-*-* {hour:02d}:{minute:02d}:00"
    else:
        try:
            weekday = int(state.get("weekday", 0))
        except (TypeError, ValueError):
            weekday = 0
        calendar = f"{WEEKDAY_UNITS[weekday % 7]} *-*-* {hour:02d}:{minute:02d}:00"
    service = (
        "[Unit]\n"
        "Description=m73mz scheduled care\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={schedule_command()}\n"
    )
    timer = (
        "[Unit]\n"
        "Description=Run the m73mz schedule\n\n"
        "[Timer]\n"
        f"OnCalendar={calendar}\n"
        "Persistent=true\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    return service, timer


def _systemctl_user(args, emit=None):
    systemctl = _require("systemctl", "systemd")
    proc = run([systemctl, "--user", *args], timeout=60)
    if emit is not None:
        for line in ((proc.stdout or "") + (proc.stderr or "")).splitlines():
            if line.strip():
                emit(line.strip())
    return proc.returncode


def install_timer(state, emit=None):
    """Write and switch on the systemd user timer that runs the schedule without the window."""
    say = emit if emit is not None else (lambda _line: None)
    if not state.get("enabled") or not schedule_jobs(state):
        raise RuntimeError("Turn the schedule on and tick a job first, then the timer can be added.")
    service, timer = timer_units(state)
    os.makedirs(SYSTEMD_USER_DIR, exist_ok=True)
    for suffix, text in (("service", service), ("timer", timer)):
        path = timer_path(suffix)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        say(f"Wrote {path}")
    _systemctl_user(["daemon-reload"], emit)
    code = _systemctl_user(["enable", "--now", f"{TIMER_UNIT}.timer"], emit)
    if code != 0:
        raise RuntimeError("The timer was written but systemd would not switch it on.")
    say("The timer is on: the jobs also run while the window is closed and you are logged in.")
    return timer


def remove_timer(emit=None):
    """Switch the background timer off and remove its files."""
    say = emit if emit is not None else (lambda _line: None)
    if has_tool("systemctl"):
        _systemctl_user(["disable", "--now", f"{TIMER_UNIT}.timer"], emit)
    for suffix in ("timer", "service"):
        path = timer_path(suffix)
        try:
            os.remove(path)
            say(f"Removed {path}")
        except FileNotFoundError:
            pass
        except OSError as exc:
            say(f"Could not remove {path}: {exc}")
    if has_tool("systemctl"):
        _systemctl_user(["daemon-reload"], emit)
    say("The timer is off: the jobs run only while the window is open.")


# ------------------------------------------------------------- autostart

AUTOSTART_CONFIG = "autostart.json"
AUTOSTART_DIR = os.path.join(os.path.expanduser("~"), ".config", "autostart")
AUTOSTART_DESKTOP = "m73mz.desktop"
AUTOSTART_FLAGS = (("website", "--start-website"), ("server", "--start-server"))


def autostart_config_file():
    return os.path.join(CONFIG_DIR, AUTOSTART_CONFIG)


def autostart_desktop_file():
    return os.path.join(AUTOSTART_DIR, AUTOSTART_DESKTOP)


def default_autostart():
    return {"enabled": False, "website": False, "server": False}


def read_autostart():
    """The saved choice; anything missing or not understood is off."""
    state = default_autostart()
    try:
        with open(autostart_config_file(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return state
    if not isinstance(data, dict):
        return state
    for key in state:
        state[key] = bool(data.get(key))
    return state


def write_autostart(state):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    part = autostart_config_file() + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1)
    os.replace(part, autostart_config_file())


def _desktop_quote(text):
    """One argument of a .desktop Exec line: the desktop quotes with double quotes."""
    text = str(text).replace("%", "%%")
    if not re.search(r"[\s\"'\\$`<>~|&;*?#()]", text):
        return text
    return '"' + re.sub(r'(["`$\\])', r"\\\1", text) + '"'


def autostart_command(state):
    """What the login entry runs: this app, with a flag for each thing to start."""
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "m73mz.py")
    argv = [sys.executable, script]
    for key, flag in AUTOSTART_FLAGS:
        if state.get(key):
            argv.append(flag)
    return " ".join(_desktop_quote(part) for part in argv)


def autostart_entry(state):
    """The .desktop file that opens m73mz when the user logs in."""
    return (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=m73mz\n"
        "Comment=Easy computer care: firewall, virus scan, spyware check and website sharing\n"
        f"Exec={autostart_command(state)}\n"
        "Icon=security-high\n"
        "Terminal=false\n"
        "X-GNOME-Autostart-enabled=true\n"
    )


def save_autostart(state, emit=None):
    """Remember the choice and add or remove the login entry in ~/.config/autostart."""
    say = emit if emit is not None else (lambda _line: None)
    state = {key: bool(state.get(key)) for key in default_autostart()}
    write_autostart(state)
    path = autostart_desktop_file()
    if state["enabled"]:
        os.makedirs(AUTOSTART_DIR, exist_ok=True)
        part = path + ".part"
        with open(part, "w", encoding="utf-8") as fh:
            fh.write(autostart_entry(state))
        os.replace(part, path)
        say(f"Wrote {path}")
    else:
        try:
            os.remove(path)
            say(f"Removed {path}")
        except FileNotFoundError:
            say(f"There was no {path} to remove.")
    say("It takes effect the next time you log in.")
    return state


def describe_autostart(state):
    """The choice in plain words, for the setting on the Home page."""
    if not state.get("enabled"):
        return "m73mz opens only when you start it yourself."
    extras = [text for key, text in (("website", "your website"),
                                     ("server", "the Minecraft server"))
              if state.get(key)]
    text = "m73mz opens by itself when you log in"
    if extras:
        text += " and starts " + " and ".join(extras)
    return text + ". It takes effect the next time you log in."


def autostart_pages(argv=None):
    """The pages to start straight away, from the flags on the command line."""
    args = list(sys.argv[1:] if argv is None else argv)
    return [key for key, flag in AUTOSTART_FLAGS if flag in args]


# ------------------------------------------------------- ssh keys only

SSH_DIR = os.path.join(os.path.expanduser("~"), ".ssh")
AUTHORIZED_KEYS = os.path.join(SSH_DIR, "authorized_keys")
OWN_KEY_NAMES = ("id_ed25519", "id_ecdsa", "id_rsa")
AUTHORIZED_KEY_TYPES = (
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521", "ssh-dss",
)
SSH_RESTART_TEXT = ("Restart the remote login service (sudo systemctl restart ssh) for the "
                    "change to apply.")


def parse_authorized_key(line):
    """type, key, comment and options for one authorized_keys line, or None for other lines."""
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    padded = " " + text
    for key_type in AUTHORIZED_KEY_TYPES:
        marker = " " + key_type + " "
        index = padded.find(marker)
        if index == -1:
            continue
        after = padded[index + len(marker):].strip().split()
        if not after:
            return None
        return {"type": key_type, "key": after[0], "comment": " ".join(after[1:]),
                "options": padded[1:index].strip()}
    return None


def authorized_keys():
    """The keys allowed to log in, with their comment and their line number in the file."""
    keys = []
    for number, line in enumerate(_read_text(AUTHORIZED_KEYS).splitlines(), 1):
        parsed = parse_authorized_key(line)
        if parsed is not None:
            parsed["line"] = number
            keys.append(parsed)
    return keys


def find_own_key():
    """(private, public) paths of a key pair this computer already has, or None."""
    for name in OWN_KEY_NAMES:
        private = os.path.join(SSH_DIR, name)
        public = private + ".pub"
        if os.path.isfile(private) and os.path.isfile(public):
            return private, public
    return None


def _write_authorized_keys(lines, emit):
    """Write ~/.ssh/authorized_keys through pkexec, owned by you and private to you."""
    say = emit if emit is not None else (lambda _line: None)
    os.makedirs(SSH_DIR, mode=0o700, exist_ok=True)
    text = "".join(line.rstrip("\n") + "\n" for line in lines)
    fd, temp = tempfile.mkstemp(prefix="m73mz-keys-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        say(f"Writing {AUTHORIZED_KEYS}")
        script = 'set -e; install -m 600 -o "$1" -g "$2" "$3" "$4"'
        proc = run(["/bin/sh", "-c", script, "sh", str(os.getuid()), str(os.getgid()),
                    temp, AUTHORIZED_KEYS], elevated=True)
        report(say, proc)
        if proc.returncode != 0:
            raise RuntimeError("The list of keys could not be written.")
    finally:
        try:
            os.remove(temp)
        except OSError:
            pass


def add_authorized_key(public_text, emit=None):
    """Allow a public key to log in, unless it is already in the list."""
    text = " ".join(str(public_text).split())
    parsed = parse_authorized_key(text)
    if parsed is None:
        raise ValueError("That does not look like an SSH public key.")
    lines = _read_text(AUTHORIZED_KEYS).splitlines()
    for line in lines:
        existing = parse_authorized_key(line)
        if existing is not None and existing["key"] == parsed["key"]:
            return parsed
    lines.append(text)
    _write_authorized_keys(lines, emit)
    return parsed


def create_own_key(emit=None):
    """Create a key pair for this computer when it has none, and allow it to log in."""
    say = emit if emit is not None else (lambda _line: None)
    found = find_own_key()
    if found is not None:
        say(f"This computer already has a key: {found[0]}")
        return found
    ssh_keygen = shutil.which("ssh-keygen")
    if not ssh_keygen:
        raise ToolMissing("ssh-keygen", "openssh-client")
    os.makedirs(SSH_DIR, mode=0o700, exist_ok=True)
    private = os.path.join(SSH_DIR, "id_ed25519")
    public = private + ".pub"
    comment = f"{operator_name()}@{socket.gethostname()}"
    say(f"$ ssh-keygen -t ed25519 -f {private} -N '' -C {comment}")
    proc = run([ssh_keygen, "-t", "ed25519", "-f", private, "-N", "", "-C", comment])
    report(say, proc)
    if proc.returncode != 0 or not os.path.isfile(public):
        raise RuntimeError("The key for this computer could not be made.")
    add_authorized_key(_read_text(public).strip(), emit)
    return private, public


def remove_authorized_key(key, emit=None):
    """Take one key out of ~/.ssh/authorized_keys, by its key text."""
    lines = _read_text(AUTHORIZED_KEYS).splitlines()
    kept = []
    removed = False
    for line in lines:
        parsed = parse_authorized_key(line)
        if parsed is not None and parsed["key"] == key and not removed:
            removed = True
            continue
        kept.append(line)
    if not removed:
        raise ValueError("That key is no longer in the list.")
    _write_authorized_keys(kept, emit)
    return True


def _replace_sshd_options(lines, wanted):
    """New sshd_config lines with these options set; missing ones go at the top."""
    remaining = dict(wanted)
    kept = []
    for raw in lines:
        stripped = raw.strip()
        parts = stripped.replace("=", " ").split()
        name = parts[0].lower() if parts and not stripped.startswith("#") else ""
        match = next((key for key in remaining if key.lower() == name), None)
        if match is not None:
            kept.append(f"{match} {remaining.pop(match)}")
        else:
            kept.append(raw)
    for key, value in remaining.items():
        kept.insert(0, f"{key} {value}")
    return kept


def _write_sshd_config(lines, emit):
    """Write /etc/ssh/sshd_config through pkexec, keeping a dated backup first."""
    say = emit if emit is not None else (lambda _line: None)
    path = SSHD_CONFIG
    if not os.path.isfile(path):
        raise RuntimeError("There is no /etc/ssh/sshd_config on this computer.")
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup = f"{path}.bak-{stamp}"
    counter = 2
    while os.path.exists(backup):
        backup = f"{path}.bak-{stamp}-{counter}"
        counter += 1
    fd, temp = tempfile.mkstemp(prefix="m73mz-sshd-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        say(f"Keeping a copy of the old settings as {backup}")
        script = 'set -e; cp -p "$1" "$2"; cat "$3" > "$1"'
        proc = run(["/bin/sh", "-c", script, "sh", path, backup, temp], elevated=True)
        report(say, proc)
        if proc.returncode != 0:
            raise RuntimeError("The remote login settings could not be written.")
    finally:
        try:
            os.remove(temp)
        except OSError:
            pass
    say(f"The old settings were kept as {backup}")
    say(SSH_RESTART_TEXT)
    return backup


def ssh_keys_only(emit=None):
    """Turn off password logins, so only the keys in authorized_keys may log in.

    Needs at least one key, so nobody can lock themselves out. Returns the backup path.
    """
    if not authorized_keys():
        raise ValueError("There are no keys yet. Press “Create a key for this computer” first, "
                         "so you do not lock yourself out.")
    lines = _read_text(SSHD_CONFIG).splitlines()
    new_lines = _replace_sshd_options(
        lines, {"PasswordAuthentication": "no", "PubkeyAuthentication": "yes"})
    return _write_sshd_config(new_lines, emit)


def ssh_passwords_again(emit=None):
    """Turn password logins back on. Returns the backup path."""
    lines = _read_text(SSHD_CONFIG).splitlines()
    new_lines = _replace_sshd_options(lines, {"PasswordAuthentication": "yes"})
    return _write_sshd_config(new_lines, emit)


# ------------------------------------------------------- website traffic

ACCESS_LINE_RE = re.compile(
    r'^(?P<host>\S+) \S+ \S+ \[(?P<when>[^\]]+)\] "(?P<request>[^"]*)" (?P<status>\d{3})')
ACCESS_MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6, "Jul": 7,
                 "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}
TRAFFIC_READ_LIMIT = 4 * 1024 * 1024
TRAFFIC_TOP_PAGES = 5


def parse_access_time(text):
    """The moment of an access log line, e.g. "20/Dec/2026 09:41:02"; None when it is odd."""
    parts = str(text or "").split()
    if len(parts) != 2:
        return None
    date_parts = parts[0].split("/")
    clock = parts[1].split(":")
    if len(date_parts) != 3 or len(clock) != 3:
        return None
    month = ACCESS_MONTHS.get(date_parts[1])
    if month is None:
        return None
    try:
        return datetime.datetime(int(date_parts[2]), month, int(date_parts[0]),
                                 int(clock[0]), int(clock[1]), int(clock[2]))
    except ValueError:
        return None


def access_page(request):
    """The page a logged request asks for: "GET /missing?x=1 HTTP/1.1" becomes "/missing"."""
    parts = str(request or "").split()
    if len(parts) < 2:
        return ""
    page = parts[1].split("?", 1)[0].split("#", 1)[0]
    if not page.startswith("/"):
        return ""
    return page


def count_traffic(text, now=None):
    """Count the logged visits: how many today and this week, and the pages asked for most."""
    now = now or datetime.datetime.now()
    today = now.date()
    week_start = today - datetime.timedelta(days=today.weekday())
    visits_today = 0
    visits_week = 0
    pages = {}
    for raw in text.splitlines():
        match = ACCESS_LINE_RE.match(raw.strip())
        if not match:
            continue
        when = parse_access_time(match.group("when"))
        if when is None:
            continue
        day = when.date()
        if day == today:
            visits_today += 1
        if week_start <= day <= today:
            visits_week += 1
        page = access_page(match.group("request"))
        if page:
            pages[page] = pages.get(page, 0) + 1
    top = sorted(pages.items(), key=lambda item: (-item[1], item[0]))[:TRAFFIC_TOP_PAGES]
    return {"today": visits_today, "week": visits_week, "pages": top,
            "busiest": top[0][0] if top else ""}


def website_traffic(now=None):
    """The traffic summary worked out from the access log; nothing runs in the background."""
    path = website_access_log()
    traffic = {"available": False, "log_path": path, "today": 0, "week": 0, "pages": [],
               "busiest": ""}
    try:
        size = os.path.getsize(path)
        with open(path, encoding="utf-8", errors="replace") as fh:
            if size > TRAFFIC_READ_LIMIT:
                fh.seek(size - TRAFFIC_READ_LIMIT)
                fh.readline()  # the cut left half a line, which is not a whole visit
            text = fh.read()
    except OSError:
        return traffic
    traffic["available"] = True
    traffic.update(count_traffic(text, now))
    return traffic


def _visits(count):
    """“1 visit” or “4 visits”, for the plain-words summary."""
    return f"{count} visit" if count == 1 else f"{count} visits"


def describe_traffic(traffic):
    """The traffic summary in plain words, for the card on the My website page."""
    if not traffic.get("available"):
        return "No visits yet: the log fills up as soon as you start showing your website."
    today = traffic.get("today", 0)
    week = traffic.get("week", 0)
    pages = traffic.get("pages") or []
    if not today and not week:
        return "No visits today and none this week yet."
    if today:
        text = f"{_visits(today)} today and {_visits(week)} this week."
    else:
        text = f"No visits today, {_visits(week)} this week."
    if pages:
        asked = ", ".join(f"{page} ({count})" for page, count in pages)
        text += f" Asked for most: {asked}."
    return text


# ---------------------------------------------------- recent visitors

VISITOR_LIMIT = 20


def read_website_access_log():
    """The text of the access log, or None when the server has not written one."""
    path = website_access_log()
    try:
        size = os.path.getsize(path)
        with open(path, encoding="utf-8", errors="replace") as fh:
            if size > TRAFFIC_READ_LIMIT:
                fh.seek(size - TRAFFIC_READ_LIMIT)
                fh.readline()  # drop the half line the cut left
            return fh.read()
    except OSError:
        return None


def parse_access_visits(text):
    """One dict per readable visit, in the order the server wrote them."""
    visits = []
    for raw in text.splitlines():
        match = ACCESS_LINE_RE.match(raw.strip())
        if not match:
            continue
        when = parse_access_time(match.group("when"))
        page = access_page(match.group("request"))
        if when is None or not page:
            continue
        visits.append({"when": when, "address": match.group("host"), "page": page,
                       "status": int(match.group("status"))})
    return visits


def website_visitors(now=None, limit=VISITOR_LIMIT):
    """The newest visits newest first, and how many visits came from each address today."""
    now = now or datetime.datetime.now()
    path = website_access_log()
    report = {"available": False, "log_path": path, "visits": [], "today": []}
    text = read_website_access_log()
    if text is None:
        return report
    report["available"] = True
    visits = list(reversed(parse_access_visits(text)))
    today = {}
    for visit in visits:
        if visit["when"].date() == now.date():
            today[visit["address"]] = today.get(visit["address"], 0) + 1
    report["today"] = [{"address": address, "count": count}
                       for address, count in sorted(today.items(),
                                                    key=lambda item: (-item[1], item[0]))]
    report["visits"] = [{"time": format_time(visit["when"].timestamp()),
                         "address": visit["address"], "page": visit["page"],
                         "status": visit["status"]} for visit in visits[:limit]]
    return report


# ------------------------------------------------------ website visits panel

REFUSED_STATUSES = (401, 403, 404)


def visit_answer(status):
    """Whether a visit was let in or refused, in plain words (401, 403, 404 are refused)."""
    return "Refused" if int(status) in REFUSED_STATUSES else "Allowed"


def website_visit_report(now=None, limit=VISITOR_LIMIT):
    """How many visits came in today and were refused, and the last visits in plain words."""
    now = now or datetime.datetime.now()
    path = website_access_log()
    report = {"available": False, "log_path": path, "today": 0, "refused": 0,
              "visits": []}
    text = read_website_access_log()
    if text is None:
        return report
    report["available"] = True
    visits = parse_access_visits(text)
    for visit in visits:
        if visit["when"].date() != now.date():
            continue
        report["today"] += 1
        if visit["status"] in REFUSED_STATUSES:
            report["refused"] += 1
    report["visits"] = [{"time": format_time(visit["when"].timestamp()),
                         "address": visit["address"], "page": visit["page"],
                         "status": visit["status"],
                         "answer": visit_answer(visit["status"])}
                        for visit in list(reversed(visits))[:limit]]
    return report


# ------------------------------------------------ minecraft server service

SERVER_UNIT = "m73mz-minecraft"


def server_unit_path(suffix):
    return os.path.join(SYSTEMD_USER_DIR, f"{SERVER_UNIT}.{suffix}")


def _systemd_quote(text):
    """Quote one word for a systemd unit line, where "%" is a specifier character."""
    text = str(text).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'"{text}"'


def server_service_units(server_folder, java_path):
    """(service text, timer text) that keep this Minecraft server running with systemd.

    The timer starts the server after the computer starts, and the service asks
    systemd to start it again when the server stops unexpectedly.
    """
    folder = os.path.abspath(os.path.expanduser(server_folder))
    jar = os.path.join(folder, SERVER_JAR)
    command = " ".join([_systemd_quote(java_path), "-Xmx2G", "-Xms1G", "-jar",
                        _systemd_quote(jar), "--nogui"])
    service = (
        "[Unit]\n"
        "Description=m73mz Minecraft server\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"WorkingDirectory={_systemd_quote(folder)}\n"
        f"ExecStart={command}\n"
        "Restart=on-failure\n"
        "RestartSec=15\n"
        "TimeoutStopSec=90\n"
    )
    timer = (
        "[Unit]\n"
        "Description=Start the m73mz Minecraft server after the computer starts\n\n"
        "[Timer]\n"
        "OnBootSec=45s\n"
        f"Unit={SERVER_UNIT}.service\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    return service, timer


def server_service_installed():
    """Whether the background service for the Minecraft server is set up."""
    return all(os.path.isfile(server_unit_path(suffix)) for suffix in ("service", "timer"))


def server_service_state():
    """'not installed', 'running' or 'stopped' for the Minecraft background service."""
    if not server_service_installed():
        return "not installed"
    if not has_tool("systemctl"):
        return "stopped"
    proc = run([shutil.which("systemctl"), "--user", "is-active", f"{SERVER_UNIT}.service"],
               timeout=30)
    state = (proc.stdout or "").strip()
    return "running" if state in ("active", "activating", "reloading") else "stopped"


def install_server_service(server_folder, mc_version, emit=None):
    """Write and switch on the systemd user service and timer for the Minecraft server."""
    say = emit if emit is not None else (lambda _line: None)
    folder = os.path.abspath(os.path.expanduser(server_folder))
    jar = os.path.join(folder, SERVER_JAR)
    if not os.path.isfile(jar):
        raise RuntimeError("The Minecraft server is not installed yet. "
                           "Press “Install the server” first.")
    version = (mc_version or "").strip() or detect_minecraft_version(folder)
    if not version:
        raise RuntimeError("Type the Minecraft version of your server first, for example 1.21.4.")
    java = ensure_java(default_java_major(version), say)
    service, timer = server_service_units(folder, java)
    os.makedirs(SYSTEMD_USER_DIR, exist_ok=True)
    for suffix, text in (("service", service), ("timer", timer)):
        path = server_unit_path(suffix)
        part = path + ".part"
        with open(part, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(part, path)
        say(f"Wrote {path}")
    _systemctl_user(["daemon-reload"], emit)
    code = _systemctl_user(["enable", "--now", f"{SERVER_UNIT}.timer"], emit)
    if code != 0:
        raise RuntimeError("The service files were written, but systemd would not switch the "
                           "timer on.")
    say("The background service is installed and the timer is on.")
    return True


def remove_server_service(emit=None):
    """Switch off and delete the systemd user service and timer for the Minecraft server."""
    say = emit if emit is not None else (lambda _line: None)
    if has_tool("systemctl"):
        _systemctl_user(["disable", "--now", f"{SERVER_UNIT}.timer"], emit)
        _systemctl_user(["disable", "--now", f"{SERVER_UNIT}.service"], emit)
    for suffix in ("timer", "service"):
        path = server_unit_path(suffix)
        try:
            os.remove(path)
            say(f"Removed {path}")
        except FileNotFoundError:
            pass
        except OSError as exc:
            say(f"Could not remove {path}: {exc}")
    if has_tool("systemctl"):
        _systemctl_user(["daemon-reload"], emit)
    say("The background service is removed.")
    return True


def stop_server_service(emit=None):
    """Stop the Minecraft server that is running as the background service."""
    say = emit if emit is not None else (lambda _line: None)
    code = _systemctl_user(["stop", f"{SERVER_UNIT}.service"], emit)
    if code != 0:
        raise RuntimeError("systemd could not stop the Minecraft server.")
    say("The Minecraft server is stopped.")
    return True


def restart_server_service(emit=None):
    """Restart the Minecraft server that is running as the background service."""
    say = emit if emit is not None else (lambda _line: None)
    code = _systemctl_user(["restart", f"{SERVER_UNIT}.service"], emit)
    if code != 0:
        raise RuntimeError("systemd could not restart the Minecraft server.")
    say("The Minecraft server is running again.")
    return True


# ------------------------------------------------- schedule: desktop messages

NOTIFY_APP = "m73mz"
NOTIFY_PACKAGE = "libnotify-bin"


def notifier_name():
    """The program that shows a desktop message here, or "" when there is none."""
    for name in ("notify-send", "gdbus", "zenity", "kdialog"):
        if has_tool(name):
            return name
    return ""


def notifications_available():
    """Whether a desktop message can be shown on this computer."""
    return notifier_name() != ""


def notification_args(name, title, body):
    """The command line that shows one message with the named notifier."""
    if name == "notify-send":
        return ["notify-send", "-a", NOTIFY_APP, str(title), str(body)]
    if name == "gdbus":
        return ["gdbus", "call", "--session", "--dest", "org.freedesktop.Notifications",
                "--object-path", "/org/freedesktop/Notifications",
                "--method", "org.freedesktop.Notifications.Notify",
                NOTIFY_APP, "0", "", str(title), str(body), "[]", "{}", "8000"]
    if name == "zenity":
        return ["zenity", "--notification", "--text", f"{title} — {body}"]
    return ["kdialog", "--passivepopup", f"{title}\n{body}", "8"]


def describe_notifications():
    """Whether desktop messages can be shown here, in plain words."""
    name = notifier_name()
    if name:
        return f"Desktop messages work on this computer, through {name}."
    return ("Desktop messages are not available here. Install notify-send with: "
            "sudo apt install libnotify-bin")


def send_notification(title, body, emit=None):
    """Show one desktop message through notify-send, or the desktop's own notifier."""
    say = emit if emit is not None else (lambda _line: None)
    name = notifier_name()
    if not name:
        raise RuntimeError("There is no desktop notifier here. Install notify-send with: "
                           "sudo apt install libnotify-bin")
    argv = notification_args(name, title, body)
    say(f"Showing a desktop message with {name}")
    proc = run(argv, timeout=20)
    report(say, proc)
    if proc.returncode != 0:
        raise RuntimeError(f"The desktop message could not be shown with {name}.")
    return name


def schedule_notice(results):
    """Title and body telling what the scheduled run did, one line per job."""
    lines = []
    for job in SCHEDULE_JOB_ORDER:
        entry = (results or {}).get(job)
        if not isinstance(entry, dict):
            continue
        outcome = "went well" if entry.get("ok") else "needs a look"
        detail = str(entry.get("detail") or "").strip()
        line = f"{SCHEDULE_JOB_NAMES[job]}: {outcome}"
        if detail:
            line += f" — {detail}"
        lines.append(line)
    if not lines:
        return "m73mz scheduled care", "Nothing ran this time."
    return "m73mz scheduled care finished", "\n".join(lines)


def notify_schedule_run(results, emit=None):
    """Send the message after a scheduled run, when it is switched on in the schedule."""
    say = emit if emit is not None else (lambda _line: None)
    if not read_schedule().get("notify"):
        say("Messages about scheduled jobs are switched off in the schedule.")
        return False
    if not notifications_available():
        say("No desktop notifier was found, so no message can be shown. "
            "Install notify-send with: sudo apt install libnotify-bin")
        return False
    title, body = schedule_notice(results)
    send_notification(title, body, say)
    return True


def send_test_notification(emit=None):
    """A short message so the user can see that desktop messages work here."""
    return send_notification(
        "m73mz", "A test message. Messages about scheduled jobs will look like this.", emit)


# ------------------------------------------------- folders chosen by the user

FOLDERS_FILE = "folders.json"


def folders_config_path():
    return os.path.join(CONFIG_DIR, FOLDERS_FILE)


def saved_folders():
    """The website folder and Minecraft folder chosen last time, if any.

    Returns {"website": ..., "minecraft": ...} with only the ones that were saved.
    """
    try:
        with open(folders_config_path(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    saved = {}
    for name in ("website", "minecraft"):
        value = data.get(name)
        if isinstance(value, str) and value.strip():
            saved[name] = value.strip()
    return saved


def save_folders(site_folder, server_folder):
    """Remember the two folders so every page uses them now and after a restart."""
    os.makedirs(CONFIG_DIR, exist_ok=True)
    path = folders_config_path()
    part = path + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump({"website": str(site_folder or "").strip(),
                   "minecraft": str(server_folder or "").strip()}, fh, indent=1)
    os.replace(part, path)



