"""System backends for m73mz: ufw, ClamAV, rootkit scanners, a static web server and Minecraft.

Privileged commands run through pkexec, so the desktop shows its normal Polkit
password prompt and the app itself never runs as root.
"""
from __future__ import annotations

import base64
import datetime
import functools
import gzip
import getpass
import hashlib
import hmac
import html.parser
import io
import ipaddress
import json
import os
import posixpath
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
import zipfile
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


TOOL_DIRS = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")


def find_tool(name):
    """The full path of a program, looking in the usual system folders as well.

    A desktop session on Debian does not always put /usr/sbin on PATH, where ufw
    and chkrootkit live, so those folders are looked in too. Returns None when
    the program is not there.
    """
    path = shutil.which(name)
    if path:
        return path
    for folder in TOOL_DIRS:
        candidate = os.path.join(folder, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def has_tool(name):
    return shutil.which(name) is not None


def _require(tool, package):
    path = find_tool(tool)
    if not path:
        raise ToolMissing(tool, package)
    return path


def _pkexec():
    path = find_tool("pkexec")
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


def firewall_source_rule(action, port, proto, source):
    """Validate a source-specific rule and return its exact ufw command and arguments."""
    action = _rule_action(action)
    port = _rule_spec(port, "any")
    if proto not in ("tcp", "udp", "any"):
        raise ValueError(f"unknown protocol: {proto}")
    source = str(source or "").strip()
    if not source or "%" in source:
        raise ValueError("Enter a valid IP address or CIDR network.")
    try:
        if "/" in source:
            source = str(ipaddress.ip_network(source, strict=False))
        else:
            source = str(ipaddress.ip_address(source))
    except ValueError as exc:
        raise ValueError("Enter a valid IPv4 or IPv6 address, or a CIDR network.") from exc
    args = [action, "from", source, "to", "any", "port", port]
    if proto != "any":
        args.extend(("proto", proto))
    return {"action": action, "port": port, "protocol": proto, "source": source,
            "args": args, "command": "ufw " + " ".join(args)}


def firewall_add_source_rule(action, port, proto, source, emit=None):
    """Apply one validated source-specific rule and return ufw's refreshed rule list."""
    rule = firewall_source_rule(action, port, proto, source)
    ufw = _require("ufw", "ufw")
    say = emit if emit is not None else (lambda _line: None)
    say("$ " + rule["command"])
    script = '"$1" "$2" from "$3" to any port "$4"'
    args = [ufw, rule["action"], rule["source"], rule["port"]]
    if rule["protocol"] != "any":
        script += ' proto "$5"'
        args.append(rule["protocol"])
    script += ' || exit 1; "$1" status verbose; echo "@@numbered@@"; "$1" status numbered'
    proc = run(["/bin/sh", "-c", script, "sh", *args], elevated=True)
    report(say, proc)
    if proc.returncode != 0:
        raise RuntimeError("The source-specific firewall rule could not be added.")
    return parse_firewall_status(proc.stdout)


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
    path = find_tool("clamscan")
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


def _website_copy_target(root, relative):
    relative = os.path.normpath(relative)
    if (os.path.isabs(relative) or relative in ("", ".", "..")
            or relative.startswith(".." + os.sep)):
        raise ValueError("A selected file would leave the website folder.")
    target = os.path.join(root, relative)
    resolved = os.path.realpath(target)
    try:
        inside = os.path.commonpath((root, resolved)) == root
    except ValueError:
        inside = False
    if not inside:
        raise ValueError(f"{relative} would leave the selected website folder.")
    return target


def website_file_copy_plan(sources, website_folder):
    """List the files a selection would add, refusing destination paths outside the site."""
    if isinstance(sources, (str, bytes, os.PathLike)):
        sources = [sources]
    if not sources:
        raise ValueError("Choose at least one file or folder to add.")
    root = os.path.realpath(os.path.abspath(os.path.expanduser(website_folder)))
    if os.path.lexists(root) and not os.path.isdir(root):
        raise ValueError("The selected website folder is not a folder.")

    entries = []
    seen = set()
    conflicts = []
    source_names = []

    def add_entry(source, relative, kind):
        relative = os.path.normpath(relative)
        target = _website_copy_target(root, relative)
        key = os.path.normcase(relative)
        if key in seen:
            raise ValueError(f"More than one selected item would be copied as {relative}.")
        seen.add(key)
        if os.path.islink(target):
            raise ValueError(f"The destination {relative} is a symbolic link; it was not changed.")
        if (kind == "file" and source is not None
                and os.path.realpath(source) == os.path.realpath(target)):
            raise ValueError(f"{relative} is already in the website folder.")
        if os.path.lexists(target):
            if kind == "file" and not os.path.isfile(target):
                raise ValueError(f"A folder already exists where {relative} would go.")
            if kind == "folder" and not os.path.isdir(target):
                raise ValueError(f"A file already exists where the folder {relative} would go.")
            if kind == "file":
                conflicts.append(relative)
        entries.append({"source": source, "relative": relative, "kind": kind})

    for chosen in sources:
        source = os.path.abspath(os.path.expanduser(os.fspath(chosen)))
        if os.path.isdir(source):
            if os.path.islink(source):
                raise ValueError(f"The selected folder {source} is a symbolic link.")
            name = os.path.basename(os.path.normpath(source))
            if not name:
                raise ValueError("Choose a folder below the filesystem root.")
            source_names.append(name)
            add_entry(None, name, "folder")

            def walk_error(exc):
                raise exc

            for current, directories, filenames in os.walk(
                    source, topdown=True, onerror=walk_error, followlinks=False):
                directories.sort()
                filenames.sort()
                for directory in directories:
                    path = os.path.join(current, directory)
                    if os.path.islink(path):
                        raise ValueError(f"The selected folder contains a symbolic link: {path}")
                    relative = os.path.join(name, os.path.relpath(path, source))
                    add_entry(None, relative, "folder")
                for filename in filenames:
                    path = os.path.join(current, filename)
                    if os.path.islink(path) or not os.path.isfile(path):
                        raise ValueError(f"The selected folder contains an unsupported file: {path}")
                    relative = os.path.join(name, os.path.relpath(path, source))
                    add_entry(path, relative, "file")
        elif os.path.isfile(source):
            name = os.path.basename(source)
            source_names.append(name)
            add_entry(source, name, "file")
        else:
            raise ValueError(f"Choose a file or folder that exists: {source}")

    return {"root": root, "entries": entries, "conflicts": conflicts,
            "source_names": source_names}


def copy_website_files(sources, website_folder, replace=False, emit=None,
                       confirmed_conflicts=None):
    """Copy selected files under the website root, replacing only confirmed existing files."""
    say = emit if emit is not None else (lambda _line: None)
    plan = website_file_copy_plan(sources, website_folder)
    if plan["conflicts"] and not replace:
        names = ", ".join(plan["conflicts"])
        raise FileExistsError(f"These website files already exist: {names}")
    if confirmed_conflicts is not None:
        approved = {os.path.normcase(os.path.normpath(path))
                    for path in confirmed_conflicts}
        unconfirmed = [path for path in plan["conflicts"]
                       if os.path.normcase(os.path.normpath(path)) not in approved]
        if unconfirmed:
            names = ", ".join(unconfirmed)
            raise FileExistsError(
                f"These website files appeared after the confirmation and were not replaced: {names}")

    root = plan["root"]
    os.makedirs(root, exist_ok=True)
    copied = []
    replaced = []
    folders = []
    for entry in plan["entries"]:
        target = _website_copy_target(root, entry["relative"])
        if os.path.islink(target):
            raise ValueError(f"The destination {entry['relative']} is a symbolic link; it was not changed.")
        if entry["kind"] == "folder":
            if os.path.lexists(target) and not os.path.isdir(target):
                raise ValueError(f"A file already exists where the folder {entry['relative']} would go.")
            os.makedirs(target, exist_ok=True)
            folders.append(entry["relative"])
            continue

        parent = os.path.dirname(target)
        os.makedirs(parent, exist_ok=True)
        _website_copy_target(root, os.path.relpath(target, root))
        if os.path.lexists(target):
            if not os.path.isfile(target):
                raise ValueError(f"A folder already exists where {entry['relative']} would go.")
            if not replace:
                raise FileExistsError(f"The website file {entry['relative']} already exists.")
            replaced.append(entry["relative"])
        say(f"Copying {entry['relative']} into the website folder…")
        shutil.copy2(entry["source"], target)
        copied.append(entry["relative"])

    return {"files": copied, "folders": folders, "replaced": replaced,
            "source_names": plan["source_names"]}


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


# --------------------------------------------------------- website files

WEBSITE_TEXT_EXTENSIONS = (".html", ".htm", ".css", ".js", ".mjs", ".txt", ".json", ".xml",
                           ".md", ".csv", ".yml", ".yaml", ".ini", ".conf", ".map")
WEBSITE_MAX_TEXT_SIZE = 2 * 1024 * 1024


def website_is_text(filename):
    """True for HTML, CSS, JavaScript, text and JSON files the editor can open."""
    _, extension = os.path.splitext(str(filename))
    return extension.lower() in WEBSITE_TEXT_EXTENSIONS


def website_path(folder, relative=""):
    """The path of something inside the website folder, refusing anything that leads outside."""
    root = os.path.abspath(os.path.expanduser(folder or "~"))
    text = str(relative or "").replace("\\", "/").strip()
    if text.startswith("/") or "\x00" in text:
        raise ValueError("Paths must be relative to the website folder.")
    parts = []
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise ValueError("Paths must stay inside the website folder.")
        parts.append(part)
    path = os.path.abspath(os.path.join(root, *parts))
    if os.path.commonpath([root, path]) != root:
        raise ValueError("Paths must stay inside the website folder.")
    real_root = os.path.realpath(root)
    real_target = os.path.realpath(path)
    if os.path.commonpath([real_root, real_target]) != real_root:
        raise ValueError("That path leads outside the website folder.")
    return path


def website_listing(folder, relative=""):
    """Folders and files in one folder of the website, folders first, with their sizes."""
    root = os.path.abspath(os.path.expanduser(folder or "~"))
    if not os.path.isdir(root):
        return []
    parent = website_path(root, relative)
    if not os.path.isdir(parent):
        raise ValueError("That folder is no longer in the website folder.")
    prefix = "/".join(part for part in str(relative or "").replace("\\", "/").split("/")
                      if part and part != ".")
    items = []
    try:
        entries = list(os.scandir(parent))
    except OSError as exc:
        raise RuntimeError(f"The folder could not be read: {exc}") from exc
    for entry in entries:
        if entry.is_symlink():
            continue
        try:
            is_dir = entry.is_dir(follow_symlinks=False)
            is_file = entry.is_file(follow_symlinks=False)
        except OSError:
            continue
        rel = f"{prefix}/{entry.name}" if prefix else entry.name
        if is_dir:
            items.append({"name": entry.name, "path": rel, "is_dir": True, "size": None,
                          "size_text": "", "editable": False})
        elif is_file:
            try:
                size = entry.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            items.append({"name": entry.name, "path": rel, "is_dir": False, "size": size,
                          "size_text": format_size(size),
                          "editable": website_is_text(entry.name)})
    items.sort(key=lambda item: (not item["is_dir"], item["name"].lower()))
    return items


def read_website_file(folder, relative):
    """The text of one website file for the editor; refuses other kinds and big files."""
    path = website_path(folder, relative)
    if os.path.isdir(path):
        raise ValueError("That is a folder, not a file.")
    if not os.path.isfile(path):
        raise ValueError("That file is no longer there.")
    if not website_is_text(path):
        raise ValueError("This kind of file is not a text file, so it has no editor here.")
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise RuntimeError(f"The file could not be read: {exc}") from exc
    if size > WEBSITE_MAX_TEXT_SIZE:
        raise ValueError("That file is larger than 2 MB, too big to edit here comfortably.")
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except UnicodeDecodeError as exc:
        raise ValueError("That file is not plain text.") from exc
    except OSError as exc:
        raise RuntimeError(f"The file could not be read: {exc}") from exc


def save_website_file(folder, relative, text):
    """Write the editor's text into a website file; returns the file's path."""
    path = website_path(folder, relative)
    if os.path.isdir(path):
        raise ValueError("That is a folder, not a file.")
    if not website_is_text(path):
        raise ValueError("This kind of file has no editor here.")
    part = path + ".part"
    try:
        with open(part, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(part, path)
    except OSError as exc:
        raise RuntimeError(f"The file could not be saved: {exc}") from exc
    return path


def website_check_name(name):
    """A plain name for a file or folder: no slashes and never "." or ".."."""
    text = str(name or "").strip()
    if not text:
        raise ValueError("Type a name first.")
    if text in (".", "..") or "/" in text or "\\" in text or "\x00" in text:
        raise ValueError("A name cannot have slashes in it.")
    return text


def create_website_item(folder, parent, name, is_dir):
    """Make a new empty file or a new folder inside the website folder; returns its path."""
    name = website_check_name(name)
    parent_path = website_path(folder, parent)
    if not os.path.isdir(parent_path):
        raise ValueError("The folder to put it in is not there any more.")
    parts = [part for part in str(parent or "").replace("\\", "/").split("/")
             if part and part != "."]
    prefix = "/".join(parts)
    path = website_path(folder, f"{prefix}/{name}" if prefix else name)
    if os.path.exists(path):
        raise ValueError(f"There is already something called “{name}” here.")
    try:
        if is_dir:
            os.mkdir(path)
        else:
            with open(path, "x", encoding="utf-8"):
                pass
    except FileExistsError as exc:
        raise ValueError(f"There is already something called “{name}” here.") from exc
    except OSError as exc:
        raise RuntimeError(f"It could not be made: {exc}") from exc
    return path


def rename_website_item(folder, relative, new_name):
    """Rename a file or folder inside the website folder; returns its new path."""
    new_name = website_check_name(new_name)
    path = website_path(folder, relative)
    root = os.path.abspath(os.path.expanduser(folder or "~"))
    if path == root:
        raise ValueError("Choose a file or folder to rename first.")
    if not os.path.exists(path):
        raise ValueError("That file or folder is no longer there.")
    parts = [part for part in str(relative or "").replace("\\", "/").split("/")
             if part and part != "."]
    parent_rel = "/".join(parts[:-1])
    target = website_path(folder, f"{parent_rel}/{new_name}" if parent_rel else new_name)
    if target == path:
        return path
    if os.path.exists(target):
        raise ValueError(f"There is already something called “{new_name}” here.")
    try:
        os.rename(path, target)
    except OSError as exc:
        raise RuntimeError(f"It could not be renamed: {exc}") from exc
    return target


def delete_website_item(folder, relative):
    """Delete one file, or a folder with what is inside it, from the website folder."""
    path = website_path(folder, relative)
    root = os.path.abspath(os.path.expanduser(folder or "~"))
    if path == root:
        raise ValueError("Choose a file or folder to delete first.")
    if not os.path.exists(path):
        raise ValueError("That file or folder is no longer there.")
    try:
        if os.path.isdir(path):
            shutil.rmtree(path)
        else:
            os.remove(path)
    except OSError as exc:
        raise RuntimeError(f"It could not be deleted: {exc}") from exc
    return path


WEBSITE_FILE = "website.json"
WEBSITE_DEFAULTS = {"no_listings": True, "headers": True, "local_only": False,
                    "auth": None, "logins": [], "redirects": []}
PASSWORD_ROUNDS = 210_000


def _website_redirect_path(value, label):
    if not isinstance(value, str):
        raise ValueError(f"The {label} path must start with /.")
    path = value.strip()
    if (not path.startswith("/") or path.startswith("//") or "\\" in path
            or "?" in path or "#" in path
            or any(ord(char) < 32 or ord(char) == 127 for char in path)):
        raise ValueError(f"The {label} path must start with / and contain only a site path.")
    return path


def _validate_website_redirects(redirects):
    if redirects is None:
        return []
    if not isinstance(redirects, (list, tuple)):
        raise ValueError("Website redirects must be a list.")
    validated = []
    old_paths = set()
    for redirect in redirects:
        if not isinstance(redirect, dict):
            raise ValueError("Each website redirect must have an old path and a destination.")
        old = _website_redirect_path(redirect.get("old"), "old")
        new = _website_redirect_path(redirect.get("new"), "destination")
        if old in old_paths:
            raise ValueError(f"There is already a redirect for {old}.")
        old_paths.add(old)
        validated.append({"old": old, "new": new})
    return validated


def website_config_path():
    return os.path.join(CONFIG_DIR, WEBSITE_FILE)


def _clean_login(entry):
    """One {'username', 'hash'} entry from saved data, or None when it is not usable."""
    if isinstance(entry, dict) and entry.get("username") and entry.get("hash"):
        return {"username": str(entry["username"]), "hash": str(entry["hash"])}
    return None


WEBSITE_DEFAULT_PORT = 8000


def _read_website_config():
    try:
        with open(website_config_path(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        data = {}
    return data if isinstance(data, dict) else {}


def _write_website_config(data):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    path = website_config_path()
    part = path + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
    os.chmod(part, stat.S_IRUSR | stat.S_IWUSR)
    os.replace(part, path)


def _website_settings_from(data):
    """The Lock down options in one saved block, with defaults for anything missing."""
    settings = dict(WEBSITE_DEFAULTS)
    settings["logins"] = []
    settings["redirects"] = []
    for key in ("no_listings", "headers", "local_only"):
        if key in data:
            settings[key] = bool(data[key])
    if isinstance(data.get("logins"), list):
        for entry in data["logins"]:
            cleaned = _clean_login(entry)
            if cleaned is not None and not any(
                    known["username"] == cleaned["username"] for known in settings["logins"]):
                settings["logins"].append(cleaned)
    if not settings["logins"]:
        # Older copies kept a single name and password under "auth"; it becomes the first
        # person on the list.
        legacy = _clean_login(data.get("auth"))
        if legacy is not None:
            settings["logins"].append(legacy)
    settings["auth"] = settings["logins"][0] if settings["logins"] else None
    try:
        settings["redirects"] = _validate_website_redirects(data.get("redirects", []))
    except ValueError:
        settings["redirects"] = []
    return settings


def _settings_for_saving(settings):
    """Check the options and return the clean block written to the config."""
    state = dict(WEBSITE_DEFAULTS)
    state["logins"] = []
    state["redirects"] = []
    for key in ("no_listings", "headers", "local_only"):
        state[key] = bool(settings.get(key))
    logins = []
    for entry in settings.get("logins") or []:
        cleaned = _clean_login(entry)
        if cleaned is not None and not any(
                known["username"] == cleaned["username"] for known in logins):
            logins.append(cleaned)
    if not logins and "logins" not in settings:
        legacy = _clean_login(settings.get("auth"))
        if legacy is not None:
            logins.append(legacy)
    state["logins"] = logins
    state["auth"] = logins[0] if logins else None
    state["redirects"] = _validate_website_redirects(settings.get("redirects", []))
    return state


def _public_site(site):
    return {"id": site["id"], "name": site["name"], "folder": site["folder"],
            "port": site["port"]}


def _clean_site(entry, index=0):
    """One saved website with its own lock down settings, or None when it is unusable."""
    if not isinstance(entry, dict):
        return None
    site_id = str(entry.get("id") or "").strip() or f"site-{index + 1}"
    name = " ".join(str(entry.get("name") or "").split())
    folder = str(entry.get("folder") or "").strip()
    if not name:
        name = os.path.basename(folder.rstrip("/")) or "My website"
    try:
        port = website_port_number(entry.get("port", WEBSITE_DEFAULT_PORT))
    except ValueError:
        port = WEBSITE_DEFAULT_PORT
    site = {"id": site_id, "name": name, "folder": folder, "port": port}
    site.update(_website_settings_from(entry))
    return site


def _saved_sites(data):
    """The websites in the config; one made from the old single-site settings when none."""
    sites = []
    seen = set()
    raw = data.get("sites")
    if isinstance(raw, list):
        for index, entry in enumerate(raw):
            site = _clean_site(entry, index)
            if site is None or site["id"] in seen:
                continue
            seen.add(site["id"])
            sites.append(site)
    if not sites:
        folder = saved_folders().get("website") or default_site_folder()
        site = {"id": "main", "name": "My website", "folder": folder,
                "port": WEBSITE_DEFAULT_PORT}
        site.update(_website_settings_from(data))
        sites.append(site)
    return sites


def website_sites():
    """Every website this computer shows: [{'id', 'name', 'folder', 'port'}, ...]."""
    return [_public_site(site) for site in _saved_sites(_read_website_config())]


def current_website():
    """The website chosen on the My website page."""
    data = _read_website_config()
    sites = _saved_sites(data)
    current = str(data.get("current") or "").strip()
    for site in sites:
        if site["id"] == current:
            return _public_site(site)
    return _public_site(sites[0])


def select_website(site_id):
    """Choose which website the My website page shows, and remember it."""
    data = _read_website_config()
    sites = _saved_sites(data)
    chosen = next((site for site in sites if site["id"] == site_id), None)
    if chosen is None:
        raise ValueError("That website is no longer in the list.")
    data["sites"] = sites
    data["current"] = chosen["id"]
    _write_website_config(data)
    return _public_site(chosen)


def _check_site_port(sites, port, skip_id=None):
    number = website_port_number(port)
    for site in sites:
        if site["id"] != skip_id and site["port"] == number:
            raise ValueError(
                f"Port {number} is already used by “{site['name']}”. Choose another port.")
    return number


def add_website(name, folder, port):
    """Add a website with its own folder and port; returns its public details."""
    clean_name = " ".join(str(name or "").split())
    if not clean_name:
        raise ValueError("Type a name for the website, for example “Family photos”.")
    text = str(folder or "").strip()
    if not text:
        raise ValueError("Choose a folder for the website's web pages.")
    folder = os.path.abspath(os.path.expanduser(text))
    data = _read_website_config()
    sites = _saved_sites(data)
    number = _check_site_port(sites, port)
    used = {site["id"] for site in sites}
    index = 1
    while f"site-{index}" in used:
        index += 1
    site = {"id": f"site-{index}", "name": clean_name, "folder": folder, "port": number}
    site.update(_website_settings_from({}))
    sites.append(site)
    data["sites"] = sites
    data["current"] = site["id"]
    _write_website_config(data)
    return _public_site(site)


def update_website(site_id, name=None, folder=None, port=None):
    """Change a website's name, folder or port; returns its public details."""
    data = _read_website_config()
    sites = _saved_sites(data)
    target = next((site for site in sites if site["id"] == site_id), None)
    if target is None:
        raise ValueError("That website is no longer in the list.")
    if name is not None:
        clean_name = " ".join(str(name).split())
        if not clean_name:
            raise ValueError("Type a name for the website, for example “Family photos”.")
        target["name"] = clean_name
    if folder is not None:
        text = str(folder).strip()
        if not text:
            raise ValueError("Choose a folder for the website's web pages.")
        target["folder"] = os.path.abspath(os.path.expanduser(text))
    if port is not None:
        target["port"] = _check_site_port(sites, port, skip_id=site_id)
    data["sites"] = sites
    if not str(data.get("current") or "").strip():
        data["current"] = site_id
    _write_website_config(data)
    return _public_site(target)


def remove_website(site_id):
    """Take a website off the list; its folder and files are left alone."""
    data = _read_website_config()
    sites = _saved_sites(data)
    target = next((site for site in sites if site["id"] == site_id), None)
    if target is None:
        raise ValueError("That website is no longer in the list.")
    if len(sites) <= 1:
        raise ValueError(
            "Keep at least one website. You can change its name, folder and port instead.")
    remaining = [site for site in sites if site["id"] != site_id]
    data["sites"] = remaining
    if str(data.get("current") or "").strip() == site_id:
        data["current"] = remaining[0]["id"]
    _write_website_config(data)
    return [_public_site(site) for site in remaining]


def website_settings(site_id=None):
    """The Lock down options of one website (the chosen one by default)."""
    data = _read_website_config()
    raw = data.get("sites")
    if isinstance(raw, list) and raw:
        sites = _saved_sites(data)
        chosen = None
        if site_id:
            chosen = next((site for site in sites if site["id"] == site_id), None)
        if chosen is None:
            current = str(data.get("current") or "").strip()
            chosen = next((site for site in sites if site["id"] == current), sites[0])
        return _website_settings_from(chosen)
    return _website_settings_from(data)


def website_settings_for(folder, port):
    """The options of the website at this folder and port, else the chosen website's."""
    folder = os.path.abspath(os.path.expanduser(str(folder or "")))
    try:
        number = website_port_number(port)
    except ValueError:
        number = None
    for site in _saved_sites(_read_website_config()):
        site_folder = (os.path.abspath(os.path.expanduser(site["folder"]))
                       if site["folder"] else "")
        if site_folder == folder and (number is None or site["port"] == number):
            return _website_settings_from(site)
    return website_settings()


def save_website_settings(settings, site_id=None):
    """Keep the website options in the user's config; only password hashes are written."""
    state = _settings_for_saving(settings)
    data = _read_website_config()
    raw = data.get("sites")
    if isinstance(raw, list) and raw:
        sites = _saved_sites(data)
        chosen = None
        if site_id:
            chosen = next((site for site in sites if site["id"] == site_id), None)
        if chosen is None:
            current = str(data.get("current") or "").strip()
            chosen = next((site for site in sites if site["id"] == current), sites[0])
        chosen.update(state)
        data["sites"] = sites
        data["current"] = chosen["id"]
        _write_website_config(data)
        return state
    data.update(state)
    _write_website_config(data)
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


def website_logins(settings=None):
    """The people who may enter, as [{'username', 'hash'}, ...]."""
    settings = website_settings() if settings is None else settings
    entries = []
    for item in settings.get("logins") or []:
        cleaned = _clean_login(item)
        if cleaned is not None:
            entries.append(cleaned)
    return entries


def website_login_names(settings=None):
    """The names of the people who may enter, never their passwords or hashes."""
    return [entry["username"] for entry in website_logins(settings)]


def website_is_protected(settings=None):
    """A name and password, or the home-network-only option, keeps people out."""
    settings = website_settings() if settings is None else settings
    return bool(website_logins(settings)) or bool(settings.get("local_only"))


def add_website_login(username, password, site_id=None):
    """Add one person who may enter, or give a name already on the list a new password."""
    name = " ".join(str(username or "").split())
    if not name:
        raise ValueError("Type the name of the person who may enter, and a password for them.")
    if not password:
        raise ValueError("Type a password for that person first.")
    settings = website_settings(site_id)
    for entry in settings["logins"]:
        if entry["username"] == name:
            entry["hash"] = hash_password(password)
            save_website_settings(settings, site_id)
            return settings
    settings["logins"].append({"username": name, "hash": hash_password(password)})
    save_website_settings(settings, site_id)
    return settings


def remove_website_login(username, site_id=None):
    """Take one person off the list of those who may enter."""
    name = " ".join(str(username or "").split())
    settings = website_settings(site_id)
    settings["logins"] = [entry for entry in settings["logins"]
                          if entry["username"] != name]
    save_website_settings(settings, site_id)
    return settings


def set_website_password(username, password, site_id=None):
    """Keep one name and the hash of its password on the list, replacing anyone who was there."""
    name = " ".join(str(username or "").split())
    if not name:
        raise ValueError("Type the name of the person who may enter, and a password for them.")
    if not password:
        raise ValueError("Type a password for that person first.")
    settings = website_settings(site_id)
    settings["logins"] = [{"username": name, "hash": hash_password(password)}]
    save_website_settings(settings, site_id)
    return settings


def clear_website_password(site_id=None):
    """Take everyone off the list, so the website no longer asks for a name and password."""
    settings = website_settings(site_id)
    settings["logins"] = []
    save_website_settings(settings, site_id)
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
        logins = {entry["username"]: entry["hash"] for entry in website_logins(settings)}
        no_listings = bool(settings.get("no_listings"))
        headers = bool(settings.get("headers"))
        redirects = {item["old"]: item["new"]
                     for item in _validate_website_redirects(settings.get("redirects", []))}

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
                """Ask for the name and password of one of the people on the list."""
                if not logins:
                    return True
                header = self.headers.get("Authorization") or ""
                if header.startswith("Basic "):
                    try:
                        given = base64.b64decode(header[6:].strip()).decode("utf-8", "replace")
                    except (ValueError, UnicodeDecodeError):
                        given = ""
                    name, _, password = given.partition(":")
                    for known, stored_hash in logins.items():
                        if (hmac.compare_digest(name.encode("utf-8"), known.encode("utf-8"))
                                and verify_password(stored_hash, password)):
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

            def _redirect_if_needed(self):
                request_path, separator, query = self.path.partition("?")
                destination = redirects.get(request_path)
                if destination is None:
                    return False
                location = destination + ("?" + query if separator else "")
                self.send_response(301)
                self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return True

            def do_GET(self):
                if self._may_use() and not self._redirect_if_needed():
                    super().do_GET()

            def do_HEAD(self):
                if self._may_use() and not self._redirect_if_needed():
                    super().do_HEAD()

            def send_error(self, code, message=None, explain=None):
                if code == 404:
                    try:
                        with open(os.path.join(folder, "404.html"), "rb") as error_page:
                            body = error_page.read()
                    except OSError:
                        return super().send_error(code, message, explain)
                    self.log_error("code %d, message %s", code, message)
                    self.send_response(code, message)
                    self.send_header("Connection", "close")
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.close_connection = True
                    if self.command != "HEAD":
                        self.wfile.write(body)
                    return
                return super().send_error(code, message, explain)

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
MC_VERSION_RE = re.compile(r"[0-9][0-9A-Za-z.+_-]*")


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


def _paper_builds(version, emit=None, quiet=False):
    """Paper's builds for one Minecraft version, newest first."""
    url = f"{PAPER_API}/versions/{urllib.parse.quote(str(version), safe='')}/builds"
    if quiet:
        request = urllib.request.Request(url, headers={"User-Agent": PAPER_USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=25) as response:
                return json.load(response)
        except Exception:
            return None
    try:
        return _paper_get(url, emit if emit is not None else (lambda _line: None))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise ValueError(
                f"Paper does not have a build for Minecraft {version}.") from exc
        raise RuntimeError(f"Paper's download service answered HTTP {exc.code}.") from exc


def _pick_stable_build(builds):
    """The newest stable build in Paper's list: {'id', 'download'}, or None when there is none."""
    if not isinstance(builds, list):
        return None
    newest = None
    for build in builds:
        download = (build.get("downloads") or {}).get("server:default") or {}
        if not download.get("url"):
            continue
        entry = {"id": build.get("id"), "download": download}
        if build.get("channel") == "STABLE":
            return entry
        if newest is None:
            newest = entry
    return newest


def _paper_stable_build_url(version, emit, quiet=False):
    builds = _paper_builds(version, emit, quiet=quiet)
    entry = _pick_stable_build(builds)
    return entry["download"] if entry else None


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


def server_installed(server_folder):
    """True when the server jar is in the folder, so the server has already been installed."""
    folder = os.path.expanduser(server_folder or "~")
    return os.path.isfile(os.path.join(folder, SERVER_JAR))


# ----------------------------------------------------- memory for the server

MEMORY_FILE = "minecraft.json"
SERVER_MEMORY_CHOICES = (0.5, 1, 1.5, 2, 3, 4, 6, 8, 12, 16)
DEFAULT_SERVER_MEMORY = 2
MEMORY_CHOICE_RE = re.compile(r"^(\d+(?:\.\d+)?)\s*(gb?|mb|m)?$")


def server_memory_config_path():
    return os.path.join(CONFIG_DIR, MEMORY_FILE)


def memory_choice_label(gigabytes):
    """A memory size in plain words: 0.5 -> "512 MB", 1.5 -> "1.5 GB", 4 -> "4 GB"."""
    value = float(gigabytes)
    if value < 1:
        return f"{int(round(value * 1024))} MB"
    text = f"{value:.1f}".rstrip("0").rstrip(".")
    return f"{text} GB"


def parse_memory_choice(value):
    """A size from the list or a label like "1.5 GB" or "512 MB", as GB."""
    if isinstance(value, bool):
        raise ValueError
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value or "").strip().lower().replace(" ", "")
    match = MEMORY_CHOICE_RE.match(text)
    if not match:
        raise ValueError
    amount = float(match.group(1))
    unit = match.group(2) or "gb"
    return amount / 1024 if unit.startswith("m") else amount


def check_server_memory(gigabytes):
    """The amount of memory the server may use, as one of the choices it offers."""
    offered = ", ".join(memory_choice_label(size) for size in SERVER_MEMORY_CHOICES)
    try:
        value = parse_memory_choice(gigabytes)
    except (TypeError, ValueError):
        raise ValueError(f"Choose one of these amounts: {offered}.")
    for size in SERVER_MEMORY_CHOICES:
        if abs(value - float(size)) < 1e-9:
            return int(size) if float(size).is_integer() else float(size)
    raise ValueError(f"Choose one of these amounts: {offered}.")


def server_memory():
    """How many GB the Minecraft server may use: the saved choice, else 2 GB."""
    try:
        with open(server_memory_config_path(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return DEFAULT_SERVER_MEMORY
    if not isinstance(data, dict):
        return DEFAULT_SERVER_MEMORY
    try:
        return check_server_memory(data.get("memory_gb"))
    except ValueError:
        return DEFAULT_SERVER_MEMORY


def save_server_memory(gigabytes):
    """Remember how much memory the server may use, for its next start."""
    value = check_server_memory(gigabytes)
    os.makedirs(CONFIG_DIR, exist_ok=True)
    path = server_memory_config_path()
    part = path + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump({"memory_gb": value}, fh, indent=1)
    os.replace(part, path)
    return value


def total_memory_mb():
    """How much memory this computer has, in MB, or None when it cannot be read."""
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def memory_span(megabytes):
    """MB as a Java size: whole gigabytes above 1024 MB, else megabytes. 2048 -> 2G."""
    if megabytes >= 1024 and megabytes % 1024 == 0:
        return f"{megabytes // 1024}G"
    return f"{megabytes}M"


def server_java_flags(memory_gb=None):
    """The Java memory flags for the server: -Xmx is the amount chosen, -Xms half of it."""
    gigs = check_server_memory(memory_gb if memory_gb is not None else server_memory())
    total = int(round(gigs * 1024))
    return [f"-Xmx{memory_span(total)}", f"-Xms{memory_span(max(256, total // 2))}"]


class MinecraftServer:
    """Runs the Paper server jar in a folder and lets the app stream output and send commands."""

    def __init__(self):
        self._proc = None
        self._folder = None

    @property
    def running(self):
        return self._proc is not None and self._proc.poll() is None

    @property
    def pid(self):
        """The process id of the server started from here, or None when it is stopped."""
        return self._proc.pid if self.running else None

    def jar_path(self, server_folder):
        return os.path.join(os.path.abspath(os.path.expanduser(server_folder)), SERVER_JAR)

    def start(self, server_folder, mc_version, on_line, progress=None, on_exit=None,
              memory_gb=None):
        if self.running:
            raise RuntimeError("The Minecraft server is already running.")
        folder = os.path.abspath(os.path.expanduser(server_folder))
        jar = self.jar_path(folder)
        if not os.path.isfile(jar):
            raise RuntimeError("The server is not installed yet. Press “Install the server” first.")
        needed = default_java_major(mc_version or detect_minecraft_version(folder))
        java = ensure_java(needed, on_line, progress=progress)
        flags = server_java_flags(memory_gb)
        on_line(f"Giving the server {flags[0][4:]} of memory ({flags[1][4:]} reserved at start).")
        proc = subprocess.Popen(
            [java, *flags, "-jar", jar, "--nogui"],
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


# ------------------------------------------------------- server stop trouble

LOG_TAIL_LINES = 5
LOG_PROBLEM_LIMIT = 30
LOG_ERROR_RE = re.compile(r"(?i)(error|exception|severe|fatal|caused by)")
LOG_WARNING_RE = re.compile(r"(?i)\bwarn(?:ing)?\b")
LOG_CAUSES = (
    ("memory",
     re.compile(r"(?i)(OutOfMemoryError|Java heap space|GC overhead limit exceeded|"
                  r"out of memory|insufficient memory|cannot create native thread)"),
     "The server ran out of memory. Close some other programs on this computer before "
     "starting it again, and try a smaller view-distance in the server settings so the world "
     "takes less memory."),
    ("port",
     re.compile(r"(?i)(Address already in use|BindException|FAILED TO BIND TO PORT|"
                  r"Perhaps a server is already running on that port)"),
     "Another program is already using the server's port ({port}). Close the other server or "
     "program that uses that port, then start this server again."),
    ("java",
     re.compile(r"(?i)(UnsupportedClassVersionError|more recent version of the Java Runtime|"
                  r"requires Java|class file version)"),
     "The server needs a newer Java version than it found. Press “Install the server” again so "
     "the right Java is downloaded, then start the server."),
    ("plugin",
     re.compile(r"(?i)(Could not load 'plugins/|Could not load plugin|Failed to load plugin|"
                  r"Error occurred while enabling|Error occurred while disabling|"
                  r"InvalidPluginException|Exception while enabling plugin)"),
     "A plugin could not be loaded or switched on. Move the plugin named in the log out of "
     "the plugins folder (or switch it off on the Plugins page), then start the server "
     "again."),
    ("world",
     re.compile(r"(?i)(corrupt|damaged|StreamCorruptedException|RegionFile|level\.dat|"
                  r"ZipException)"),
     "A world file looks damaged. You can put the newest backup back from the Backups page, "
     "or let the server make a new world by moving the damaged world folder aside first."),
)


def newest_server_log(server_folder):
    """The newest log file under <server folder>/logs, or '' when there is none."""
    folder = os.path.join(os.path.expanduser(server_folder or "~"), "logs")
    try:
        names = os.listdir(folder)
    except OSError:
        return ""
    candidates = []
    for name in names:
        if not name.lower().endswith((".log", ".log.gz")):
            continue
        path = os.path.join(folder, name)
        if not os.path.isfile(path):
            continue
        try:
            info = os.stat(path)
        except OSError:
            continue
        candidates.append((info.st_mtime, name, path))
    if not candidates:
        return ""
    candidates.sort()
    return candidates[-1][2]


def _read_server_log(path):
    """The log file's lines, or a RuntimeError when it cannot be read."""
    try:
        if path.lower().endswith(".gz"):
            with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
        else:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
    except (OSError, EOFError) as exc:
        raise RuntimeError(f"The log file {os.path.basename(path)} could not be read: {exc}") from exc
    return [line.rstrip("\r\n") for line in lines]


def server_log_trouble(server_folder, emit=None):
    """Read the newest server log and say in plain words what went wrong when it stopped.

    Returns {'available', 'log', 'message', 'errors', 'warnings', 'last_lines',
    'suggestions', 'lines', 'alarming'}.
    """
    say = emit if emit is not None else (lambda _line: None)
    path = newest_server_log(server_folder)
    if not path:
        return {"available": False, "log": "",
                "message": "No log file was found in the server folder yet.",
                "errors": [], "warnings": [], "last_lines": [], "suggestions": [],
                "lines": [], "alarming": False}
    name = os.path.basename(path)
    say(f"Reading the newest log file logs/{name}")
    lines = _read_server_log(path)
    say(f"Read {len(lines)} line(s) from logs/{name}")
    errors, warnings = [], []
    for line in lines:
        if LOG_ERROR_RE.search(line):
            errors.append(line)
        elif LOG_WARNING_RE.search(line):
            warnings.append(line)
    errors = errors[-LOG_PROBLEM_LIMIT:]
    warnings = warnings[-LOG_PROBLEM_LIMIT:]
    last_lines = []
    for line in reversed(lines):
        if line.strip():
            last_lines.append(line)
            if len(last_lines) >= LOG_TAIL_LINES:
                break
    last_lines.reverse()
    problems = errors + warnings
    suggestions = []
    port = server_port(server_folder)
    for _key, pattern, advice in LOG_CAUSES:
        if any(pattern.search(line) for line in problems):
            advice = advice.format(port=port)
            if advice not in suggestions:
                suggestions.append(advice)
    alarming = bool(errors or warnings or suggestions)
    if not alarming:
        message = (f"Nothing alarming was found in the newest log file logs/{name}. "
                   "The server stopped without errors.")
    else:
        parts = ["Something went wrong when the server stopped."]
        if errors:
            parts.append("Error lines:")
            parts.extend(f"  • {line}" for line in errors)
        if warnings:
            parts.append("Severe warning lines:")
            parts.extend(f"  • {line}" for line in warnings)
        if last_lines:
            parts.append("The last lines before it stopped:")
            parts.extend(f"  • {line}" for line in last_lines)
        if suggestions:
            parts.append("What to try:")
            parts.extend(f"  • {text}" for text in suggestions)
        else:
            parts.append("No common cause was recognised in these lines.")
        message = "\n".join(parts)
    say(message)
    picked = []
    for line in errors + warnings + last_lines:
        if line not in picked:
            picked.append(line)
    return {"available": True, "log": path, "message": message, "errors": errors,
            "warnings": warnings, "last_lines": last_lines, "suggestions": suggestions,
            "lines": picked, "alarming": alarming}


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
                label = str(version.get("version_number") or version.get("name") or "").strip()
                hashes = item.get("hashes")
                files.append({"filename": filename, "url": url_,
                              "size": int(item.get("size") or 0),
                              "hashes": dict(hashes) if isinstance(hashes, dict) else {},
                              "version": label or _plugin_name(filename)})
    return files


def _file_sha1(path):
    digest = hashlib.sha1()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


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


def check_plugin_updates(server_folder, mc_version, emit):
    """Compare the installed Modrinth plugins with the newest release for mc_version.

    Returns {'updates': [...], 'failed': [names]}. Each update says the plugin's name,
    filename and whether it is switched on, and the newer file and its version.
    """
    plugins_dir = os.path.join(os.path.expanduser(server_folder), "plugins")
    index = _plugin_index(plugins_dir)
    updates, failed = [], []
    for item in list_installed_plugins(server_folder):
        project_id = index.get(item["filename"])
        if not project_id:
            continue
        emit(f"Checking {item['name']}…")
        try:
            files = modrinth_plugin_files(project_id, mc_version, emit)
        except Exception as exc:
            emit(f"Could not check {item['name']}: {exc}")
            failed.append(item["name"])
            continue
        if not files:
            continue
        newest = files[0]
        installed_jar = item["filename"]
        if installed_jar.endswith(".jar.disabled"):
            installed_jar = installed_jar[:-len(".disabled")]
        if newest["filename"] == installed_jar:
            # The file name stayed the same, so its content is what tells new from old.
            latest_sha1 = str((newest.get("hashes") or {}).get("sha1") or "")
            if not latest_sha1:
                continue
            try:
                current = os.path.join(plugins_dir, item["filename"])
                if _file_sha1(current) == latest_sha1:
                    continue
            except OSError:
                continue
        updates.append({
            "name": item["name"],
            "filename": item["filename"],
            "enabled": item["enabled"],
            "project_id": project_id,
            "latest": newest["version"],
            "latest_filename": newest["filename"],
            "url": newest["url"],
            "size": int(newest.get("size") or 0),
        })
    emit(f"{len(updates)} update(s) available.")
    return {"updates": updates, "failed": failed}


def update_plugin(server_folder, mc_version, project_id, filename, emit):
    """Put the newest release of one Modrinth plugin in place of the old jar.

    The old jar is kept next to it with .old after its name, and the plugin stays
    switched on or off as it was. Returns the filename now in place.
    """
    plugins_dir = os.path.join(os.path.expanduser(server_folder), "plugins")
    if not (filename.endswith(".jar") or filename.endswith(".jar.disabled")):
        raise ValueError(f"{filename} is not a plugin jar.")
    current = os.path.join(plugins_dir, filename)
    if not os.path.isfile(current):
        raise FileNotFoundError(f"{filename} is not in the plugins folder.")
    files = modrinth_plugin_files(project_id, mc_version, emit)
    if not files:
        raise RuntimeError(f"No version of this plugin works with Minecraft {mc_version}.")
    newest = files[0]
    version = newest["version"]
    name = _plugin_name(filename)
    emit(f"Downloading {newest['filename']} ({int(newest.get('size') or 0) // 1024} KB)…")
    temp = os.path.join(plugins_dir, ".m73mz-update-download")
    _download(newest["url"], temp, emit)
    old_copy = current + ".old"
    shutil.copy2(current, old_copy)
    if filename.endswith(".jar.disabled"):
        new_name = newest["filename"] + ".disabled"
    else:
        new_name = newest["filename"]
    destination = os.path.join(plugins_dir, new_name)
    os.replace(temp, destination)
    if os.path.abspath(destination) != os.path.abspath(current):
        os.remove(current)
    index = _plugin_index(plugins_dir)
    index.pop(filename, None)
    index[new_name] = project_id
    _save_plugin_index(plugins_dir, index)
    emit(f"Updated {name} to {version}; the old jar is kept as {os.path.basename(old_copy)}")
    log_action("plugin", f"Updated plugin {name} to {version}")
    return new_name


def update_all_plugins(server_folder, mc_version, updates, emit):
    """Update each plugin in updates in turn, carrying on when one of them fails.

    Each entry is what check_plugin_updates reports: the plugin's name, filename,
    project_id and the newer version. Every plugin is updated the same way update_plugin
    does, keeping the old jar as a copy ending in .old and staying on or off as it was.
    Returns {'updated': [...], 'failed': [...]} naming each plugin that was updated
    (with the version and jar now in place) and each one that could not be.
    """
    updated, failed = [], []
    for update in updates or []:
        filename = update.get("filename", "")
        name = update.get("name") or _plugin_name(filename)
        emit(f"Updating {name}…")
        try:
            new_name = update_plugin(server_folder, mc_version, update.get("project_id", ""),
                                     filename, emit)
        except Exception as exc:
            emit(f"Could not update {name}: {exc}")
            failed.append({"name": name, "filename": filename, "error": str(exc)})
            continue
        updated.append({"name": name, "filename": filename, "new_filename": new_name,
                        "latest": update.get("latest", "")})
    emit(f"{len(updated)} plugin(s) updated, {len(failed)} failed.")
    return {"updated": updated, "failed": failed}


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


SERVER_LOG_DATE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})-\d+\.log(?:\.gz)?$")
SERVER_LOG_TIMESTAMP_RE = re.compile(
    r"^\[?(?P<date>\d{4}-\d{2}-\d{2})[ T](?P<time>\d{2}:\d{2}:\d{2})"
    r"(?:[,.]\d+)?")
SERVER_LOG_CLOCK_RE = re.compile(
    r"^\[?(?P<time>\d{2}:\d{2}:\d{2})(?:[,.]\d+)?(?:\]|\s)")
SERVER_PLAYER_EVENT_RE = re.compile(
    r"(?:^|:\s)(?P<name>[A-Za-z0-9_.-]{1,16}) "
    r"(?P<action>joined|left) the game(?:\s|$)")


def _player_time_text(timestamp):
    return time.strftime("%H:%M", time.localtime(timestamp))


def _play_duration_text(seconds):
    seconds = max(0, int(seconds))
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    days, hours = divmod(hours, 24)
    if days:
        return f"{days}d {hours}h" if hours else f"{days}d"
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m"
    return f"{seconds}s"


def server_players_today(server_folder, now=None):
    """Read Minecraft join/leave logs and total each player's play time today.

    Archived dated logs and the current latest.log are read without displaying any raw log
    lines. The result contains only names and times, never connection addresses.
    """
    folder = os.path.expanduser(server_folder or "")
    log_folder = os.path.join(folder, "logs")
    try:
        names = os.listdir(log_folder)
    except OSError:
        return {"available": False,
                "error": "The server log folder is missing or cannot be read.", "players": []}

    log_files = []
    for name in names:
        match = SERVER_LOG_DATE_RE.match(name)
        if name not in ("latest.log", "latest.log.gz") and not match:
            continue
        path = os.path.join(log_folder, name)
        try:
            info = os.stat(path)
        except OSError:
            return {"available": False,
                    "error": "A server log file could not be checked.", "players": []}
        if not os.path.isfile(path):
            continue
        try:
            file_day = (datetime.datetime.strptime(match.group(1), "%Y-%m-%d").date()
                        if match else datetime.datetime.fromtimestamp(info.st_mtime).date())
        except ValueError:
            continue
        log_files.append((file_day, name, path))

    if not log_files:
        return {"available": False,
                "error": "No server log files are available yet.", "players": []}

    events = []
    order = 0
    try:
        for file_day, name, path in sorted(log_files, key=lambda item: (item[0], item[1])):
            open_log = gzip.open if path.endswith(".gz") else open
            parsed = []
            previous_clock = None
            rollover_count = 0
            with open_log(path, "rt", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    timestamp_match = SERVER_LOG_TIMESTAMP_RE.match(line)
                    clock_match = (None if timestamp_match else SERVER_LOG_CLOCK_RE.match(line))
                    if timestamp_match:
                        clock = datetime.datetime.strptime(
                            timestamp_match.group("time"), "%H:%M:%S").time()
                        explicit = datetime.datetime.strptime(
                            timestamp_match.group("date") + " " + timestamp_match.group("time"),
                            "%Y-%m-%d %H:%M:%S")
                        previous_clock = (clock.hour * 3600 + clock.minute * 60 + clock.second)
                    elif clock_match:
                        clock = datetime.datetime.strptime(
                            clock_match.group("time"), "%H:%M:%S").time()
                        clock_seconds = clock.hour * 3600 + clock.minute * 60 + clock.second
                        if (previous_clock is not None
                                and previous_clock - clock_seconds > 12 * 60 * 60):
                            rollover_count += 1
                        previous_clock = clock_seconds
                        explicit = None
                    else:
                        continue

                    event = SERVER_PLAYER_EVENT_RE.search(line)
                    if not event:
                        continue
                    parsed.append((event.group("name"), event.group("action"),
                                   explicit, clock, rollover_count))

            for player, action, explicit, clock, rollovers_seen in parsed:
                if explicit is None:
                    event_day = file_day - datetime.timedelta(
                        days=rollover_count - rollovers_seen)
                    event_time = datetime.datetime.combine(event_day, clock)
                else:
                    event_time = explicit
                events.append((event_time.timestamp(), player, action, order))
                order += 1
    except Exception as exc:
        failed_name = os.path.basename(path) if "path" in locals() else "server logs"
        return {"available": False,
                "error": f"Could not read {failed_name}: {exc}", "players": []}

    now = time.time() if now is None else float(now)
    today = datetime.datetime.fromtimestamp(now).date()
    day_start = datetime.datetime.combine(today, datetime.time()).timestamp()
    unique_events = []
    seen_events = set()
    for event in events:
        key = event[:3]
        if key not in seen_events:
            seen_events.add(key)
            unique_events.append(event)
    events = sorted(unique_events, key=lambda event: (event[0], event[3]))
    active = {}
    sessions = []
    joins_today = {}
    leaves_today = {}
    for timestamp, player, action, _order in events:
        if day_start <= timestamp <= now:
            if action == "joined":
                joins_today.setdefault(player, []).append(timestamp)
            else:
                leaves_today[player] = max(timestamp, leaves_today.get(player, 0))
        if action == "joined":
            if player not in active:
                active[player] = timestamp
        else:
            started = active.pop(player, None)
            if started is None and day_start <= timestamp <= now:
                # The available log may begin after the player joined; count the known part
                # of the session from midnight rather than losing today's time.
                started = day_start
            if started is not None:
                sessions.append((player, started, timestamp, False))

    for player, started in active.items():
        sessions.append((player, started, now, True))

    totals = {}
    for player, started, ended, still_playing in sessions:
        if ended < day_start or started > now:
            continue
        overlap_start = max(started, day_start)
        overlap_end = min(ended, now)
        if overlap_end < overlap_start:
            continue
        item = totals.setdefault(player, {"seconds": 0, "active": False, "recent": 0})
        item["seconds"] += overlap_end - overlap_start
        item["active"] = item["active"] or still_playing
        item["recent"] = max(item["recent"], overlap_end)

    for player, joined in joins_today.items():
        if joined:
            totals.setdefault(player, {"seconds": 0, "active": False, "recent": 0})
            totals[player]["recent"] = max(totals[player]["recent"], max(joined))
    for player, left in leaves_today.items():
        if player in totals:
            totals[player]["recent"] = max(totals[player]["recent"], left)

    result = []
    for player, item in totals.items():
        first_join = min(joins_today[player]) if joins_today.get(player) else None
        last_left = leaves_today.get(player)
        result.append({
            "name": player,
            "first_joined": _player_time_text(first_join) if first_join is not None
                            else "Already online",
            "last_left": "Still playing" if item["active"] else
                        (_player_time_text(last_left) if last_left is not None else "—"),
            "duration": _play_duration_text(item["seconds"]),
            "_recent": now if item["active"] else item["recent"],
        })
    result.sort(key=lambda item: (-item["_recent"], item["name"].lower()))
    for item in result:
        item.pop("_recent")
    return {"available": True, "error": "", "players": result}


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


# ------------------------------------------------------- Playit for Minecraft

PLAYIT_ADDRESS_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
    r"(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*"
    r"(?::([0-9]{1,5}))?$")
PLAYIT_CLAIM_RE = re.compile(r"https://playit\.gg/claim/[0-9a-fA-F]+")
PLAYIT_KEY_URL = "https://playit-cloud.github.io/ppa/key.gpg"
PLAYIT_KEY_FILE = "/etc/apt/trusted.gpg.d/playit.gpg"
PLAYIT_LIST_FILE = "/etc/apt/sources.list.d/playit-cloud.list"
PLAYIT_REPO_LINE = (
    f"deb [signed-by={PLAYIT_KEY_FILE}] "
    "https://playit-cloud.github.io/ppa/data ./")
PLAYIT_PACKAGE = "/opt/playit/playit"


def playit_path():
    """The Playit command installed from its official Linux package, or None.

    The official package puts its command in /opt/playit, which is not on PATH,
    so that place is looked in first.
    """
    if os.path.isfile(PLAYIT_PACKAGE) and os.access(PLAYIT_PACKAGE, os.X_OK):
        return PLAYIT_PACKAGE
    return find_tool("playit") or find_tool("playit-cli")


def _playit_keyring(key_data):
    """The binary key from Playit's published ASCII-armored signing key."""
    begin = b"-----BEGIN PGP PUBLIC KEY BLOCK-----"
    if begin not in key_data:
        return key_data
    lines = key_data.decode("ascii").splitlines()
    start = None
    for index, line in enumerate(lines):
        if line.strip() == begin.decode():
            start = index + 1
            break
    if start is None:
        return key_data
    while start < len(lines) and lines[start].strip():
        start += 1
    body = []
    for line in lines[start + 1:]:
        if line.startswith("-----END PGP PUBLIC KEY BLOCK-----"):
            break
        if line.strip() and not line.startswith("="):
            body.append(line.strip())
    if not body:
        raise ValueError("Playit's package-signing key was empty or could not be read.")
    try:
        return base64.b64decode("".join(body), validate=True)
    except ValueError as exc:
        raise ValueError("Playit's package-signing key could not be read.") from exc


def ensure_playit(emit, progress=None):
    """Install Playit's official Debian package when the agent is not installed."""
    found = playit_path()
    if found:
        emit(f"Using Playit at {found}")
        return found
    apt_get = _require("apt-get", "apt")
    emit("Downloading Playit's official package-signing key…")
    request = urllib.request.Request(PLAYIT_KEY_URL, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        key_data = response.read()
    keyring = _playit_keyring(key_data)
    if not keyring:
        raise RuntimeError("Playit's package-signing key was empty. Check the internet "
                           "connection and try again.")
    with tempfile.TemporaryDirectory(prefix="m73mz-playit-") as folder:
        keyring_path = os.path.join(folder, "playit.gpg")
        with open(keyring_path, "wb") as fh:
            fh.write(keyring)
        script = ('set -e\n'
                  f'install -m 644 "$1" {shlex.quote(PLAYIT_KEY_FILE)}\n'
                  f"printf '%s\\n' {shlex.quote(PLAYIT_REPO_LINE)} "
                  f"> {shlex.quote(PLAYIT_LIST_FILE)}\n"
                  '"$2" update\n'
                  'DEBIAN_FRONTEND=noninteractive "$2" install -y playit\n')
        emit("Installing Playit from its official Debian repository. A password window may open…")
        code = stream(["/bin/sh", "-c", script, "sh", keyring_path, apt_get], emit, elevated=True)
        if code != 0:
            raise RuntimeError("Playit could not be installed. Check the technical details and "
                               "try again.")
    found = playit_path()
    if not found:
        raise RuntimeError("The Playit package installed, but its command could not be found.")
    emit(f"Playit is installed at {found}")
    return found


def _start_playit_service(emit, binary):
    """Start Playit's installed service with the desktop password prompt when it is stopped."""
    if os.path.realpath(binary) != PLAYIT_PACKAGE:
        return
    systemctl = find_tool("systemctl")
    if not systemctl:
        return
    try:
        state = run([systemctl, "is-active", "--quiet", "playit"], timeout=10)
        if state.returncode == 0:
            return
        load = run([systemctl, "show", "--property=LoadState", "--value", "playit.service"],
                   timeout=10)
    except (OSError, subprocess.SubprocessError):
        return
    if (load.stdout or "").strip() != "loaded":
        return
    emit("Starting the Playit background service. A password window may open…")
    code = stream([systemctl, "start", "playit"], emit, elevated=True)
    if code != 0:
        raise RuntimeError("The Playit background service could not be started. Check the "
                           "password window and try again.")


def check_playit_address(address):
    """Validate a Minecraft address copied from Playit's Tunnels page."""
    address = str(address or "").strip()
    match = PLAYIT_ADDRESS_RE.fullmatch(address)
    if not match:
        raise ValueError("Paste the Playit address only, such as example.joinmc.link or "
                         "example.ply.gg:12345 — do not include http://.")
    if match.group(1) and not 1 <= int(match.group(1)) <= 65535:
        raise ValueError("The port in the Playit address must be between 1 and 65535.")
    return address


class PlayitAgent:
    """Attach to Playit's background service while the Minecraft server is shared."""

    def __init__(self):
        self._proc = None
        self._binary = None
        self._stop_thread = None

    @property
    def running(self):
        return self._proc is not None and self._proc.poll() is None

    def start(self, on_line):
        if self.running:
            raise RuntimeError("Playit is already running from this page.")
        if self._stop_thread is not None and self._stop_thread.is_alive():
            self._stop_thread.join(timeout=25)
            if self._stop_thread.is_alive():
                raise RuntimeError("Playit is still stopping. Wait a moment and try again.")
        binary = playit_path()
        if not binary:
            raise RuntimeError("The Playit package is not installed yet.")
        _start_playit_service(on_line, binary)
        proc = subprocess.Popen(
            [binary, "--stdout"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        self._proc = proc
        self._binary = binary

        def pump():
            try:
                for line in proc.stdout:
                    on_line(line.rstrip("\n"))
            finally:
                code = proc.wait()
                if self._proc is proc:
                    on_line(f"[Playit stopped — exit code {code}]")

        threading.Thread(target=pump, daemon=True).start()
        return proc

    def stop(self, on_line=None, wait=False):
        proc, self._proc = self._proc, None
        binary, self._binary = self._binary, None
        if proc is None and binary is None:
            if wait and self._stop_thread is not None:
                self._stop_thread.join(timeout=25)
            return

        def finish():
            stopped = False
            if binary:
                try:
                    result = subprocess.run([binary, "stop"], capture_output=True, text=True,
                                            timeout=20)
                    for text in (result.stdout, result.stderr):
                        for line in (text or "").splitlines():
                            if on_line is not None:
                                on_line(line)
                    stopped = result.returncode == 0
                except (OSError, subprocess.SubprocessError) as exc:
                    if on_line is not None:
                        on_line(f"Could not stop the Playit service cleanly: {exc}")
            if proc is not None and proc.poll() is None:
                if stopped:
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.terminate()
                        _reap(proc)
                else:
                    proc.terminate()
                    _reap(proc)
            if on_line is not None:
                on_line("Playit stopped. Your Minecraft tunnel is offline.")

        thread = threading.Thread(target=finish, daemon=True)
        self._stop_thread = thread
        thread.start()
        if wait:
            thread.join(timeout=25)


# -------------------------------------------------- staff panel (StaffPanel plugin)

STAFFPANEL_REPO = "orbit-cyber/StaffPanel"
STAFFPANEL_RELEASE_API = f"https://api.github.com/repos/{STAFFPANEL_REPO}/releases/tags/latest"
STAFFPANEL_RELEASES_PAGE = f"https://github.com/{STAFFPANEL_REPO}/releases/latest"
STAFFPANEL_PLUGIN_NAME = "StaffPanel"
STAFFPANEL_DEFAULT_PORT = 8724


def _staffpanel_plugins_dir(server_folder):
    return os.path.join(os.path.expanduser(server_folder), "plugins")


def _staffpanel_jars(plugins_dir):
    """Every StaffPanel jar in a plugins folder, switched on or off."""
    found = []
    try:
        names = sorted(os.listdir(plugins_dir))
    except OSError:
        return found
    for name in names:
        if not os.path.isfile(os.path.join(plugins_dir, name)):
            continue
        if name.endswith(".jar.disabled"):
            stem, enabled = name[:-len(".jar.disabled")], False
        elif name.endswith(".jar"):
            stem, enabled = name[:-len(".jar")], True
        else:
            continue
        if stem.lower().startswith(STAFFPANEL_PLUGIN_NAME.lower()):
            found.append({"filename": name, "enabled": enabled,
                          "version": _staffpanel_version(stem)})
    return found


def _staffpanel_version(stem):
    """The version written in a jar name like StaffPanel-1.11.0, or ""."""
    match = re.match(r"(?i)staffpanel[-_ ]*([0-9][0-9A-Za-z._-]*)", stem)
    return match.group(1) if match else ""


def _yaml_scalars(path):
    """The simple "key: value" lines of a YAML file as nested dicts.

    Enough for StaffPanel's config.yml: nesting comes from indentation, lists and
    multi-line values are skipped, which is all the panel settings need.
    """
    values = {}
    stack = [(-1, values)]
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return values
    for raw in lines:
        line = raw.rstrip("\r\n").rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("- "):
            continue
        if ":" not in stripped:
            continue
        indent = len(line) - len(line.lstrip(" "))
        key, _, rest = stripped.partition(":")
        key, rest = key.strip(), rest.strip()
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if not stack:
            stack = [(-1, values)]
        holder = stack[-1][1]
        if rest == "":
            holder[key] = {}
            stack.append((indent, holder[key]))
        else:
            holder[key] = _yaml_scalar(rest)
    return values


def _yaml_scalar(text):
    if text[:1] in ("'", '"'):
        quote = text[0]
        end = text.find(quote, 1)
        if end > 0:
            return text[1:end]
    return text.split(" #")[0].strip()


def _yaml_flag(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "yes", "on", "1")


def _staffpanel_port(value):
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return STAFFPANEL_DEFAULT_PORT
    return port if 1 <= port <= 65535 else STAFFPANEL_DEFAULT_PORT


def staffpanel_state(server_folder):
    """Whether StaffPanel is installed and where its web panel can be opened."""
    folder = os.path.expanduser(server_folder)
    plugins_dir = _staffpanel_plugins_dir(folder)
    jars = _staffpanel_jars(plugins_dir)
    enabled = [item for item in jars if item["enabled"]]
    chosen = (enabled or jars or [None])[0]
    data_dir = os.path.join(plugins_dir, STAFFPANEL_PLUGIN_NAME)
    config = _yaml_scalars(os.path.join(data_dir, "config.yml"))
    panel = config.get("panel") if isinstance(config.get("panel"), dict) else {}
    remote = panel.get("remote") if isinstance(panel.get("remote"), dict) else {}
    port = _staffpanel_port(panel.get("port"))
    site_url = str(remote.get("site-url") or "").strip()
    if not site_url.startswith(("https://", "http://")):
        site_url = ""
    remote_on = _yaml_flag(remote.get("enabled")) and bool(site_url)
    local_url = f"http://127.0.0.1:{port}/"
    network_url = f"http://{lan_address()}:{port}/"
    return {
        "installed": bool(jars),
        "enabled": bool(enabled),
        "jar": chosen["filename"] if chosen else "",
        "version": chosen["version"] if chosen else "",
        "panel_enabled": _yaml_flag(panel.get("enabled"), True),
        "port": port,
        "remote": remote_on,
        "site_url": site_url,
        "local_url": local_url,
        "network_url": network_url,
        "open_url": site_url if remote_on else local_url,
        "share_url": site_url if remote_on else network_url,
        "started": os.path.isfile(os.path.join(data_dir, "staff.json")),
    }


def _github_json(url, emit):
    emit(f"GET {url}")
    request = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
    })
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise RuntimeError(
                f"GitHub has nothing published at {STAFFPANEL_REPO} for this account — the "
                f"project may be private. Download a {STAFFPANEL_PLUGIN_NAME} jar from "
                f"{STAFFPANEL_RELEASES_PAGE} and press “Install from file…”") from exc
        raise RuntimeError(f"GitHub answered HTTP {exc.code}.") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"GitHub could not be reached: {exc.reason}") from exc


def staffpanel_release(emit):
    """The newest StaffPanel jar published on the project's GitHub release."""
    data = _github_json(STAFFPANEL_RELEASE_API, emit)
    assets = data.get("assets") if isinstance(data, dict) else None
    for asset in assets or []:
        if not isinstance(asset, dict):
            continue
        name = os.path.basename(str(asset.get("name") or ""))
        url = str(asset.get("browser_download_url") or "")
        if (name.lower().startswith(STAFFPANEL_PLUGIN_NAME.lower())
                and name.endswith(".jar") and url.startswith("https://")):
            return {"filename": name, "url": url, "size": int(asset.get("size") or 0)}
    raise RuntimeError("The newest StaffPanel release has no jar attached. Download a "
                       f"{STAFFPANEL_PLUGIN_NAME} jar from {STAFFPANEL_RELEASES_PAGE} and "
                       "press “Install from file…”.")


def _remove_other_staffpanel_jars(plugins_dir, keep, emit):
    removed = []
    for item in _staffpanel_jars(plugins_dir):
        if item["filename"] == keep:
            continue
        try:
            os.remove(os.path.join(plugins_dir, item["filename"]))
        except OSError:
            continue
        removed.append(item["filename"])
        emit(f"Removed older copy {item['filename']}")
    return removed


def install_staffpanel(server_folder, emit=None):
    """Download the newest StaffPanel jar from GitHub into <server>/plugins."""
    say = emit if emit is not None else (lambda _line: None)
    plugins_dir = _staffpanel_plugins_dir(server_folder)
    os.makedirs(plugins_dir, exist_ok=True)
    release = staffpanel_release(say)
    filename = release["filename"]
    say(f"Downloading {filename} ({release['size'] // 1024} KB)…")
    _download(release["url"], os.path.join(plugins_dir, filename), say)
    replaced = _remove_other_staffpanel_jars(plugins_dir, filename, say)
    version = _staffpanel_version(filename[:-len(".jar")])
    say(f"Saved {os.path.join(plugins_dir, filename)}")
    log_action("plugin", f"Installed StaffPanel {version}".strip())
    return {"filename": filename, "version": version, "replaced": replaced}


def _check_staffpanel_jar(path):
    """Make sure a chosen jar really is the StaffPanel plugin."""
    try:
        with zipfile.ZipFile(path) as jar:
            text = jar.read("plugin.yml").decode("utf-8", "replace")
    except (zipfile.BadZipFile, KeyError, OSError):
        raise ValueError("That file is not a Minecraft plugin jar: there is no plugin.yml "
                         "inside it.")
    match = re.search(r"(?m)^name:\s*['\"]?([^'\"\s#]+)", text)
    if not match or match.group(1).lower() != STAFFPANEL_PLUGIN_NAME.lower():
        raise ValueError("That jar is not StaffPanel. Choose the StaffPanel jar its project "
                         "publishes.")


def install_staffpanel_from_file(server_folder, source_path, emit=None):
    """Copy a StaffPanel jar picked on this computer into <server>/plugins."""
    say = emit if emit is not None else (lambda _line: None)
    source = os.path.abspath(os.path.expanduser(str(source_path or "")))
    if not os.path.isfile(source):
        raise FileNotFoundError("That file could not be found.")
    filename = os.path.basename(source)
    if not filename.lower().endswith(".jar"):
        raise ValueError("Choose a StaffPanel .jar file.")
    _check_staffpanel_jar(source)
    plugins_dir = _staffpanel_plugins_dir(server_folder)
    os.makedirs(plugins_dir, exist_ok=True)
    target = os.path.join(plugins_dir, filename)
    if os.path.abspath(source) != os.path.abspath(target):
        shutil.copyfile(source, target)
        say(f"Copied {source} to {target}")
    replaced = _remove_other_staffpanel_jars(plugins_dir, filename, say)
    version = _staffpanel_version(filename[:-len(".jar")])
    log_action("plugin", f"Installed StaffPanel {version}".strip())
    return {"filename": filename, "version": version, "replaced": replaced}


def staffpanel_ready(server_folder):
    """True when a switched-on StaffPanel jar is in the server's plugins folder."""
    return any(item["enabled"]
               for item in _staffpanel_jars(_staffpanel_plugins_dir(server_folder)))


def _entry_number(value):
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def staffpanel_punishments(server_folder):
    """The StaffPanel bans and mutes still in force, newest first."""
    path = os.path.join(_staffpanel_plugins_dir(server_folder), STAFFPANEL_PLUGIN_NAME,
                        "punishments.json")
    now = time.time() * 1000.0
    rows = []
    for entry in _read_json_list(path):
        if not isinstance(entry, dict):
            continue
        kind = str(entry.get("type") or "").strip().lower()
        if kind not in ("ban", "mute"):
            continue
        if entry.get("active") is False or entry.get("revokedBy"):
            continue
        expires = _entry_number(entry.get("expiresAt"))
        if expires and expires <= now:
            continue
        name = str(entry.get("player") or "").strip()
        if not name:
            continue
        rows.append({
            "id": str(entry.get("id") or ""),
            "kind": kind,
            "name": name,
            "reason": _clean_text(entry.get("reason")) or "No reason given",
            "until": expires / 1000.0 if expires else None,
            "by": _clean_text(entry.get("staff")),
            "created": _entry_number(entry.get("createdAt")),
        })
    rows.sort(key=lambda item: item["created"], reverse=True)
    for row in rows:
        del row["created"]
    return rows


def staffpanel_punishment_id(server_folder, player, kind):
    """The id of the StaffPanel punishment in force for a player, or "" when none."""
    wanted = str(player or "").strip().lower()
    for row in staffpanel_punishments(server_folder):
        if row["kind"] == kind and row["name"].lower() == wanted and row["id"]:
            return row["id"]
    return ""


def _rcon_staffpanel(server_folder, command, emit, ok_words):
    """Send a StaffPanel command over RCON and fail when StaffPanel did not do it."""
    reply = _rcon(server_folder, command, emit, strict=True)
    plain = re.sub(r"§.", "", reply or "").lower()
    if not any(word in plain for word in ok_words):
        raise RconError(f"StaffPanel answered: {(reply or '').strip() or 'nothing'}. "
                        "Restart the Minecraft server if StaffPanel was just installed.")
    return reply


def _staffpanel_duration(hours):
    """A length StaffPanel understands: 1h, 1d, 7d, 30d or perm."""
    if not hours:
        return "perm"
    try:
        number = float(hours)
    except (TypeError, ValueError):
        return "perm"
    known = {1: "1h", 24: "1d", 168: "7d", 720: "30d"}
    if number in known:
        return known[number]
    minutes = int(round(number * 60))
    if minutes <= 0:
        return "perm"
    if minutes % 60 == 0:
        return f"{minutes // 60}h"
    return f"{minutes}m"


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
    seen = {(row["kind"], row["name"].lower()) for row in rows}
    for item in staffpanel_punishments(server_folder):
        key = (item["kind"], item["name"].lower())
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "kind": item["kind"],
            "name": item["name"],
            "reason": item["reason"],
            "until": item["until"],
            "by": item["by"],
        })
    rows.sort(key=lambda item: (item["kind"], item["name"].lower()))
    return rows


def kick_player(server_folder, player, reason="", operator=None, emit=None):
    player = check_player_name(player)
    reason = _clean_text(reason)
    detail = f"{player}" + (f" — {reason}" if reason else "")
    if staffpanel_ready(server_folder):
        command = f"punish {player} kick perm {reason or 'No reason given'}"
        reply = _rcon_staffpanel(server_folder, command, emit, ("applied to",))
    else:
        command = f"kick {player}" + (f" {reason}" if reason else "")
        reply = _rcon(server_folder, command, emit, strict=True)
    log_action("kick", detail, operator)
    return reply


def ban_player(server_folder, player, reason="", hours=None, operator=None, emit=None):
    """Ban a player, temporarily when hours is given. Returns when the ban ends, or None."""
    player = check_player_name(player)
    reason = _clean_text(reason)
    operator = operator or operator_name()
    until = time.time() + float(hours) * 3600 if hours else None
    if staffpanel_ready(server_folder):
        command = (f"punish {player} ban {_staffpanel_duration(hours)} "
                   f"{reason or 'No reason given'}")
        _rcon_staffpanel(server_folder, command, emit, ("applied to",))
    else:
        command = f"ban {player}" + (f" {reason}" if reason else "")
        _rcon(server_folder, command, emit, strict=True)
        _set_moderation_entry("bans", player, until, reason, operator)
    detail = f"{player}" + (f" — {reason}" if reason else "")
    detail += f" (until {format_time(until)})" if until else " (until unbanned)"
    log_action("ban", detail, operator)
    return until


def pardon_player(server_folder, player, operator=None, emit=None):
    player = check_player_name(player)
    if staffpanel_ready(server_folder):
        punishment = staffpanel_punishment_id(server_folder, player, "ban")
        if punishment:
            reply = _rcon_staffpanel(server_folder, f"unpunish {punishment} lifted from the app",
                                     emit, ("revoked", "reversed"))
            _drop_moderation_entry("bans", player)
            log_action("unban", player, operator)
            return reply
    reply = _rcon(server_folder, f"pardon {player}", emit, strict=True)
    _drop_moderation_entry("bans", player)
    log_action("unban", player, operator)
    return reply


def mute_player(server_folder, player, reason="", hours=None, operator=None, emit=None):
    """Mute a player, temporarily when hours is given. Returns when the mute ends, or None."""
    player = check_player_name(player)
    reason = _clean_text(reason)
    operator = operator or operator_name()
    until = time.time() + float(hours) * 3600 if hours else None
    if staffpanel_ready(server_folder):
        command = (f"punish {player} mute {_staffpanel_duration(hours)} "
                   f"{reason or 'No reason given'}")
        _rcon_staffpanel(server_folder, command, emit, ("applied to",))
    else:
        command = f"mute {player}" + (f" {reason}" if reason else "")
        _rcon(server_folder, command, emit)
        _set_moderation_entry("mutes", player, until, reason, operator)
    detail = f"{player}" + (f" — {reason}" if reason else "")
    detail += f" (until {format_time(until)})" if until else " (until unmuted)"
    log_action("mute", detail, operator)
    return until


def unmute_player(server_folder, player, operator=None, emit=None):
    player = check_player_name(player)
    if staffpanel_ready(server_folder):
        punishment = staffpanel_punishment_id(server_folder, player, "mute")
        if punishment:
            reply = _rcon_staffpanel(server_folder, f"unpunish {punishment} lifted from the app",
                                     emit, ("revoked", "reversed"))
            _drop_moderation_entry("mutes", player)
            log_action("unmute", player, operator)
            return reply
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


# ------------------------------------------------------------- announcer

ANNOUNCER_FILE = "announcer.json"
ANNOUNCE_LEVELS = ("major", "regular", "minor")
ANNOUNCE_LEVEL_LABELS = {
    "major": "MAJOR restart",
    "regular": "Regular restart",
    "minor": "Minor restart",
}
ANNOUNCE_LEVEL_HEADS = {
    "major": "!!! MAJOR RESTART !!!",
    "regular": "-- SERVER RESTART --",
    "minor": "~ MINOR RESTART ~",
}
ANNOUNCE_LEVEL_TEXTS = {
    "major": ("A major restart is happening now. Please stop what you are doing and "
              "find a safe place."),
    "regular": "The server is restarting. You may be disconnected for a moment.",
    "minor": "A quick minor restart is happening. Nothing to worry about.",
}
ANNOUNCE_COLORS = (
    ("Red", "red"), ("Dark red", "dark_red"), ("Gold", "gold"), ("Yellow", "yellow"),
    ("Green", "green"), ("Dark green", "dark_green"), ("Aqua", "aqua"),
    ("Dark aqua", "dark_aqua"), ("Blue", "blue"), ("Dark blue", "dark_blue"),
    ("Light purple", "light_purple"), ("Dark purple", "dark_purple"), ("White", "white"),
    ("Gray", "gray"), ("Dark gray", "dark_gray"), ("Black", "black"),
)
ANNOUNCE_PREVIEW_COLORS = {
    "black": "#000000", "dark_blue": "#0000AA", "dark_green": "#00AA00",
    "dark_aqua": "#00AAAA", "dark_red": "#AA0000", "dark_purple": "#AA00AA",
    "gold": "#FFAA00", "gray": "#AAAAAA", "dark_gray": "#555555", "blue": "#5555FF",
    "green": "#55FF55", "aqua": "#55FFFF", "red": "#FF5555", "light_purple": "#FF55FF",
    "yellow": "#FFFF55", "white": "#FFFFFF",
}
ANNOUNCE_DEFAULT_LEVEL = "regular"
ANNOUNCE_DEFAULT_HEADING_COLOR = "gold"
ANNOUNCE_DEFAULT_TEXT_COLOR = "white"


def announcer_config_path():
    return os.path.join(CONFIG_DIR, ANNOUNCER_FILE)


def check_announce_level(value):
    """One of the announcer's restart levels, falling back to regular."""
    text = str(value or "").strip().lower()
    if text in ANNOUNCE_LEVELS:
        return text
    for key, label in ANNOUNCE_LEVEL_LABELS.items():
        if label.lower() == text or label.split()[0].lower() == text:
            return key
    return ANNOUNCE_DEFAULT_LEVEL


def announce_color_label(code):
    """The display name of a Minecraft colour code."""
    for label, name in ANNOUNCE_COLORS:
        if name == code:
            return label
    return "White"


def check_announce_color(value, default=ANNOUNCE_DEFAULT_TEXT_COLOR):
    """A Minecraft chat colour from its name or code, else the default."""
    text = str(value or "").strip()
    lowered = text.lower().replace(" ", "_")
    if lowered in ANNOUNCE_PREVIEW_COLORS:
        return lowered
    for label, code in ANNOUNCE_COLORS:
        if label.lower() == text.lower():
            return code
    return default


def read_announcer():
    """The saved announcer choice: restart level and the two chat colours."""
    settings = {
        "level": ANNOUNCE_DEFAULT_LEVEL,
        "heading_color": ANNOUNCE_DEFAULT_HEADING_COLOR,
        "text_color": ANNOUNCE_DEFAULT_TEXT_COLOR,
    }
    try:
        with open(announcer_config_path(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return settings
    if not isinstance(data, dict):
        return settings
    settings["level"] = check_announce_level(data.get("level"))
    settings["heading_color"] = check_announce_color(
        data.get("heading_color"), ANNOUNCE_DEFAULT_HEADING_COLOR)
    settings["text_color"] = check_announce_color(
        data.get("text_color"), ANNOUNCE_DEFAULT_TEXT_COLOR)
    return settings


def save_announcer(level="regular", heading_color="gold", text_color="white"):
    """Remember the announcer choice so the page opens with it next time."""
    settings = {
        "level": check_announce_level(level),
        "heading_color": check_announce_color(heading_color,
                                              ANNOUNCE_DEFAULT_HEADING_COLOR),
        "text_color": check_announce_color(text_color, ANNOUNCE_DEFAULT_TEXT_COLOR),
    }
    os.makedirs(CONFIG_DIR, exist_ok=True)
    part = announcer_config_path() + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump(settings, fh, indent=1)
    os.replace(part, announcer_config_path())
    return settings


def announcement_heading(level):
    return ANNOUNCE_LEVEL_HEADS[check_announce_level(level)]


def announcement_text(level="regular", message=""):
    """The words of an announcement: what was typed, else the level's own words."""
    cleaned = _clean_text(message)
    if cleaned:
        return cleaned
    return ANNOUNCE_LEVEL_TEXTS[check_announce_level(level)]


def restart_notice_text(level="regular"):
    """What the five-minute warning before a scheduled restart says for a level."""
    return RESTART_NOTICE_TEXTS[check_announce_level(level)]


def announcement_components(level="regular", message="", heading_color=None,
                            text_color=None):
    """The tellraw text components for an announcement: coloured and styled."""
    level = check_announce_level(level)
    heading = check_announce_color(heading_color or ANNOUNCE_DEFAULT_HEADING_COLOR)
    body_color = check_announce_color(text_color or ANNOUNCE_DEFAULT_TEXT_COLOR)
    body = announcement_text(level, message)
    head = ANNOUNCE_LEVEL_HEADS[level]
    if level == "major":
        rule = "=" * 40
        return [
            {"text": rule, "color": heading, "bold": True},
            {"text": "\n"},
            {"text": head, "color": heading, "bold": True},
            {"text": "\n"},
            {"text": body, "color": body_color},
            {"text": "\n"},
            {"text": rule, "color": heading, "bold": True},
        ]
    if level == "minor":
        return [
            {"text": f"{head} ", "color": heading, "bold": True},
            {"text": body, "color": body_color},
        ]
    return [
        {"text": head, "color": heading, "bold": True},
        {"text": "\n"},
        {"text": body, "color": body_color},
    ]


def announce_command(level="regular", message="", heading_color=None, text_color=None):
    """The Minecraft command that shows the coloured announcement to everyone playing."""
    components = announcement_components(level, message, heading_color, text_color)
    payload = json.dumps(components, ensure_ascii=False, separators=(",", ":"))
    return f"tellraw @a {payload}"


def announcement_summary(level="regular", message=""):
    """A short plain-words line about an announcement, for the action log."""
    label = ANNOUNCE_LEVEL_LABELS[check_announce_level(level)]
    return f"{label}: {announcement_text(level, message)}"


def send_announcement(server_folder, level="regular", message="", heading_color=None,
                      text_color=None, operator=None, emit=None):
    """Send a coloured MAJOR, regular or minor announcement to the server over RCON."""
    settings = save_announcer(level, heading_color or ANNOUNCE_DEFAULT_HEADING_COLOR,
                              text_color or ANNOUNCE_DEFAULT_TEXT_COLOR)
    command = announce_command(settings["level"], message, settings["heading_color"],
                               settings["text_color"])
    reply = _rcon(server_folder, command, emit)
    log_action("announce", announcement_summary(settings["level"], message), operator)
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


SSH_AUTH_LOG_FILES = ("/var/log/auth.log", "/var/log/secure")
SSH_AUTH_LOG_TAIL_BYTES = 2 * 1024 * 1024
SSH_LOGIN_ATTEMPT_LIMIT = 50
SSH_SYSLOG_TIME_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2})\s+")
SSH_AUTH_DAEMON_RE = re.compile(r"(?:^|\s)sshd(?:-[A-Za-z]+)?(?:\[\d+\])?:\s*(.*)$")
SSH_ACCEPTED_RE = re.compile(
    r"\bAccepted\s+\S+\s+for\s+(?P<username>\S+)\s+from\s+(?P<address>\S+)")
SSH_FAILED_RE = re.compile(
    r"\bFailed\s+\S+\s+for\s+(?:invalid user\s+)?(?P<username>\S+)\s+"
    r"from\s+(?P<address>\S+)")
SSH_INVALID_USER_RE = re.compile(
    r"\bInvalid user\s+(?P<username>\S+)\s+from\s+(?P<address>\S+)")


def _ssh_syslog_timestamp(line, now):
    match = SSH_SYSLOG_TIME_RE.match(line)
    if not match:
        return None
    try:
        month = datetime.datetime.strptime(match.group("month"), "%b").month
        day = int(match.group("day"))
        hour, minute, second = (int(part) for part in match.group("clock").split(":"))
        current_year = datetime.datetime.fromtimestamp(now).year
        candidates = [datetime.datetime(year, month, day, hour, minute, second)
                      for year in (current_year, current_year - 1)]
        valid = [candidate.timestamp() for candidate in candidates
                 if candidate.timestamp() <= now + 86400]
    except (ValueError, OverflowError, OSError):
        return None
    return max(valid) if valid else None


def parse_ssh_login_attempts(text, now=None, limit=SSH_LOGIN_ATTEMPT_LIMIT):
    """Parse SSH success and failure records without retaining raw log lines or secrets."""
    now = time.time() if now is None else float(now)
    attempts = []
    seen = set()
    for index, line in enumerate(str(text or "").splitlines()):
        timestamp = _ssh_syslog_timestamp(line, now)
        if timestamp is None:
            continue
        daemon = SSH_AUTH_DAEMON_RE.search(line)
        if daemon is None:
            continue
        message = daemon.group(1)
        match = SSH_ACCEPTED_RE.search(message)
        result = "Successful"
        if match is None:
            match = SSH_FAILED_RE.search(message)
            result = "Failed"
        if match is None:
            match = SSH_INVALID_USER_RE.search(message)
            result = "Failed"
        if match is None:
            continue
        username = match.group("username").strip()
        address = match.group("address").strip()
        if not username or not address:
            continue
        key = (timestamp, username, address, result)
        if key in seen:
            continue
        seen.add(key)
        attempts.append({
            "_timestamp": timestamp,
            "_index": index,
            "time": format_time(timestamp),
            "username": username,
            "address": address,
            "result": result,
        })
    attempts.sort(key=lambda item: (item["_timestamp"], item["_index"]), reverse=True)
    for attempt in attempts:
        attempt.pop("_timestamp")
        attempt.pop("_index")
    try:
        limit = max(0, int(limit))
    except (TypeError, ValueError):
        limit = SSH_LOGIN_ATTEMPT_LIMIT
    return attempts[:limit]


def _read_ssh_log_tail(path):
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        start = max(0, size - SSH_AUTH_LOG_TAIL_BYTES)
        fh.seek(start)
        data = fh.read()
    if start:
        data = data.split(b"\n", 1)[1] if b"\n" in data else b""
    return data.decode("utf-8", errors="replace")


def recent_ssh_logins(log_paths=None, now=None, limit=SSH_LOGIN_ATTEMPT_LIMIT):
    """Read recent SSH logins from the system authentication log, without exposing secrets."""
    if isinstance(log_paths, (str, os.PathLike)):
        paths = (os.fspath(log_paths),)
    else:
        paths = tuple(log_paths or SSH_AUTH_LOG_FILES)
    readable = []
    for path in paths:
        try:
            readable.append(_read_ssh_log_tail(path))
        except OSError:
            continue
    if not readable:
        return {
            "available": False,
            "message": "The system authentication log is unavailable because it could not be read.",
            "attempts": [],
        }
    attempts = parse_ssh_login_attempts("\n".join(readable), now=now, limit=limit)
    return {
        "available": True,
        "message": (f"Showing {len(attempts)} recent SSH login attempt(s), newest first."
                    if attempts else "No recent SSH login attempts were found."),
        "attempts": attempts,
    }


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
    apt_get = find_tool("apt-get")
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
    ufw = find_tool("ufw")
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

APP_VERSION = "1.0.0"           # for a copy run from source; build-deb.sh stamps its own
GITHUB_REPO = "orbit-cyber/m73mz"
RELEASES_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
RELEASES_PAGE = f"https://github.com/{GITHUB_REPO}/releases"
UPDATE_FILE = "update-check.json"
UPDATE_CHECK_SECONDS = 24 * 60 * 60
UPDATE_FIELDS = ("version", "date", "page", "deb_url", "deb_name")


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


def packaged_copy():
    """True when this copy came from the .deb, so a newer one can simply replace it."""
    query = find_tool("dpkg-query")
    if not query:
        return False
    try:
        proc = run([query, "-W", "-f=${Status}", "m73mz"], timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and "install ok installed" in (proc.stdout or "")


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
    for key in (*UPDATE_FIELDS, "etag"):
        if not isinstance(data.get(key), str):
            data[key] = ""
    return data


def save_update_cache(data):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    part = update_file() + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
    os.replace(part, update_file())


def latest_release(emit=None, etag=""):
    """The newest published release on the project's GitHub page.

    With `etag` (the tag GitHub gave that answer before) GitHub is only asked whether the
    release changed: an unchanged one is answered 304, returned here as None, and a 304
    does not count against GitHub's rate limit.
    """
    say = emit if emit is not None else (lambda _line: None)
    say(f"Looking up the newest release at {RELEASES_API}")
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    if etag:
        headers["If-None-Match"] = etag
    request = urllib.request.Request(RELEASES_API, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            data = json.load(response)
            tag = str(response.headers.get("ETag") or "")
    except urllib.error.HTTPError as exc:
        if exc.code == 304 and etag:
            say("The newest release has not changed.")
            return None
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
        "etag": tag,
    }
    say(f"Newest release: {version}" + (f" ({release['date'][:10]})" if release["date"] else ""))
    return release


def check_for_update(emit=None, force=False):
    """Compare this copy with the newest release, asking GitHub at most once a day.

    Returns {'current', 'latest', 'date', 'page', 'deb_url', 'deb_name', 'newer',
    'checked_at', 'from_cache'}. With force=True the day-old answer is ignored and GitHub
    is asked now; when it already knows the release (etag) that question is a cheap
    "has it changed?" that is answered 304 and does not count against the rate limit.
    """
    say = emit if emit is not None else (lambda _line: None)
    current = installed_version()
    cache = read_update_cache()
    now = time.time()
    from_cache = False
    if cache and not force and now - cache["time"] < UPDATE_CHECK_SECONDS:
        release = {key: cache[key] for key in UPDATE_FIELDS}
        checked_at = cache["time"]
        from_cache = True
        say("Using the answer from the last check, which was less than a day ago.")
    else:
        release = latest_release(say, cache["etag"] if cache else "")
        checked_at = now
        if release is None:
            if not cache:
                raise RuntimeError("GitHub did not say which release is newest.")
            release = {key: cache[key] for key in UPDATE_FIELDS}
        else:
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


# --------------------------------------------------- updating by itself

AUTO_UPDATE_FILE = "auto-update.json"
AUTO_UPDATE_MINUTES = 1                # how often an open window has a look for one


def auto_update_file():
    return os.path.join(CONFIG_DIR, AUTO_UPDATE_FILE)


def default_auto_update():
    return {"enabled": False, "installed": "", "installed_at": 0.0,
            "error": "", "tried": "", "tried_at": 0.0}


def read_auto_update():
    """Whether m73mz installs new versions by itself, and how the last try went."""
    state = default_auto_update()
    try:
        with open(auto_update_file(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return state
    if not isinstance(data, dict):
        return state
    state["enabled"] = bool(data.get("enabled"))
    for key in ("installed", "error", "tried"):
        if isinstance(data.get(key), str):
            state[key] = data[key]
    for key in ("installed_at", "tried_at"):
        try:
            state[key] = float(data.get(key) or 0)
        except (TypeError, ValueError):
            state[key] = 0.0
    return state


def write_auto_update(state):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    part = auto_update_file() + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1)
    os.replace(part, auto_update_file())


def set_auto_update_enabled(enabled):
    """Save the switch on the Home page in the app's config folder."""
    state = read_auto_update()
    state["enabled"] = bool(enabled)
    if not state["enabled"]:
        state["error"] = ""
        state["tried"] = ""
    write_auto_update(state)
    return state


def mark_auto_update_tried(version):
    """Remember the release an automatic attempt was made for, so it is not tried in a loop."""
    state = read_auto_update()
    state["tried"] = str(version or "")
    state["tried_at"] = time.time()
    write_auto_update(state)
    return state


def record_auto_update(version="", error=""):
    """Remember how the last automatic attempt went, for the card on the Home page."""
    state = read_auto_update()
    if version:
        state["installed"] = str(version)
        state["installed_at"] = time.time()
        state["error"] = ""
    elif error:
        state["error"] = str(error)
    write_auto_update(state)
    return state


def should_auto_update(info, state=None):
    """True when the switch is on and this release has not just been tried."""
    state = state or read_auto_update()
    if not state["enabled"] or not info.get("newer") or not info.get("deb_url"):
        return False
    if not packaged_copy():
        return False
    latest = str(info.get("latest") or "")
    if state["tried"] == latest and time.time() - state["tried_at"] < UPDATE_CHECK_SECONDS:
        return False
    return True


def describe_auto_update(enabled=None, running=None):
    """What the switch under the Updates card says, in plain words.

    `running` is the version this window started with, so a version installed while the
    window stays open can be told apart from the one that is actually loaded.
    """
    state = read_auto_update()
    if enabled is None:
        enabled = state["enabled"]
    if not enabled:
        return ("Off. m73mz then only tells you when a new version is ready, and you install it "
                "yourself when it suits you.")
    text = ("On. A new version is downloaded and installed as soon as it appears, after your "
            "computer asks for the password. It is used the next time m73mz opens.")
    if not packaged_copy():
        text += (" This copy was not installed from the .deb, so it does not replace itself; "
                 "open a downloaded file to install it.")
    if state["installed"]:
        when = format_time(state["installed_at"]) if state["installed_at"] else ""
        text += f" Version {state['installed']} was installed"
        text += f" on {when}." if when else "."
        if state["installed"] == (installed_version() if running is None else running):
            text += " This copy is running it."
        else:
            text += " Close m73mz and open it again to use it."
    if state["error"]:
        text += f" The last try did not work: {state['error']}"
    return text


def install_update(deb_path, emit=None):
    """Install a downloaded .deb with the package manager, and return the new version."""
    say = emit if emit is not None else (lambda _line: None)
    path = os.path.abspath(str(deb_path or ""))
    if not os.path.isfile(path):
        raise RuntimeError("The downloaded file is no longer in the downloads folder. Download "
                           "the new version again.")
    if not packaged_copy():
        raise RuntimeError("This copy of m73mz was not installed from the .deb, so it cannot "
                           "replace itself. Open the downloaded file to install it.")
    say(f"Installing {os.path.basename(path)}…")
    script = ('DEBIAN_FRONTEND=noninteractive apt-get install -y "$1"\n'
              'if [ $? -ne 0 ]; then\n'
              '  echo "The package manager said no; trying dpkg instead…"\n'
              '  DEBIAN_FRONTEND=noninteractive dpkg -i "$1"\n'
              'fi\n')
    code = _run_elevated_script(script, (path,), say, timeout=1800)
    if code != 0:
        raise RuntimeError("The new version could not be installed. The details say what your "
                           "computer answered, and the downloaded file is still in your "
                           "downloads folder.")
    version = installed_version()
    say(f"Version {version} is installed. Close m73mz and open it again to use it.")
    return version


def _open_with_desktop(path, what):
    opener = find_tool("xdg-open") or find_tool("gio")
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
BACKUP_KEEP_CHOICES = (3, 5, 10, 20)
BACKUP_SETTINGS_FILE = "backup-settings.json"
BACKUP_PREFIX = "m73mz-backup-"
BACKUP_MANIFEST = "backup.json"


def backup_folder():
    """Where the .tar.gz files go: ~/Backups, made when the first one is written."""
    return BACKUP_DIR


def backup_settings_file():
    return os.path.join(CONFIG_DIR, BACKUP_SETTINGS_FILE)


def read_backup_keep():
    """The saved backup retention count, or the default of five."""
    try:
        with open(backup_settings_file(), encoding="utf-8") as fh:
            data = json.load(fh)
        count = int(data.get("keep", BACKUP_KEEP)) if isinstance(data, dict) else BACKUP_KEEP
    except (OSError, ValueError, TypeError):
        return BACKUP_KEEP
    return count if count in BACKUP_KEEP_CHOICES else BACKUP_KEEP


def save_backup_keep(count):
    """Remember one of the retention counts offered on the Backups page."""
    try:
        count = int(count)
    except (TypeError, ValueError):
        raise ValueError("Choose 3, 5, 10 or 20 backups to keep.")
    if count not in BACKUP_KEEP_CHOICES:
        raise ValueError("Choose 3, 5, 10 or 20 backups to keep.")
    os.makedirs(CONFIG_DIR, exist_ok=True)
    path = backup_settings_file()
    part = path + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump({"keep": count}, fh, indent=1)
    os.replace(part, path)
    return count


BACKUP_REMIND_DAYS = 7


def backup_reminder(now=None):
    """Whether a fresh backup is needed, and when the newest one was made.

    needed is True when there is no backup yet, or the newest one is more than
    seven days old. Returns a dict with needed, days, created and a plain-words text.
    """
    now = time.time() if now is None else float(now)
    backups = list_backups()
    if not backups:
        return {"needed": True, "days": None, "created": "",
                "text": "No backup has been made yet. Press “Back up now” to save your "
                        "website and your Minecraft world in one file."}
    newest = backups[0]
    age = max(0.0, now - float(newest["when"]))
    days = int(age // (24 * 60 * 60))
    if age > BACKUP_REMIND_DAYS * 24 * 60 * 60:
        return {"needed": True, "days": days, "created": newest["created"],
                "text": f"The last backup was made on {newest['created']}, {days} days ago. "
                        "Press “Back up now” to keep a fresh copy of your website and your "
                        "Minecraft world."}
    return {"needed": False, "days": days, "created": newest["created"],
            "text": f"The last backup was made on {newest['created']}."}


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
    """Keep only the newest backups, using the saved retention choice."""
    keep = read_backup_keep()
    for old in list_backups()[keep:]:
        try:
            os.remove(old["path"])
        except OSError as exc:
            emit(f"Could not remove the old backup {old['name']}: {exc}")
            continue
        emit(f"Removed the oldest backup {old['name']} (only the {keep} newest are kept).")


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


BACKUP_TREES = ("website", "minecraft")


def _member_path(name):
    """A name inside a backup as a plain relative path, with no ./ in front or / at the ends."""
    name = str(name or "").replace("\\", "/")
    while name.startswith("./"):
        name = name[2:]
    name = name.strip("/")
    if not name or name == ".":
        return ""
    return name


def _check_member_path(member):
    member = _member_path(member)
    parts = member.split("/") if member else []
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ValueError("Choose a file or folder from inside a backup.")
    if parts[0] not in BACKUP_TREES:
        raise ValueError("A backup only holds the website and the minecraft folders; "
                         f"{member} is not in one of them.")
    return member


def verify_backup(path, emit=None):
    """Read a backup archive completely and check its manifest and data folders.

    The archive is opened read-only. File contents are streamed and discarded; nothing is
    extracted or written. Returns {"intact": bool, "message": str}.
    """
    say = emit if emit is not None else (lambda _line: None)
    say(f"Reading the backup archive {path}")
    issues = []
    manifest_payload = None
    manifest_members = []
    roots_seen = set()
    root_directories = set()
    file_count = 0
    byte_count = 0
    max_manifest_size = 1024 * 1024

    try:
        with tarfile.open(path, "r:gz") as tar:
            members = tar.getmembers()
            say(f"The archive index is readable ({len(members)} entries).")

            for member in members:
                raw_name = str(member.name or "").replace(chr(92), "/")
                name = _member_path(raw_name)
                if raw_name.startswith("/") or any(
                        part == ".." for part in raw_name.split("/")):
                    issues.append(f"The archive contains an unsafe path: {member.name}")
                if name == BACKUP_MANIFEST:
                    manifest_members.append(member)
                    if not member.isfile():
                        issues.append("The backup manifest is not a regular file.")
                    continue
                parts = name.split("/") if name else []
                if not parts or any(part in ("", ".", "..") for part in parts):
                    issues.append(f"The archive contains an invalid path: {member.name}")
                    continue
                root = parts[0]
                if root not in BACKUP_TREES:
                    issues.append(f"The archive contains an unexpected entry: {member.name}")
                    continue
                roots_seen.add(root)
                if len(parts) == 1:
                    if member.isdir():
                        root_directories.add(root)
                    else:
                        issues.append(f"The {root} folder entry is not a directory.")

            if not manifest_members:
                issues.append("The archive does not contain backup.json.")
            elif len(manifest_members) != 1:
                issues.append("The archive contains more than one backup.json manifest.")

            for member in members:
                if not member.isfile():
                    continue
                source = tar.extractfile(member)
                if source is None:
                    raise tarfile.ReadError(f"Could not read {member.name}")
                is_manifest = member in manifest_members and manifest_payload is None
                captured = bytearray() if is_manifest else None
                actual_size = 0
                with source:
                    while True:
                        chunk = source.read(65536)
                        if not chunk:
                            break
                        actual_size += len(chunk)
                        if captured is not None and len(captured) <= max_manifest_size:
                            captured.extend(chunk[:max_manifest_size + 1 - len(captured)])
                file_count += 1
                byte_count += actual_size
                if actual_size != member.size:
                    issues.append(f"{member.name} is incomplete: expected {member.size} bytes, "
                                  f"read {actual_size}.")
                if captured is not None:
                    manifest_payload = bytes(captured)

            if manifest_payload is not None:
                if len(manifest_payload) > max_manifest_size:
                    issues.append("backup.json is too large to be a valid manifest.")
                else:
                    try:
                        manifest = json.loads(manifest_payload.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        issues.append(f"backup.json is not valid UTF-8 JSON: {exc}")
                    else:
                        if not isinstance(manifest, dict):
                            issues.append("backup.json must contain a JSON object.")
                        else:
                            for key in ("created", "operator"):
                                if not isinstance(manifest.get(key), str) or not manifest[key].strip():
                                    issues.append(f"backup.json has no valid {key} value.")
                            expected_roots = set()
                            for root in BACKUP_TREES:
                                folder = manifest.get(root)
                                if not isinstance(folder, str):
                                    issues.append(f"backup.json has no valid {root} folder path.")
                                    continue
                                if folder:
                                    if not os.path.isabs(folder) or "\x00" in folder:
                                        issues.append(
                                            f"backup.json has an invalid {root} folder path.")
                                    expected_roots.add(root)
                            if not expected_roots:
                                issues.append("backup.json does not name a website or Minecraft "
                                              "folder.")
                            unexpected_roots = roots_seen - expected_roots
                            if unexpected_roots:
                                issues.append("The archive contains a folder not named by its "
                                              "manifest: " + ", ".join(sorted(unexpected_roots)) + ".")
                            if not (root_directories & expected_roots):
                                issues.append("The archive does not contain an expected website "
                                              "or Minecraft folder.")
                            if roots_seen - root_directories:
                                issues.append("A website or Minecraft folder has entries but no "
                                              "folder directory entry.")

            # Reading the gzip stream to EOF validates its trailer/CRC and any trailing data,
            # even when the tar end marker appeared before the compressed stream ended.
            tar.fileobj.seek(0, os.SEEK_END)
            say(f"Read the complete archive through the end; streamed {file_count} file(s) "
                f"({_backup_size_text(byte_count)}).")
    except Exception as exc:
        message = f"The archive could not be read through to the end: {exc}"
        say(f"Problem: {message}")
        return {"intact": False, "message": message}

    if issues:
        for issue in issues:
            say(f"Problem: {issue}")
        return {"intact": False, "message": issues[0]}

    found = " and ".join(root for root in BACKUP_TREES if root in root_directories)
    message = f"The archive is readable, its manifest is valid, and it contains the {found} folder."
    say("The manifest is valid.")
    say(f"Found the expected {found} folder.")
    say("The backup is intact.")
    return {"intact": True, "message": message}


def compare_backups(first_path, second_path, emit=None):
    """Compare two backup archives without unpacking them.

    The file written last is the newer backup, in whatever order the two are given.
    Returns {'older', 'newer', 'entries', 'same'}. Each entry has its path, what changed
    ('only_newer', 'only_older' or 'different') and the two file sizes.
    """
    say = emit if emit is not None else (lambda _line: None)
    try:
        marks = [(os.path.getmtime(path), os.path.basename(path), path)
                 for path in (first_path, second_path)]
    except OSError as exc:
        raise RuntimeError(f"That backup cannot be read: {exc}") from exc
    marks.sort()
    older_path, newer_path = marks[0][2], marks[-1][2]

    def files(path):
        return {entry["path"]: int(entry["size"])
                for entry in backup_index(path) if not entry["is_dir"]}

    older_files = files(older_path)
    newer_files = files(newer_path)
    entries = []
    for name in sorted(set(older_files) | set(newer_files)):
        if name in newer_files and name not in older_files:
            entries.append({"path": name, "change": "only_newer",
                            "older_size": None, "newer_size": newer_files[name]})
        elif name in older_files and name not in newer_files:
            entries.append({"path": name, "change": "only_older",
                            "older_size": older_files[name], "newer_size": None})
        elif older_files[name] != newer_files[name]:
            entries.append({"path": name, "change": "different",
                            "older_size": older_files[name],
                            "newer_size": newer_files[name]})
    say(f"Comparing the newer backup {os.path.basename(newer_path)} with the older one "
        f"{os.path.basename(older_path)}.")
    if not entries:
        say("The two backups contain the same files.")
    for entry in entries:
        if entry["change"] == "only_newer":
            say(f"Only in the newer backup: {entry['path']} "
                f"({_backup_size_text(entry['newer_size'])})")
        elif entry["change"] == "only_older":
            say(f"Only in the older backup: {entry['path']} "
                f"({_backup_size_text(entry['older_size'])})")
        else:
            say(f"Different size: {entry['path']} "
                f"({_backup_size_text(entry['older_size'])} was, "
                f"{_backup_size_text(entry['newer_size'])} is)")
    return {"older": older_path, "newer": newer_path, "entries": entries,
            "same": not entries}


def backup_index(path):
    """Everything inside a backup as one flat list, for the page to show as a tree.

    Each item has its path inside the backup, whether it is a folder, its size and the
    size in plain words. backup.json itself is left out.
    """
    items = []
    try:
        with tarfile.open(path, "r:gz") as tar:
            for member in tar.getmembers():
                name = _member_path(member.name)
                if not name or name == BACKUP_MANIFEST:
                    continue
                size = int(member.size or 0)
                items.append({
                    "path": name,
                    "is_dir": bool(member.isdir()),
                    "size": size,
                    "size_text": _backup_size_text(size),
                })
    except (OSError, tarfile.TarError) as exc:
        raise RuntimeError(f"That backup cannot be read: {exc}") from exc
    return items


def restore_backup_file(backup_path, member, site_folder=None, server_folder=None,
                        emit=None, operator=None):
    """Put one file or folder from a backup back into its place. Returns where it went.

    member is the path inside the backup, such as website/index.html or minecraft/world.
    The folder it goes back into is the one recorded in the backup, unless the caller
    passes another. Any file of the same name there is replaced; other files stay.
    """
    say = emit if emit is not None else (lambda _line: None)
    member = _check_member_path(member)
    top = member.split("/", 1)[0]
    manifest = read_backup_manifest(backup_path)
    target_root = ((site_folder if top == "website" else server_folder)
                   or manifest.get(top) or "")
    if not target_root:
        raise RuntimeError(f"The backup does not say where the {top} folder was, so "
                           f"{member} cannot be put back there.")
    target_root = os.path.abspath(os.path.expanduser(target_root))
    inside = member.split("/", 1)[1] if "/" in member else ""
    destination = os.path.join(target_root, *inside.split("/")) if inside else target_root

    say(f"Reading {member} from {os.path.basename(backup_path)}")
    try:
        with tarfile.open(backup_path, "r:gz") as tar:
            chosen = [m for m in tar.getmembers()
                      if _member_path(m.name) == member
                      or _member_path(m.name).startswith(member + "/")]
            if not chosen:
                raise RuntimeError(f"{member} is not in this backup.")
            exact = next((m for m in reversed(chosen) if _member_path(m.name) == member), None)
            if exact is not None and exact.isfile():
                source = tar.extractfile(exact)
                if source is None:
                    raise RuntimeError(f"{member} could not be read from this backup.")
                os.makedirs(os.path.dirname(destination), exist_ok=True)
                fd, part = tempfile.mkstemp(prefix=".m73mz-restore-",
                                            dir=os.path.dirname(destination))
                try:
                    with os.fdopen(fd, "wb") as output, source:
                        shutil.copyfileobj(source, output)
                    os.chmod(part, exact.mode & 0o777)
                    os.replace(part, destination)
                finally:
                    if os.path.exists(part):
                        os.remove(part)
                say(f"Putting {member} back into {destination}…")
                detail = member
            else:
                with tempfile.TemporaryDirectory(prefix="m73mz-backup-file-") as work:
                    try:
                        tar.extractall(work, members=chosen, filter="data")
                    except (OSError, tarfile.TarError) as exc:
                        raise RuntimeError(
                            f"{member} cannot be taken out of the backup: {exc}") from exc
                    extracted = os.path.join(work, *member.split("/"))
                    if os.path.isdir(extracted):
                        os.makedirs(destination, exist_ok=True)
                        files = sum(len(names) for _root, _dirs, names in os.walk(extracted))
                        say(f"Putting the folder {member} ({files} file(s)) back into "
                            f"{destination}…")
                        shutil.copytree(extracted, destination, dirs_exist_ok=True)
                        detail = f"{member} ({files} file(s))"
                    else:
                        raise RuntimeError(f"{member} is not a file or folder inside this backup.")
    except (OSError, tarfile.TarError) as exc:
        raise RuntimeError(f"{member} cannot be taken out of the backup: {exc}") from exc
    say(f"Restored {detail} to {destination}.")
    log_action("restore", f"Put {detail} back into {destination}", operator)
    return destination


def _record_action_safely(action, detail, operator=None):
    """Record a restore attempt without hiding the original backup or restore error."""
    try:
        log_action(action, detail, operator)
    except Exception:
        pass


def create_restore_safety_backup(site_folder, server_folder, affected, emit=None, operator=None):
    """Save only the current website or Minecraft content a restore will affect.

    affected contains paths inside the backup tree, for example website/index.html or
    minecraft/world. The dated archive is kept with the other backups and is not pruned here.
    """
    say = emit if emit is not None else (lambda _line: None)
    path = ""
    try:
        affected = sorted({_check_member_path(member) for member in affected})
        if not affected:
            raise ValueError("Choose the website or Minecraft content to save before restoring.")
        roots = {member.split("/", 1)[0] for member in affected}
        targets = {
            "website": os.path.abspath(os.path.expanduser(site_folder)) if site_folder else "",
            "minecraft": os.path.abspath(os.path.expanduser(server_folder)) if server_folder else "",
        }
        for root in roots:
            if not targets[root]:
                raise RuntimeError(f"There is no {root} folder to save before restoring.")

        folder = backup_folder()
        os.makedirs(folder, exist_ok=True)
        stamp = time.strftime("%Y-%m-%d-%H%M%S", time.localtime())
        path = os.path.join(folder, f"{BACKUP_PREFIX}{stamp}-safety.tar.gz")
        counter = 2
        while os.path.exists(path):
            path = os.path.join(folder, f"{BACKUP_PREFIX}{stamp}-safety-{counter}.tar.gz")
            counter += 1

        manifest = {
            "created": format_time(time.time()),
            "operator": operator or operator_name(),
            "website": targets["website"] if "website" in roots else "",
            "minecraft": targets["minecraft"] if "minecraft" in roots else "",
            "purpose": "safety copy before restore",
        }
        say(f"Writing a safety copy to {path}")
        with tarfile.open(path, "w:gz") as tar:
            for root in BACKUP_TREES:
                if root not in roots:
                    continue
                root_info = tarfile.TarInfo(root + "/")
                root_info.type = tarfile.DIRTYPE
                root_info.mode = 0o755
                root_info.mtime = int(time.time())
                tar.addfile(root_info)
                root_path = targets[root]
                members = [member for member in affected
                           if member == root or member.startswith(root + "/")]
                for member in members:
                    if member == root:
                        if os.path.isdir(root_path):
                            for name in sorted(os.listdir(root_path)):
                                tar.add(os.path.join(root_path, name),
                                        arcname=f"{root}/{name}")
                        continue
                    relative = member.split("/", 1)[1]
                    current = os.path.join(root_path, *relative.split("/"))
                    if os.path.lexists(current):
                        tar.add(current, arcname=member)
                    else:
                        say(f"There is no current {member} to save; the dated safety copy will "
                            "still record the affected folder.")

            data = json.dumps(manifest, indent=1).encode("utf-8")
            info = tarfile.TarInfo(BACKUP_MANIFEST)
            info.size = len(data)
            info.mtime = int(time.time())
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
        size = os.path.getsize(path)
        say(f"Safety copy saved to {path} ({_backup_size_text(size)}).")
        log_action("backup", f"Safety copy before restore saved to {path} "
                              f"({_backup_size_text(size)})", operator)
        return path
    except Exception as exc:
        if path and os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass
        say(f"The safety backup could not be saved: {exc}")
        _record_action_safely("backup", f"Safety copy before restore failed: {exc}", operator)
        raise RuntimeError(f"The safety backup could not be saved: {exc}") from exc


def _prepare_restore_safety(site_folder, server_folder, affected, emit, operator):
    try:
        return create_restore_safety_backup(site_folder, server_folder, affected, emit, operator)
    except Exception as exc:
        _record_action_safely("restore", f"Restore not performed because its safety backup "
                                          f"failed: {exc}", operator)
        raise RuntimeError("The safety backup could not be saved, so the restore was not "
                           f"performed: {exc}") from exc


def restore_backup_with_safety(path, site_folder=None, server_folder=None, emit=None,
                               operator=None):
    """Make a dated copy of current restore targets, then restore the selected whole archive."""
    say = emit if emit is not None else (lambda _line: None)
    manifest = read_backup_manifest(path)
    targets = {
        "website": site_folder or manifest.get("website") or "",
        "minecraft": server_folder or manifest.get("minecraft") or "",
    }
    try:
        roots = {item["path"].split("/", 1)[0] for item in backup_index(path)
                 if item["path"].split("/", 1)[0] in BACKUP_TREES}
    except Exception:
        roots = set()
    affected = sorted(roots or {root for root, target in targets.items() if target})
    safety_path = _prepare_restore_safety(targets["website"], targets["minecraft"],
                                          affected, say, operator)
    try:
        restored = restore_backup(path, site_folder, server_folder, say, operator)
    except Exception as exc:
        _record_action_safely("restore", f"Restore failed; safety copy saved at {safety_path}: "
                                          f"{exc}", operator)
        raise RuntimeError(f"The safety copy was saved to {safety_path}, but the restore failed: "
                           f"{exc}") from exc
    return {"restored": restored, "safety_backup": safety_path}


def restore_backup_file_with_safety(backup_path, member, site_folder=None, server_folder=None,
                                    emit=None, operator=None):
    """Save the current selected file or folder, then put the archive's copy back."""
    say = emit if emit is not None else (lambda _line: None)
    member = _check_member_path(member)
    manifest = read_backup_manifest(backup_path)
    targets = {
        "website": site_folder or manifest.get("website") or "",
        "minecraft": server_folder or manifest.get("minecraft") or "",
    }
    safety_path = _prepare_restore_safety(targets["website"], targets["minecraft"],
                                          [member], say, operator)
    try:
        destination = restore_backup_file(backup_path, member, site_folder, server_folder,
                                          say, operator)
    except Exception as exc:
        _record_action_safely("restore", f"Restore of {member} failed; safety copy saved at "
                                          f"{safety_path}: {exc}", operator)
        raise RuntimeError(f"The safety copy was saved to {safety_path}, but restoring {member} "
                           f"failed: {exc}") from exc
    return {"destination": destination, "safety_backup": safety_path}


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
SCHEDULE_JOB_ORDER = ("scan", "checkup", "backup", "restart")
SCHEDULE_JOB_NAMES = {"scan": "Virus scan", "checkup": "Security checkup", "backup": "Backup",
                      "restart": "Restart the server"}
SCHEDULE_FREQUENCIES = ("daily", "weekly", "weekdays", "monthly", "interval")
SCHEDULE_INTERVAL_CHOICES = (1, 2, 3, 4, 6, 8, 12)
MAX_SCHEDULE_TIMES = 12
RESTART_NOTICE_SECONDS = 5 * 60
RESTART_NOTICE_TEXT = "The Minecraft server will restart in 5 minutes."
RESTART_NOTICE_TEXT_MAJOR = ("MAJOR RESTART in 5 minutes. Find a safe place and stop "
                             "building.")
RESTART_NOTICE_TEXT_MINOR = ("A quick minor restart is coming in 5 minutes. Nothing to "
                             "worry about.")
RESTART_NOTICE_TEXTS = {"major": RESTART_NOTICE_TEXT_MAJOR, "regular": RESTART_NOTICE_TEXT,
                        "minor": RESTART_NOTICE_TEXT_MINOR}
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
        "monthday": 1,
        "every_hours": 4,
        "time": "03:00",
        "times": [],
        "jobs": {job: True for job in SCHEDULE_JOB_ORDER},
        "notify": False,
        "last": {},
        "next": "",
        "announced": "",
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


def parse_schedule_times(text):
    """One or more times of day, comma separated, as sorted HH:MM strings without repeats."""
    raw = str(text or "").strip()
    if not raw:
        raise ValueError("Type at least one time as HH:MM, for example 03:30.")
    parts = [part for part in re.split(r"[,;\s]+", raw) if part]
    if len(parts) > MAX_SCHEDULE_TIMES:
        raise ValueError(f"Please type at most {MAX_SCHEDULE_TIMES} times a day.")
    times = []
    for part in parts:
        hour, minute = parse_schedule_time(part)
        label = f"{hour:02d}:{minute:02d}"
        if label not in times:
            times.append(label)
    return sorted(times)


def parse_schedule_monthday(value):
    """The day of the month (1 to 28) a monthly schedule runs on."""
    try:
        day = int(value)
    except (TypeError, ValueError):
        raise ValueError("Choose a day of the month between 1 and 28.")
    if not 1 <= day <= 28:
        raise ValueError("Choose a day of the month between 1 and 28.")
    return day


def parse_schedule_interval(value):
    """How many hours apart an interval schedule runs, as one of the choices it offers."""
    offered = ", ".join(f"{hours}" for hours in SCHEDULE_INTERVAL_CHOICES)
    text = str(value or "").strip().lower().split()
    try:
        hours = int(text[0]) if text else 0
    except (TypeError, ValueError):
        raise ValueError(f"Choose one of these gaps: {offered} hours.")
    if hours not in SCHEDULE_INTERVAL_CHOICES:
        raise ValueError(f"Choose one of these gaps: {offered} hours.")
    return hours


def schedule_times(state):
    """The (hour, minute) pairs the schedule runs at.

    An older file only has "time". A list of times in "times" is used when the single
    "time" agrees with its first entry, so editing "time" alone still changes the run.
    """
    times = []
    raw = state.get("times")
    if isinstance(raw, (list, tuple)):
        for item in raw:
            try:
                times.append(parse_schedule_time(item))
            except (ValueError, TypeError):
                continue
    single = None
    try:
        single = parse_schedule_time(state.get("time"))
    except (ValueError, TypeError):
        pass
    if times:
        times = sorted(set(times))
        if single is not None and single != times[0]:
            return [single]
        return times[:MAX_SCHEDULE_TIMES]
    return [single] if single is not None else []


def schedule_interval_hours(state):
    try:
        return parse_schedule_interval(state.get("every_hours", 4))
    except ValueError:
        return 4


def schedule_monthday(state):
    try:
        return parse_schedule_monthday(state.get("monthday", 1))
    except ValueError:
        return 1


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
    if data.get("frequency") in SCHEDULE_FREQUENCIES:
        state["frequency"] = data["frequency"]
    try:
        weekday = int(data.get("weekday", 0))
        if 0 <= weekday <= 6:
            state["weekday"] = weekday
    except (TypeError, ValueError):
        pass
    try:
        state["monthday"] = parse_schedule_monthday(data.get("monthday", 1))
    except ValueError:
        pass
    try:
        state["every_hours"] = parse_schedule_interval(data.get("every_hours", 4))
    except ValueError:
        pass
    try:
        parse_schedule_time(data.get("time"))
        state["time"] = str(data["time"]).strip()
    except ValueError:
        pass
    saved_times = data.get("times")
    if isinstance(saved_times, list):
        valid = []
        for item in saved_times:
            try:
                hour, minute = parse_schedule_time(item)
            except (ValueError, TypeError):
                continue
            label = f"{hour:02d}:{minute:02d}"
            if label not in valid:
                valid.append(label)
        state["times"] = sorted(valid)[:MAX_SCHEDULE_TIMES]
    jobs = data.get("jobs")
    if isinstance(jobs, dict):
        state["jobs"] = {job: bool(jobs.get(job, True)) for job in SCHEDULE_JOB_ORDER}
    last = data.get("last")
    if isinstance(last, dict):
        state["last"] = {job: entry for job, entry in last.items()
                         if job in SCHEDULE_JOB_ORDER and isinstance(entry, dict)}
    for key in ("next", "announced", "site_folder", "server_folder"):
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


def schedule_moment(state, now=None):
    """The next planned time from the frequency, day and time, even when switched off."""
    times = schedule_times(state)
    if not times:
        return None
    now = now or datetime.datetime.now()
    frequency = state.get("frequency", "weekly")
    if frequency == "interval":
        every = schedule_interval_hours(state)
        start_hour, minute = times[0]
        best = None
        for day_offset in (-1, 0, 1, 2):
            day = now.date() + datetime.timedelta(days=day_offset)
            base = datetime.datetime.combine(day, datetime.time(hour=start_hour, minute=minute))
            for step in range((24 // every) + 1):
                candidate = base + datetime.timedelta(hours=step * every)
                if candidate > now and (best is None or candidate < best):
                    best = candidate
        return best
    best = None
    try:
        weekday = int(state.get("weekday", 0))
    except (TypeError, ValueError):
        weekday = 0
    day_of_month = schedule_monthday(state)
    for hour, minute in times:
        moment = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
        if frequency == "daily":
            if moment <= now:
                moment += datetime.timedelta(days=1)
        elif frequency == "weekdays":
            steps = 0
            while (moment <= now or moment.weekday() >= 5) and steps < 14:
                moment += datetime.timedelta(days=1)
                steps += 1
        elif frequency == "monthly":
            moment = moment.replace(day=day_of_month)
            if moment <= now:
                year, month = moment.year, moment.month
                if month == 12:
                    year, month = year + 1, 1
                else:
                    month += 1
                moment = moment.replace(year=year, month=month, day=day_of_month)
        else:  # weekly, and anything not understood
            moment += datetime.timedelta(days=(weekday - now.weekday()) % 7)
            if moment <= now:
                moment += datetime.timedelta(days=7)
        if best is None or moment < best:
            best = moment
    return best


def schedule_next_run(state, now=None):
    """When the schedule runs next, as a datetime; None when it is switched off."""
    if not state.get("enabled") or not schedule_jobs(state):
        return None
    return schedule_moment(state, now)


def schedule_next_text(state, now=None):
    """The next run as an ISO timestamp, or "" when nothing is scheduled."""
    moment = schedule_next_run(state, now)
    return moment.isoformat(timespec="seconds") if moment else ""


def schedule_announce_due(state, now=None):
    """True when it is time to tell everyone playing that the server will restart soon."""
    if not state.get("enabled") or not state.get("jobs", {}).get("restart"):
        return False
    moment = schedule_next_run(state, now)
    if moment is None:
        return False
    if state.get("announced") == moment.isoformat(timespec="seconds"):
        return False
    now = now or datetime.datetime.now()
    return moment - datetime.timedelta(seconds=RESTART_NOTICE_SECONDS) <= now


def mark_restart_announced(state, moment=None, now=None):
    """Remember that the coming restart was announced, so it is said to everyone only once."""
    text = moment or schedule_next_text(state, now)
    if not text:
        return ""
    state["announced"] = str(text)
    write_schedule(state)
    return state["announced"]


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
    """Store the settings and work out when the next run is.

    The next time is kept written down even while the schedule is switched off, so a
    run that comes and goes while it is off can still be listed as skipped.
    """
    moment = schedule_moment(state, now) if schedule_jobs(state) else None
    state["next"] = moment.isoformat(timespec="seconds") if moment else ""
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


def schedule_skipped(state, now=None):
    """True when a planned run came and went while the schedule was switched off."""
    if state.get("enabled") or not schedule_jobs(state):
        return False
    text = state.get("next") or ""
    if not text:
        return False
    try:
        moment = datetime.datetime.fromisoformat(text)
    except ValueError:
        return False
    return moment <= (now or datetime.datetime.now())


def skipped_run_results(state, reason):
    """Result entries that list each ticked job as skipped, with this short reason."""
    stamp = format_time(time.time())
    return {job: {"when": stamp, "ok": True, "skipped": True, "detail": reason}
            for job in schedule_jobs(state)}


def record_schedule_run(state, results, now=None):
    """Remember how each job went and work out the next run."""
    last = dict(state.get("last") or {})
    last.update(results or {})
    state["last"] = last
    return save_schedule(state, now)


def restart_background_server(emit=None):
    """Restart the Minecraft server when it runs as the background service.

    Returns (worked, a sentence about how it went, skipped).
    """
    say = emit if emit is not None else (lambda _line: None)
    if server_service_state() == "running":
        restart_server_service(say)
        return True, "The Minecraft server was restarted.", False
    return True, "The Minecraft server is not running.", True


def _run_schedule_job(job, site_folder, server_folder, say, restart=None):
    """Run one job. Returns (worked, a sentence about how it went, skipped)."""
    if job == "scan":
        code = scan([os.path.expanduser("~")], say, quarantine=True)
        if code == 0:
            return True, "No viruses were found.", False
        if code == 1:
            return True, "Viruses were found and moved to a safe place.", False
        return False, "The scan could not finish.", False
    if job == "checkup":
        results = security_checkup(server_folder, site_folder, say)
        score = security_score(results)
        failed = [item["title"] for item in results if item["status"] == FAIL]
        warned = [item["title"] for item in results if item["status"] == WARN]
        if failed:
            return False, f"Score {score} / 100. Needs a look: {', '.join(failed[:3])}.", False
        if warned:
            return True, f"Score {score} / 100, with a warning about {', '.join(warned[:3])}.", False
        return True, f"Score {score} / 100. Everything passed.", False
    if job == "backup":
        path = create_backup(site_folder, server_folder, say)
        return True, f"Saved {os.path.basename(path)}.", False
    if job == "restart":
        if restart is not None:
            return restart(say)
        return restart_background_server(say)
    raise ValueError(f"unknown scheduled job: {job}")


def run_scheduled_jobs(jobs, site_folder, server_folder, emit=None, restart=None):
    """Run the given jobs now and return {job: {'when', 'ok', 'detail', 'skipped'}}."""
    say = emit if emit is not None else (lambda _line: None)
    results = {}
    for job in SCHEDULE_JOB_ORDER:
        if job not in jobs:
            continue
        say(f"Running the {SCHEDULE_JOB_NAMES[job].lower()}…")
        try:
            worked, detail, skipped = _run_schedule_job(job, site_folder, server_folder, say,
                                                        restart=restart)
        except Exception as exc:  # one job failing must not stop the others
            worked, detail, skipped = False, f"It could not run: {exc}", False
        results[job] = {"when": format_time(time.time()), "ok": worked, "detail": detail,
                        "skipped": bool(skipped)}
        say(f"{SCHEDULE_JOB_NAMES[job]}: {detail}")
        if job == "restart":
            log_action("restart", f"Skipped — {detail}" if skipped else detail)
        elif job in ("scan", "checkup"):
            log_action(job, detail)
    return results


def run_schedule_now(emit=None, now=None, restart=None):
    """Run the schedule if its time has come: what the app and the timer both call."""
    say = emit if emit is not None else (lambda _line: None)
    state = read_schedule()
    if schedule_skipped(state, now):
        results = skipped_run_results(state, "The schedule is switched off.")
        record_schedule_run(state, results, now)
        for job in SCHEDULE_JOB_ORDER:
            entry = results.get(job)
            if entry:
                say(f"{SCHEDULE_JOB_NAMES[job]}: skipped — {entry['detail']}")
        return results
    if not schedule_due(state, now):
        say("Nothing is due right now.")
        return {}
    jobs = schedule_jobs(state)
    site = state.get("site_folder") or default_site_folder()
    server = state.get("server_folder") or default_minecraft_folder()
    results = run_scheduled_jobs(jobs, site, server, say, restart=restart)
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


def timer_calendars(state):
    """The OnCalendar expressions for the schedule's frequency, day and times."""
    times = schedule_times(state)
    if not times:
        raise ValueError("Please type at least one time as HH:MM, for example 03:30.")
    frequency = state.get("frequency", "weekly")
    calendars = []
    if frequency == "interval":
        every = schedule_interval_hours(state)
        start_hour, minute = times[0]
        hours = sorted({(start_hour + step * every) % 24 for step in range(24 // every)})
        for hour in hours:
            calendars.append(f"*-*-* {hour:02d}:{minute:02d}:00")
        return calendars
    if frequency == "monthly":
        day = schedule_monthday(state)
        for hour, minute in times:
            calendars.append(f"*-*-{day:02d} {hour:02d}:{minute:02d}:00")
        return calendars
    try:
        weekday = int(state.get("weekday", 0)) % 7
    except (TypeError, ValueError):
        weekday = 0
    for hour, minute in times:
        if frequency == "daily":
            calendars.append(f"*-*-* {hour:02d}:{minute:02d}:00")
        elif frequency == "weekdays":
            calendars.append(f"Mon..Fri *-*-* {hour:02d}:{minute:02d}:00")
        else:
            calendars.append(f"{WEEKDAY_UNITS[weekday]} *-*-* {hour:02d}:{minute:02d}:00")
    return calendars


def timer_units(state):
    """(service text, timer text) for the saved schedule."""
    calendars = timer_calendars(state)
    service = (
        "[Unit]\n"
        "Description=m73mz scheduled care\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={schedule_command()}\n"
    )
    lines = "".join(f"OnCalendar={calendar}\n" for calendar in calendars)
    timer = (
        "[Unit]\n"
        "Description=Run the m73mz schedule\n\n"
        "[Timer]\n"
        f"{lines}"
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
    ssh_keygen = find_tool("ssh-keygen")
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
TRAFFIC_DAYS = 7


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


def _daily_rows(counts, today):
    """The seven days ending today, newest first, with today labelled Today."""
    rows = []
    for offset in range(TRAFFIC_DAYS):
        day = today - datetime.timedelta(days=offset)
        if offset == 0:
            label = "Today"
        else:
            label = f"{day.strftime('%A')} {day.day} {day.strftime('%B')}"
        rows.append({"date": day.isoformat(), "label": label, "count": counts.get(day, 0)})
    return rows


def count_traffic(text, now=None):
    """Count the logged visits: how many today and this week, the pages asked for most
    this week (an old visit must not make a page look busy now), and each of the seven
    days ending today with how the seven days compare with the seven days before."""
    now = now or datetime.datetime.now()
    today = now.date()
    week_start = today - datetime.timedelta(days=today.weekday())
    previous_start = today - datetime.timedelta(days=2 * TRAFFIC_DAYS - 1)
    previous_end = today - datetime.timedelta(days=TRAFFIC_DAYS)
    counts = {}
    previous_week = 0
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
        if today - datetime.timedelta(days=TRAFFIC_DAYS - 1) <= day <= today:
            counts[day] = counts.get(day, 0) + 1
        elif previous_start <= day <= previous_end:
            previous_week += 1
        if not week_start <= day <= today:
            continue
        visits_week += 1
        page = access_page(match.group("request"))
        if page:
            pages[page] = pages.get(page, 0) + 1
    top = sorted(pages.items(), key=lambda item: (-item[1], item[0]))[:TRAFFIC_TOP_PAGES]
    daily = _daily_rows(counts, today)
    return {"today": visits_today, "week": visits_week, "pages": top,
            "busiest": top[0][0] if top else "", "daily": daily,
            "daily_total": sum(item["count"] for item in daily),
            "previous_week": previous_week}


def website_traffic(now=None):
    """The traffic summary worked out from the access log; nothing runs in the background."""
    now = now or datetime.datetime.now()
    path = website_access_log()
    traffic = {"available": False, "log_path": path, "today": 0, "week": 0, "pages": [],
               "busiest": "", "daily": _daily_rows({}, now.date()), "daily_total": 0,
               "previous_week": 0}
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


def describe_daily_visits(traffic):
    """The seven-day list and how it compares with the week before, in plain words."""
    if not traffic.get("available"):
        return "No visitor log yet: the website has not been started yet."
    daily = traffic.get("daily") or []
    total = traffic.get("daily_total")
    if total is None:
        total = sum(item.get("count", 0) for item in daily)
    previous = int(traffic.get("previous_week") or 0)
    if not total:
        return "No visits in the last seven days yet: the log is empty or has older visits only."
    if not previous:
        return f"{_visits(total)} in the last seven days; the week before had none."
    difference = total - previous
    if difference > 0:
        return (f"{_visits(total)} in the last seven days: {difference} more than the week "
                f"before ({_visits(previous)}).")
    if difference < 0:
        return (f"{_visits(total)} in the last seven days: {abs(difference)} fewer than the "
                f"week before ({_visits(previous)}).")
    return f"{_visits(total)} in the last seven days, the same as the week before."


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
    newest_first = sorted(visits, key=lambda visit: visit["when"], reverse=True)
    report["visits"] = [{"time": format_time(visit["when"].timestamp()),
                         "address": visit["address"], "page": visit["page"],
                         "status": visit["status"],
                         "answer": visit_answer(visit["status"])}
                        for visit in newest_first[:limit]]
    return report


# ------------------------------------------------------- website link check

HTML_PAGE_SUFFIXES = (".html", ".htm")


class _PageLinks(html.parser.HTMLParser):
    """The addresses of the links and pictures a page points at."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []

    def handle_starttag(self, tag, attrs):
        field = "href" if tag == "a" else "src" if tag == "img" else ""
        if not field:
            return
        for name, value in attrs:
            if name == field and value:
                self.links.append(value)


def _local_page_path(link):
    """The path a link points at on this website, or None for outside links and jumps.

    Links to another website (http, https, mailto and the like) and jumps within the same
    page (#top) point at no file in the folder, so they are left alone.
    """
    link = (link or "").strip()
    if not link or link.startswith("#"):
        return None
    parts = urllib.parse.urlsplit(link)
    if parts.scheme or parts.netloc or not parts.path:
        return None
    return urllib.parse.unquote(parts.path)


def _site_target_exists(folder, page, path):
    """Whether the local path a page links to exists in the website folder."""
    if path.startswith("/"):
        relative = path.lstrip("/")
    else:
        relative = posixpath.join(posixpath.dirname(page), path)
    relative = posixpath.normpath(relative)
    if relative in ("", "."):
        return True
    if relative == ".." or relative.startswith("../"):
        return False
    return os.path.exists(os.path.join(folder, *relative.split("/")))


def _html_pages(folder):
    """Every HTML page in a website folder, as paths relative to it, sorted."""
    pages = []
    for root, dirs, files in os.walk(folder):
        dirs.sort()
        for name in files:
            if name.lower().endswith(HTML_PAGE_SUFFIXES):
                pages.append(os.path.relpath(os.path.join(root, name), folder)
                             .replace(os.sep, "/"))
    return sorted(pages)


def _read_html_links(path):
    """The links and pictures of one HTML page, or [] when it cannot be read."""
    collector = _PageLinks()
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            collector.feed(fh.read())
            collector.close()
    except (OSError, ValueError):
        return []
    return collector.links


def website_link_check(folder):
    """Read the HTML pages of a website folder and report an index page and missing links.

    Nothing in the folder is changed. Returns a dict with: folder, exists (whether the
    folder is there), has_index, index_page (the name found, or ''), pages (the HTML pages,
    relative and sorted) and missing ([{'page', 'target'}] for links and pictures that
    point at a local file which does not exist).
    """
    folder = os.path.abspath(os.path.expanduser(str(folder or "")))
    report = {"folder": folder, "exists": os.path.isdir(folder), "has_index": False,
              "index_page": "", "pages": [], "missing": []}
    if not report["exists"]:
        return report
    for name in ("index.html", "index.htm"):
        if os.path.isfile(os.path.join(folder, name)):
            report["has_index"] = True
            report["index_page"] = name
            break
    pages = _html_pages(folder)
    report["pages"] = pages
    missing = []
    for page in pages:
        path = os.path.join(folder, *page.split("/"))
        seen = set()
        for link in _read_html_links(path):
            target = _local_page_path(link)
            if target is None or target in seen:
                continue
            seen.add(target)
            if not _site_target_exists(folder, page, target):
                missing.append({"page": page, "target": target})
    report["missing"] = missing
    return report


def describe_website_check(report):
    """The result of a website check in plain words, for the card on the My website page."""
    if not report.get("exists"):
        return (f"The folder {report.get('folder', '')} does not exist yet, "
                "so there is nothing to check.")
    if not report.get("pages"):
        return "No HTML pages were found in this folder yet."
    if report.get("has_index"):
        text = f"There is an index page ({report.get('index_page') or 'index.html'})."
    else:
        text = "There is no index.html in this folder, so there is no home page yet."
    count = len(report.get("missing") or [])
    if not count:
        if report.get("has_index"):
            text += " All good: every link and picture points to a file that exists."
        else:
            text += " Every link and picture points to a file that exists."
    elif count == 1:
        text += " 1 link or picture points to a file that does not exist."
    else:
        text += f" {count} links or pictures point to files that do not exist."
    return text


# ------------------------------------------------ minecraft server service

SERVER_UNIT = "m73mz-minecraft"


def server_unit_path(suffix):
    return os.path.join(SYSTEMD_USER_DIR, f"{SERVER_UNIT}.{suffix}")


def _systemd_quote(text):
    """Quote one word for a systemd unit line, where "%" is a specifier character."""
    text = str(text).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'"{text}"'


def server_service_units(server_folder, java_path, memory_gb=None):
    """(service text, timer text) that keep this Minecraft server running with systemd.

    The timer starts the server after the computer starts, and the service asks
    systemd to start it again when the server stops unexpectedly.
    """
    folder = os.path.abspath(os.path.expanduser(server_folder))
    jar = os.path.join(folder, SERVER_JAR)
    flags = server_java_flags(memory_gb)
    command = " ".join([_systemd_quote(java_path), *flags, "-jar",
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
    proc = run([find_tool("systemctl"), "--user", "is-active", f"{SERVER_UNIT}.service"],
               timeout=30)
    state = (proc.stdout or "").strip()
    return "running" if state in ("active", "activating", "reloading") else "stopped"


def install_server_service(server_folder, mc_version, emit=None, memory_gb=None):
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
    service, timer = server_service_units(folder, java, memory_gb)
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


# ----------------------------------------------------- website service

WEBSITE_UNIT = "m73mz-website"
WEBSITE_SERVICE_FILE = "website-service.json"


def website_unit_path(suffix="service"):
    return os.path.join(SYSTEMD_USER_DIR, f"{WEBSITE_UNIT}.{suffix}")


def website_service_file():
    return os.path.join(CONFIG_DIR, WEBSITE_SERVICE_FILE)


def website_port_number(port):
    """The website port as a number between 1 and 65535; raises ValueError in plain words."""
    try:
        number = int(str(port).strip())
    except (TypeError, ValueError):
        raise ValueError("Please type a port number such as 8000.")
    if not 1 <= number <= 65535:
        raise ValueError("The website port must be between 1 and 65535.")
    return number


def app_command():
    """This app's own command: the same Python and m73mz.py that are running now."""
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "m73mz.py")
    return [sys.executable, script]


def website_service_unit(folder, port):
    """The systemd user service text that shows this website folder and port by itself."""
    folder = os.path.abspath(os.path.expanduser(str(folder or "")))
    number = website_port_number(port)
    argv = app_command() + ["--serve-website", folder, str(number)]
    command = " ".join(_systemd_quote(part) for part in argv)
    return (
        "[Unit]\n"
        "Description=m73mz website\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={command}\n"
        "Restart=on-failure\n"
        "RestartSec=10\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def website_service_info():
    """The folder and port the service was set up for, or None when it is not set up."""
    try:
        with open(website_service_file(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("folder"), str):
        return None
    folder = data["folder"].strip()
    if not folder:
        return None
    try:
        number = website_port_number(data.get("port"))
    except ValueError:
        return None
    return {"folder": folder, "port": number}


def website_service_installed():
    """Whether the background service for the website is set up."""
    return os.path.isfile(website_unit_path("service"))


def website_service_state():
    """'not installed', 'running' or 'stopped' for the website background service."""
    if not website_service_installed():
        return "not installed"
    if not has_tool("systemctl"):
        return "stopped"
    proc = run([find_tool("systemctl"), "--user", "is-active", f"{WEBSITE_UNIT}.service"],
               timeout=30)
    state = (proc.stdout or "").strip()
    return "running" if state in ("active", "activating", "reloading") else "stopped"


def install_website_service(folder, port, emit=None):
    """Write and switch on the systemd user service that shows this website by itself."""
    say = emit if emit is not None else (lambda _line: None)
    folder = os.path.abspath(os.path.expanduser(str(folder or "")))
    if not os.path.isdir(folder):
        raise RuntimeError(f"There is no folder {folder}. Choose a folder with web pages first.")
    number = website_port_number(port)
    text = website_service_unit(folder, number)
    os.makedirs(SYSTEMD_USER_DIR, exist_ok=True)
    path = website_unit_path("service")
    part = path + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(part, path)
    say(f"Wrote {path}")
    os.makedirs(CONFIG_DIR, exist_ok=True)
    info_part = website_service_file() + ".part"
    with open(info_part, "w", encoding="utf-8") as fh:
        json.dump({"folder": folder, "port": number}, fh, indent=1)
    os.replace(info_part, website_service_file())
    _systemctl_user(["daemon-reload"], emit)
    code = _systemctl_user(["enable", "--now", f"{WEBSITE_UNIT}.service"], emit)
    if code != 0:
        raise RuntimeError("The service file was written, but systemd would not start it.")
    say(f"The background service is installed and shows {folder} on port {number}.")
    return True


def remove_website_service(emit=None):
    """Switch off and delete the systemd user service for the website."""
    say = emit if emit is not None else (lambda _line: None)
    if has_tool("systemctl"):
        _systemctl_user(["disable", "--now", f"{WEBSITE_UNIT}.service"], emit)
    path = website_unit_path("service")
    try:
        os.remove(path)
        say(f"Removed {path}")
    except FileNotFoundError:
        pass
    except OSError as exc:
        say(f"Could not remove {path}: {exc}")
    try:
        os.remove(website_service_file())
    except FileNotFoundError:
        pass
    except OSError as exc:
        say(f"Could not remove {website_service_file()}: {exc}")
    if has_tool("systemctl"):
        _systemctl_user(["daemon-reload"], emit)
    say("The background service is removed.")
    return True


def stop_website_service(emit=None):
    """Stop the website that is running as the background service."""
    say = emit if emit is not None else (lambda _line: None)
    code = _systemctl_user(["stop", f"{WEBSITE_UNIT}.service"], emit)
    if code != 0:
        raise RuntimeError("systemd could not stop the website.")
    say("The website is stopped.")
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
        if entry.get("skipped"):
            outcome = "was skipped"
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


# -------------------------------------------------- when something needs attention

ATTENTION_FILE = "attention.json"
ATTENTION_KEEP = 200              # announced events remembered at most
FAIL2BAN_LOG = "/var/log/fail2ban.log"
BAN_LOG_RE = re.compile(
    r"\[\s*(?P<jail>[A-Za-z0-9_.-]+)\s*\]\s+(?P<action>Ban|Unban)\s+(?P<ip>\S+)\s*$")


def attention_file():
    return os.path.join(CONFIG_DIR, ATTENTION_FILE)


def read_attention():
    """The switch and the events already announced: {'enabled', 'announced', 'ban_log_offset'}."""
    state = {"enabled": False, "announced": {}, "ban_log_offset": -1}
    try:
        with open(attention_file(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return state
    if not isinstance(data, dict):
        return state
    state["enabled"] = bool(data.get("enabled"))
    announced = data.get("announced")
    if isinstance(announced, dict):
        state["announced"] = {str(key): float(when) for key, when in announced.items()
                              if isinstance(when, (int, float))}
    try:
        state["ban_log_offset"] = max(-1, int(data.get("ban_log_offset", -1)))
    except (TypeError, ValueError):
        state["ban_log_offset"] = -1
    return state


def write_attention(state):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    part = attention_file() + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1)
    os.replace(part, attention_file())


def set_attention_enabled(enabled):
    """Save the switch on the Home page in the app's config folder."""
    state = read_attention()
    state["enabled"] = bool(enabled)
    write_attention(state)
    return state


def describe_attention(enabled=None):
    """What the card under the switch says, in plain words."""
    if enabled is None:
        enabled = read_attention()["enabled"]
    if not has_tool("notify-send"):
        return ("notify-send is not installed, so no desktop message can appear. Install it "
                "with: sudo apt install libnotify-bin")
    if not enabled:
        return ("Off. Turn this on to get a desktop message when a scheduled job needs a look, "
                "a disk drops below the warning line, or a new address is blocked.")
    return ("On. A desktop message appears when a scheduled job needs a look, a disk drops "
            "below the storage warning line, or a new address is blocked. Each thing is told "
            "once.")


def _attention_schedule_events(state):
    """Scheduled jobs whose last run needs a look, and forgetting the ones that are fine now."""
    events = []
    changed = False
    failing = {}
    for job, entry in (read_schedule().get("last") or {}).items():
        if not isinstance(entry, dict) or entry.get("ok", True):
            continue
        when = str(entry.get("when") or "").strip()
        key = f"schedule|{job}|{when}"
        failing[key] = (job, entry)
    for key in list(state["announced"]):
        if key.startswith("schedule|") and key not in failing:
            del state["announced"][key]
            changed = True
    for key, (job, entry) in failing.items():
        if key in state["announced"]:
            continue
        name = SCHEDULE_JOB_NAMES.get(job, job)
        detail = str(entry.get("detail") or "").strip().rstrip(".")
        body = f"The scheduled {name.lower()} needs a look"
        body += f": {detail}." if detail else "."
        events.append({"key": key, "title": "m73mz: a scheduled job needs a look",
                       "body": body})
    return events, changed


def _attention_storage_events(state):
    """Disks under the storage warning line; a disk that is fine again can tell again later."""
    events = []
    changed = False
    saved = saved_folders()
    folders = [os.path.expanduser("~"),
               os.path.expanduser(saved.get("website") or default_site_folder()),
               os.path.expanduser(saved.get("minecraft") or default_minecraft_folder())]
    seen = set()
    for folder in folders:
        path = os.path.abspath(folder)
        probe = path
        while not os.path.exists(probe):
            parent = os.path.dirname(probe)
            if parent == probe:
                break
            probe = parent
        try:
            device = os.stat(probe).st_dev
            usage = shutil.disk_usage(probe)
        except OSError:
            continue
        if device in seen:
            continue
        seen.add(device)
        key = f"storage|{device}"
        if not storage_is_low(usage.free, usage.total):
            if key in state["announced"]:
                del state["announced"][key]
                changed = True
            continue
        if key in state["announced"]:
            continue
        events.append({
            "key": key,
            "title": "m73mz: a disk is nearly full",
            "body": (f"The disk holding {path} has only {format_size(usage.free)} free of "
                     f"{format_size(usage.total)}, below the warning line. Free some space "
                     "soon."),
        })
    return events, changed


def _attention_ban_events(state):
    """New addresses fail2ban blocked, read from its log without asking for a password."""
    events = []
    changed = False
    try:
        info = os.stat(FAIL2BAN_LOG)
    except OSError:
        return events, changed
    offset = int(state.get("ban_log_offset", -1))
    if offset < 0:
        state["ban_log_offset"] = info.st_size      # only bans from now on are new
        return events, True
    if info.st_size < offset:                       # the log was rotated
        offset = 0
    if info.st_size == offset:
        return events, changed
    try:
        with open(FAIL2BAN_LOG, "rb") as fh:
            fh.seek(offset)
            chunk = fh.read(256 * 1024)
    except OSError:
        return events, changed
    end = chunk.rfind(b"\n")
    if end == -1:
        return events, changed                     # wait until the last line is complete
    state["ban_log_offset"] = offset + end + 1
    changed = True
    labels = dict(INTRUSION_JAILS)
    for line in chunk[:end].decode("utf-8", errors="replace").splitlines():
        match = BAN_LOG_RE.search(line)
        if not match:
            continue
        jail, action, ip = match.group("jail"), match.group("action"), match.group("ip")
        key = f"ban|{jail}|{ip}"
        if action == "Unban":
            if key in state["announced"]:
                del state["announced"][key]
            continue
        if key in state["announced"]:
            continue
        events.append({
            "key": key,
            "title": "m73mz: a new address was blocked",
            "body": (f"Intrusion blocking blocked {ip} on {labels.get(jail, jail)} because it "
                     "kept trying."),
        })
    return events, changed


def check_attention(emit=None):
    """Send one desktop message for each new thing that needs attention.

    Nothing is sent while the switch on the Home page is off. Returns what was announced.
    """
    say = emit if emit is not None else (lambda _line: None)
    state = read_attention()
    if not state["enabled"]:
        return []
    now = time.time()
    events, changed = [], False
    for check in (_attention_schedule_events, _attention_storage_events,
                  _attention_ban_events):
        found, touched = check(state)
        events += found
        changed = changed or touched
    announced = []
    for event in events:
        try:
            send_notification(event["title"], event["body"], say)
        except Exception as exc:  # the same event is tried again next time
            say(f"The desktop message could not be shown: {exc}")
            continue
        state["announced"][event["key"]] = now
        announced.append(event)
        changed = True
    remembered = state["announced"]
    if len(remembered) > ATTENTION_KEEP:
        for key in sorted(remembered, key=remembered.get)[:len(remembered) - ATTENTION_KEEP]:
            del remembered[key]
        changed = True
    if changed:
        write_attention(state)
    return announced






# --------------------------------------------------- minecraft server use

def _proc_file(pid, name):
    try:
        with open(f"/proc/{int(pid)}/{name}", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except (OSError, ValueError):
        return ""


def cpu_ticks(stat_text):
    """The user and system CPU time of a process (utime + stime), or None if unreadable."""
    if ")" not in stat_text:
        return None
    fields = stat_text.rsplit(")", 1)[1].split()
    if len(fields) < 13:
        return None
    try:
        return int(fields[11]) + int(fields[12])
    except ValueError:
        return None


def server_service_pid():
    """The process id of the server running as the background service, or None."""
    if not has_tool("systemctl"):
        return None
    proc = run([find_tool("systemctl"), "--user", "show", "--property", "MainPID",
                "--value", f"{SERVER_UNIT}.service"], timeout=30)
    try:
        pid = int((proc.stdout or "").strip())
    except ValueError:
        return None
    return pid if pid > 0 else None


def process_metrics(pid, sample_seconds=0.2):
    """Memory and CPU use of one process, read from /proc.

    Returns {"pid": pid, "memory": bytes, "cpu_percent": percent of one core, or None}.
    Raises RuntimeError when the process is gone or its use cannot be read here.
    """
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        raise RuntimeError("The process id is missing.")
    if pid <= 0:
        raise RuntimeError("The process id is missing.")
    statm = _proc_file(pid, "statm")
    first = cpu_ticks(_proc_file(pid, "stat"))
    if not statm or first is None:
        raise RuntimeError(f"Resource use for process {pid} is not available.")
    fields = statm.split()
    try:
        pages = int(fields[1])
        page_size = os.sysconf("SC_PAGE_SIZE")
        ticks_per_second = os.sysconf("SC_CLK_TCK")
    except (IndexError, ValueError, AttributeError, OSError):
        raise RuntimeError("Resource use is not available on this computer.")
    memory = pages * page_size
    start = time.monotonic()
    time.sleep(sample_seconds)
    second = cpu_ticks(_proc_file(pid, "stat"))
    elapsed = time.monotonic() - start
    cpu_percent = None
    if second is not None and elapsed > 0:
        used = max(0.0, (second - first) / float(ticks_per_second) / elapsed * 100.0)
        cpu_percent = round(used, 1)
    return {"pid": pid, "memory": memory, "cpu_percent": cpu_percent}


# ---------------------------------------------------- server tick speed

TICK_TARGET = 20.0
TICK_SPEED_COMMAND = "tps"
TICK_COLOR_RE = re.compile(r"\u00a7.")
TICK_SPEEDS_RE = re.compile(
    r"(?P<one>\d+(?:\.\d+)?)\s*,\s*(?P<five>\d+(?:\.\d+)?)\s*,\s*(?P<fifteen>\d+(?:\.\d+)?)")


def parse_tick_speed(reply):
    """The 1, 5 and 15 minute TPS averages from Paper's tick report, or None when odd."""
    text = TICK_COLOR_RE.sub("", str(reply or ""))
    match = TICK_SPEEDS_RE.search(text)
    if match is None:
        return None
    return {"1m": float(match.group("one")), "5m": float(match.group("five")),
            "15m": float(match.group("fifteen"))}


def tick_speed_words(averages):
    """The speed in plain words: smooth at 20 ticks a second, a little slow or struggling."""
    tps = float(averages["1m"])
    shortfall = max(0.0, TICK_TARGET - tps)
    if shortfall < 0.05:
        return "The server is running smoothly (20 ticks a second)."
    if tps >= 15.0:
        return (f"The server is a little slow: {tps:.1f} ticks a second, {shortfall:.1f} "
                "short of 20.")
    return (f"The server is struggling: {tps:.1f} ticks a second, {shortfall:.1f} short "
            "of 20.")


def describe_tick_averages(averages):
    """The 1, 5 and 15 minute averages in plain words, for the technical details."""
    return ("Tick speed over 1 minute: {1m:.1f} ticks a second, over 5 minutes: {5m:.1f}, "
            "over 15 minutes: {15m:.1f}.".format(**averages))


def server_tick_speed(server_folder, emit=None):
    """Ask Paper for its own tick report over RCON and say how fast the server runs.

    Returns {'available', 'averages', 'text', 'reply', 'reason'}. Nothing here needs a
    password and nothing runs while the Minecraft server is stopped.
    """
    say = emit if emit is not None else (lambda _line: None)
    folder = os.path.expanduser(server_folder or "~")
    report = {"available": False, "averages": {}, "text": "", "reply": "", "reason": ""}
    enabled, _port, _password = rcon_settings(folder)
    if not enabled:
        report["reason"] = "RCON is switched off in server.properties."
        report["text"] = "How fast the server runs cannot be shown while RCON is switched off."
        return report
    try:
        reply = rcon_command(folder, TICK_SPEED_COMMAND, timeout=10)
    except RconError as exc:
        report["reason"] = str(exc)
        report["text"] = f"How fast the server runs could not be read: {exc}"
        return report
    report["reply"] = reply
    say(f"The server answered: {reply}")
    averages = parse_tick_speed(reply)
    if averages is None:
        report["reason"] = "The server's answer did not include its tick speeds."
        report["text"] = "The server answered, but did not say how fast it is running."
        return report
    report["available"] = True
    report["averages"] = averages
    report["text"] = tick_speed_words(averages)
    return report


# ------------------------------------------------------ window size and place

WINDOW_FILE = "window.json"


def window_config_path():
    return os.path.join(CONFIG_DIR, WINDOW_FILE)


def default_window(screen_width, screen_height):
    """The fitted default: a little smaller than the screen, with room around it."""
    width = max(1, min(1160, int(screen_width * 0.94)))
    height = max(1, min(820, int(screen_height * 0.88)))
    return {"width": width, "height": height,
            "x": max(0, (screen_width - width) // 2),
            "y": max(0, (screen_height - height) // 3)}


def read_window():
    """The saved size and place, or None when nothing usable was saved."""
    try:
        with open(window_config_path(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    saved = {}
    for key in ("width", "height", "x", "y"):
        value = data.get(key)
        if isinstance(value, bool) or not isinstance(value, int):
            return None
        saved[key] = value
    if saved["width"] < 1 or saved["height"] < 1:
        return None
    return saved


def save_window(width, height, x, y):
    """Remember the window's size and place so it opens there next time."""
    try:
        data = {"width": int(width), "height": int(height), "x": int(x), "y": int(y)}
    except (TypeError, ValueError):
        return False
    if data["width"] < 1 or data["height"] < 1:
        return False
    os.makedirs(CONFIG_DIR, exist_ok=True)
    part = window_config_path() + ".part"
    with open(part, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
    os.replace(part, window_config_path())
    return True


def window_fits(window, screen_width, screen_height):
    """True when the size and place lie wholly inside the screen."""
    return (window["x"] >= 0 and window["y"] >= 0
            and window["width"] >= 1 and window["height"] >= 1
            and window["x"] + window["width"] <= screen_width
            and window["y"] + window["height"] <= screen_height)


def start_window(screen_width, screen_height):
    """Where the window opens: the saved size and place while they still fit."""
    saved = read_window()
    if saved is not None and window_fits(saved, screen_width, screen_height):
        return saved
    return default_window(screen_width, screen_height)


# -------------------------------------------- updating the server software

def server_jar_sha256(path):
    """The SHA-256 checksum of a file, or None when it cannot be read."""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(block)
    except OSError:
        return None
    return digest.hexdigest()


def server_jar_version(path):
    """The Minecraft version a server jar is for, read from the jar itself, or None."""
    try:
        with zipfile.ZipFile(path) as jar:
            names = set(jar.namelist())
            for name in ("version.json", "META-INF/version.json"):
                if name not in names:
                    continue
                try:
                    data = json.loads(jar.read(name).decode("utf-8", "replace"))
                except ValueError:
                    continue
                version = data.get("id") if isinstance(data, dict) else None
                if isinstance(version, str) and MC_VERSION_RE.fullmatch(version.strip()):
                    return version.strip()
            for name in ("META-INF/versions.list", "versions.list"):
                if name not in names:
                    continue
                for line in jar.read(name).decode("utf-8", "replace").splitlines():
                    parts = line.split("\t")
                    if len(parts) == 3 and MC_VERSION_RE.fullmatch(parts[1].strip()):
                        return parts[1].strip()
            if "META-INF/download-context" in names:
                parts = jar.read("META-INF/download-context").decode(
                    "utf-8", "replace").strip().split("\t")
                if len(parts) == 3:
                    name = parts[2].strip()
                    if name.startswith("mojang_") and name.endswith(".jar"):
                        version = name[len("mojang_"):-len(".jar")]
                        if MC_VERSION_RE.fullmatch(version):
                            return version
    except Exception:  # a damaged jar simply does not say which version it is for
        return None
    return None


def server_software_state(server_folder, mc_version=None, emit=None):
    """Compare the server.jar in use with the newest Paper build of the same Minecraft version.

    The Minecraft version is read from the jar itself or from the version the server last ran;
    mc_version is the fallback when neither says. Returns {'installed', 'version',
    'current_build', 'newest_build', 'newer', 'name', 'url', 'size'}.
    """
    say = emit if emit is not None else (lambda _line: None)
    folder = os.path.abspath(os.path.expanduser(server_folder or "~"))
    jar = os.path.join(folder, SERVER_JAR)
    state = {"installed": False, "version": "", "current_build": None, "newest_build": None,
             "newer": False, "name": "", "url": "", "size": 0}
    if not os.path.isfile(jar):
        return state
    state["installed"] = True
    version = server_jar_version(jar) or detect_minecraft_version(folder)
    if (not version and isinstance(mc_version, str)
            and MC_VERSION_RE.fullmatch(mc_version.strip())):
        version = mc_version.strip()
    if not version:
        raise RuntimeError("The Minecraft version of that server could not be found. Type it in "
                           "the Minecraft version box, or start the server once so it writes "
                           "it, then try again.")
    state["version"] = version
    builds = _paper_builds(version, say)
    entry = _pick_stable_build(builds)
    if entry is None:
        raise RuntimeError(f"Paper has no stable build for Minecraft {version}.")
    newest_sha = str((entry["download"].get("checksums") or {}).get("sha256") or "").lower()
    current_sha = server_jar_sha256(jar)
    current_build = None
    if current_sha:
        for build in builds if isinstance(builds, list) else []:
            download = (build.get("downloads") or {}).get("server:default") or {}
            sha = str((download.get("checksums") or {}).get("sha256") or "").lower()
            if sha and sha == current_sha:
                current_build = build.get("id")
                break
    state["current_build"] = current_build
    state["newest_build"] = entry["id"]
    state["newer"] = bool(newest_sha) and current_sha != newest_sha
    state["name"] = str(entry["download"].get("name") or "")
    state["url"] = str(entry["download"].get("url") or "")
    state["size"] = int(entry["download"].get("size") or 0)
    return state


def update_server_software(server_folder, mc_version=None, emit=None, progress=None):
    """Download the newest Paper build for the jar in use and put it in place.

    The jar in use is kept as server.jar.previous. Returns {'updated', 'jar', 'previous',
    'build', 'current_build', 'version', 'name'}.
    """
    say = emit if emit is not None else (lambda _line: None)
    state = server_software_state(server_folder, mc_version, say)
    if not state["installed"]:
        raise FileNotFoundError(
            "That folder has no server.jar yet. Press “Install the server” first.")
    if not state["newer"]:
        return {"updated": False, "jar": "", "previous": "", "build": state["newest_build"],
                "current_build": state["current_build"], "version": state["version"],
                "name": state["name"]}
    folder = os.path.abspath(os.path.expanduser(server_folder or "~"))
    jar = os.path.join(folder, SERVER_JAR)
    previous = jar + ".previous"
    say(f"Downloading Paper build {state['newest_build']} of Minecraft {state['version']} "
        f"({state['name']})…")
    temp = os.path.join(folder, ".m73mz-software-update-download")
    _download(state["url"], temp, say, progress=progress)
    os.replace(jar, previous)
    os.replace(temp, jar)
    say(f"Paper build {state['newest_build']} is in place as {jar}; the old jar is kept as "
        f"{previous}. The server has to be restarted to use it.")
    return {"updated": True, "jar": jar, "previous": previous,
            "build": state["newest_build"], "current_build": state["current_build"],
            "version": state["version"], "name": state["name"]}
