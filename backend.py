"""System backends for m73mz: ufw, ClamAV, rootkit scanners, a static web server and Minecraft.

Privileged commands run through pkexec, so the desktop shows its normal Polkit
password prompt and the app itself never runs as root.
"""
from __future__ import annotations

import functools
import glob
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import tarfile
import threading
import urllib.error
import urllib.parse
import urllib.request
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


# ------------------------------------------------------ minecraft server

PAPER_API = "https://fill.papermc.io/v3/projects/paper"
PAPER_USER_AGENT = "m73mz/1.0 (Debian desktop app; https://github.com/orbit-cyber/m73mz)"
ADOPTIUM_API = "https://api.adoptium.net/v3"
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


def _paper_stable_build_url(version, emit, quiet=False):
    url = f"{PAPER_API}/versions/{version}/builds"
    if quiet:
        request = urllib.request.Request(url, headers={"User-Agent": PAPER_USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=25) as response:
                builds = json.load(response)
        except Exception:
            return None
    else:
        builds = _paper_get(url, emit)
    if not isinstance(builds, list):
        return None
    for build in builds:
        if build.get("channel") == "STABLE":
            download = (build.get("downloads") or {}).get("server:default") or {}
            if download.get("url"):
                return download
    return None


def default_java_major(mc_version):
    """The Java version Paper needs: 21 for Minecraft 1.20.5+, 17 for 1.17-1.20.4, else 8."""
    parts = re.findall(r"\d+", mc_version or "")
    if not parts:
        return 21
    major = int(parts[0])
    minor = int(parts[1]) if len(parts) > 1 else 0
    patch = int(parts[2]) if len(parts) > 2 else 0
    if major > 1 or (major == 1 and minor >= 21):
        return 21
    if major == 1 and (minor > 20 or (minor == 20 and patch >= 5)):
        return 21
    if major == 1 and minor >= 17:
        return 17
    return 8


def find_java():
    """A Java runtime we installed first, then one on PATH."""
    bundled = os.path.join(os.path.expanduser("~"), ".local", "share", "m73mz", "java", "bin", "java")
    if os.path.isfile(bundled) and os.access(bundled, os.X_OK):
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
    current = find_java()
    if current:
        major = java_major_version(current)
        if major is not None and major >= needed_major:
            emit(f"Using Java {major} at {current}")
            return current
        emit(f"Java {major or 'unknown'} is too old for Minecraft; downloading Java {needed_major}.")

    machine = os.uname().machine
    arch = {"x86_64": "x64", "aarch64": "aarch64", "arm64": "aarch64"}.get(machine, "x64")
    url = (f"{ADOPTIUM_API}/assets/latest/{needed_major}/hotspot"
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


def accept_eula(server_folder, emit):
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
    emit(f"Installing Paper for Minecraft {mc_version}…")
    target = os.path.join(folder, SERVER_JAR)
    _download(download["url"], target, emit, progress=progress)
    accept_eula(folder, emit)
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

    def start(self, server_folder, mc_version, on_line, progress=None):
        if self.running:
            raise RuntimeError("The Minecraft server is already running.")
        folder = os.path.abspath(os.path.expanduser(server_folder))
        jar = self.jar_path(folder)
        if not os.path.isfile(jar):
            raise RuntimeError("The server is not installed yet. Press “Install the server” first.")
        needed = default_java_major(mc_version or detect_minecraft_version(folder))
        java = ensure_java(needed, on_line, progress=progress)
        proc = subprocess.Popen(
            [java, "-Xmx2G", "-Xms1G", "-jar", jar, "nogui"],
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


# ------------------------------------------------------- minecraft server

PAPER_API = "https://fill.papermc.io/v3/projects/paper"
ADOPTIUM_API = "https://api.adoptium.net/v3/binary/latest"
JAVA_ROOT = "~/.local/share/m73mz/java"
EULA_TEXT = (
    "#By changing the setting below to TRUE you are indicating your agreement to our EULA"
    " (https://aka.ms/MinecraftEULA).\n"
    "eula=true\n"
)


def required_java_version(mc_version):
    """Java major version Paper recommends for a Minecraft version."""
    version = (mc_version or "").strip().lower()
    parts = version.split(".")
    if not parts[0].isdigit() or not all(part.isdigit() for part in parts if part):
        raise ValueError(f"unknown Minecraft version: {mc_version}")
    major = int(parts[0])
    if major >= 26:
        return 25
    if major >= 20:
        return 21
    if major == 1 and len(parts) > 1 and parts[1].isdigit():
        minor = int(parts[1])
        if minor >= 20:
            return 21
        if minor == 16 and len(parts) > 2 and int(parts[2]) >= 5:
            return 16
        if minor >= 17:
            return 17
        if minor >= 12:
            return 11
        if minor >= 7:
            return 8
    raise ValueError(f"Minecraft {mc_version} is too old for Paper")


def _paper_headers():
    return {"User-Agent": USER_AGENT, "Accept": "application/json"}


def paper_versions(emit=None):
    """Return the published Paper versions, newest first."""
    url = f"{PAPER_API}"
    if emit:
        emit(f"GET {url}")
    request = urllib.request.Request(url, headers=_paper_headers())
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            data = json.load(response)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Paper download service answered HTTP {exc.code}.") from exc
    groups = data.get("versions")
    if not isinstance(groups, dict):
        raise RuntimeError("Paper download service sent unexpected data.")
    versions = []
    for items in groups.values():
        if isinstance(items, list):
            versions.extend(item for item in items if isinstance(item, str))
    return versions


def paper_version_info(mc_version, emit=None):
    """Return the newest Paper build for a Minecraft version and its Java requirement."""
    mc_version = (mc_version or "").strip()
    if not mc_version:
        raise ValueError("Type the Minecraft version first, for example 1.21.4.")
    url = f"{PAPER_API}/versions/{urllib.parse.quote(mc_version, safe='')}/builds/latest"
    if emit:
        emit(f"GET {url}")
    request = urllib.request.Request(url, headers=_paper_headers())
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            data = json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise ValueError(f"Paper does not have a build for Minecraft {mc_version}.") from exc
        raise RuntimeError(f"Paper download service answered HTTP {exc.code}.") from exc
    download = (data.get("downloads") or {}).get("server:default") or {}
    jar_url = download.get("url") or ""
    if not jar_url.startswith("https://"):
        raise RuntimeError("Paper download service sent no download link.")
    version = {
        "jar_url": jar_url,
        "jar_name": os.path.basename(jar_url),
        "build": data.get("id"),
        "channel": data.get("channel") or "",
        "sha256": (download.get("checksums") or {}).get("sha256") or "",
        "size": int(download.get("size") or 0),
    }
    version["java"] = required_java_version(mc_version)
    return version


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def check_java(java_path, major):
    """True when java_path runs and reports the requested major version."""
    if not java_path or not os.path.isfile(java_path):
        return False
    try:
        proc = subprocess.run([java_path, "-version"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    if proc.returncode != 0:
        return False
    output = f"{proc.stdout}\n{proc.stderr}"
    match = re.search(r'version "(\d+)', output)
    return bool(match) and int(match.group(1)) == int(major)


def find_java(major):
    """Return a Java runtime path matching major, downloading one if needed. '' means not found."""
    major = int(major)
    suffix = os.path.join("bin", "java")
    installed = os.path.expanduser(f"{JAVA_ROOT}/java{major}/bin/java")
    if check_java(installed, major):
        return installed
    try:
        matches = sorted(glob.glob(os.path.expanduser(f"{JAVA_ROOT}/java{major}-upstream*/bin/java")),
                         reverse=True)
    except OSError:
        matches = []
    for candidate in matches:
        if check_java(candidate, major):
            return candidate
    for candidate in glob.glob(f"/usr/lib/jvm/java-{major}-*/bin/java") + \
            glob.glob(f"/usr/lib/jvm/java-{major}/bin/java"):
        if check_java(candidate, major):
            return candidate
    found = shutil.which("java")
    if check_java(found, major):
        return found
    return ""


def install_java(major, emit):
    """Download a matching Eclipse Temurin runtime into JAVA_ROOT. Returns its java path."""
    major = int(major)
    future = find_java(major)
    if future:
        emit(f"Using Java {major}: {future}")
        return future
    machine = platform.machine().lower()
    arch = {"x86_64": "x64", "amd64": "x64", "aarch64": "aarch64", "arm64": "aarch64"}.get(machine)
    if not arch:
        raise RuntimeError(f"No Java runtime is available for this computer ({machine}).")
    url = f"{ADOPTIUM_API}/{major}/ga/linux/{arch}/jre/hotspot/normal/eclipse"
    dest_dir = os.path.expanduser(f"{JAVA_ROOT}/java{major}")
    os.makedirs(os.path.dirname(dest_dir), exist_ok=True)
    archive = dest_dir + ".tar.gz.part"
    emit(f"Downloading Java {major} (Eclipse Temurin)…")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=300) as response, open(archive, "wb") as out:
            shutil.copyfileobj(response, out)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"No Java {major} runtime is available (HTTP {exc.code}).") from exc
    emit("Unpacking Java…")
    try:
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(os.path.dirname(dest_dir), filter="data")
    except TypeError:  # Python older than 3.12 has no filter argument
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(os.path.dirname(dest_dir))
    finally:
        try:
            os.remove(archive)
        except OSError:
            pass
    found = find_java(major)
    if not found:
        raise RuntimeError("The downloaded Java runtime could not be started.")
    emit(f"Java {major} is ready: {found}")
    return found


def accept_eula(server_folder):
    """Write eula=true, replacing any eula=false line already there."""
    path = os.path.join(server_folder, "eula.txt")
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        lines = []
    changed = False
    for index, line in enumerate(lines):
        if line.strip().startswith("eula="):
            if line.strip() != "eula=true":
                lines[index] = "eula=true"
                changed = True
    if not lines:
        lines = EULA_TEXT.splitlines()
        changed = True
    if changed:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    return path


def find_server_jar(server_folder):
    """The server jar already installed in a folder, or None."""
    folder = os.path.expanduser(server_folder or "")
    try:
        names = os.listdir(folder)
    except OSError:
        return None
    jars = [name for name in names
            if name.endswith(".jar") and "paper" in name.lower() and os.path.isfile(os.path.join(folder, name))]
    return sorted(jars)[0] if jars else None


def install_paper(server_folder, mc_version, emit):
    """Download the newest Paper build, the matching Java runtime and accept the EULA."""
    folder = os.path.abspath(os.path.expanduser(server_folder))
    if not folder or folder == "/":
        raise ValueError("Choose a server folder first.")
    os.makedirs(folder, exist_ok=True)
    info = paper_version_info(mc_version, emit)
    emit(f"Paper {mc_version} build {info['build']} ({info['channel'] or 'unknown channel'})")
    emit(f"Java {info['java']} is recommended for Minecraft {mc_version}.")
    java_path = install_java(info["java"], emit)

    destination = os.path.join(folder, info["jar_name"])
    part = destination + ".part"
    emit(f"Downloading {info['jar_name']} ({info['size'] // 1024} KB)…")
    request = urllib.request.Request(info["jar_url"], headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=600) as response, open(part, "wb") as out:
            shutil.copyfileobj(response, out)
    except urllib.error.HTTPError as exc:
        try:
            os.remove(part)
        except OSError:
            pass
        raise RuntimeError(f"Download failed with HTTP {exc.code}.") from exc
    if info["sha256"] and _sha256(part) != info["sha256"]:
        os.remove(part)
        raise RuntimeError("The downloaded Paper jar was corrupt (checksum mismatch).")
    os.replace(part, destination)

    old_jar = find_server_jar(folder)
    if old_jar and old_jar != info["jar_name"]:
        try:
            os.remove(os.path.join(folder, old_jar))
            emit(f"Removed older server jar {old_jar}")
        except OSError:
            pass
    eula = accept_eula(folder)
    emit(f"Accepted the Minecraft EULA in {eula}")
    emit(f"Installed {destination}")
    return {"jar": info["jar_name"], "java": java_path, "version": mc_version.strip(),
            "folder": folder}


def server_address(server_folder, port=None):
    """Concrete port for a server folder, from its server.properties or the default 25565."""
    if port is None:
        folder = os.path.expanduser(server_folder or "")
        port = 25565
        try:
            with open(os.path.join(folder, "server.properties"), encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line.startswith("server-port="):
                        value = int(line.split("=", 1)[1].strip())
                        if 1 <= value <= 65535:
                            port = value
                        break
        except (OSError, ValueError):
            pass
    return f"{lan_address()}:{int(port)}"


def memory_to_mb(spec):
    """Parse a JVM -Xmx value such as 1024M, 2G or 1048576K into megabytes."""
    match = re.match(r"^\s*(\d+)\s*([KkMmGg]?)\s*$", str(spec or ""))
    if not match:
        return 1024
    number = int(match.group(1))
    unit = match.group(2).upper() or "M"
    if unit == "G":
        return number * 1024
    if unit == "K":
        return max(1, number // 1024)
    return number


def _read_properties(path):
    values = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, value = line.split("=", 1)
                    values[key.strip()] = value.strip()
    except OSError:
        pass
    return values


def _write_property(path, key, value):
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        lines = []
    found = False
    for index, line in enumerate(lines):
        if line.strip().startswith(key + "="):
            lines[index] = f"{key}={value}"
            found = True
    if not found:
        lines.append(f"{key}={value}")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def server_commands(server_folder, emit):
    """Run server commands with rcon-cli, or False when that tool is not installed."""
    rcon_cli = shutil.which("rcon-cli")
    folder = os.path.expanduser(server_folder)
    if not rcon_cli:
        return False
    props = _read_properties(os.path.join(folder, "server.properties"))
    if props.get("enable-rcon", "").lower() != "true" or not props.get("rcon.password"):
        return False
    for command in ["say Announcement from m73mz"] if not server_folder else server_folder:
        pass
    return True
