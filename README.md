# m73mz

A small desktop app for Debian that puts a few security tasks behind simple, plain-language buttons. It is **not an operating system** and not its own security engine: it is one Python/Tk window that drives the tools Debian already has, and shows you their output instead of making you type commands.

The window is designed to be easy for anyone to use: a big status banner on the Home page says whether the firewall is on, and each task is a large button with everyday wording. Technical details stay hidden under **Show details**.

| Page | What it drives | What you can do |
| --- | --- | --- |
| Home | the app itself | See at a glance whether the firewall is on and what was last checked |
| Security checkup | `ufw` settings, `sshd_config`, `apt-get`, the website and server folders | Run a one-click checkup that scores this computer and lists each item as Pass, Warning or Fail with a Fix button |
| Firewall | `ufw` | Turn the firewall on/off, change who can connect from the internet, add or remove rules by port (under advanced settings) |
| Virus scan | ClamAV (`freshclam`, `clamscan`) | Update the virus list, scan your files or a folder you choose, optionally move harmful files to a safe place |
| Spyware check | `rkhunter`, `chkrootkit` | Check for rootkits, backdoors and local exploits |
| My website | built-in Python HTTP server | Show a folder of static website files to other devices at home, open it in the browser, copy the address for another device, or share it on the internet with a temporary public address |
| Minecraft server | Paper download service and Adoptium Java | Install a Paper server with its Java runtime, start, stop or restart it, see the console, type server commands, copy the join address, and share it with a public address |
| Minecraft plugins | Modrinth API | Search plugins that work with your server's Minecraft version, install one with a click, switch installed plugins on or off, and remove them |
| Players | RCON and the server files | See who is online with their gamemode and ping, see who is whitelisted or an operator, and whitelist, op, kick, ban or unban a player by name |
| Moderation | RCON and the server files | See who is banned or muted with the reason and when it ends, kick, ban or mute a player (for a set time or until you lift it), announce a message to everyone, and read the action log |

Privileged actions go through `pkexec`/Polkit, so the app never runs as root and Debian shows its normal password prompt each time.

## Install

### From a `.deb`

The `.deb` is built automatically by GitHub Actions (`.github/workflows/build-deb.yml`). Open the latest workflow run's **Artifacts**, download `m73mz-deb`, then:

```sh
sudo apt install ./m73mz_1.0.0_all.deb
```

### From source

```sh
git clone <this repo> && cd m73mz
sudo ./install.sh
```

Either way, start it from the applications menu (**m73mz**) or run `m73mz`.

### Requirements

Debian 12 (bookworm) or newer with a desktop session that has a Polkit agent (GNOME, KDE, XFCE, etc.). The packages `python3-tk`, `pkexec`, `ufw`, `clamav`, `rkhunter` and `chkrootkit` are installed automatically by `install.sh` and required by the `.deb`.

## Notes

- First antivirus use: click **Update virus list** before the first scan.
- **Security checkup** reads the firewall state from `/etc/ufw/ufw.conf` and `/etc/default/ufw`, the open ports from `/etc/ufw/user.rules`, the login settings from `/etc/ssh/sshd_config` and the waiting security updates from `apt-get -s upgrade`, so no password is needed to see the result. A **Fix** button either runs the one safe command for that item (through `pkexec`) or opens the page that changes it; items that cannot be fixed safely (the SSH login settings) only explain what to change.
- **Hosting firewall preset** (on the Security checkup page) lists the ufw rules it will add before you apply them: default incoming deny, allow the website port, allow the Minecraft server port, optionally allow SSH on port 22, block the Minecraft RCON port, and switch the firewall on. It reads the ports from the My website and Minecraft server pages, and prints the resulting `ufw status` in the details.
- Technical output stays hidden under **Show details** on each page.
- The firewall page shows **advanced settings** only when you ask for them.
- **Quarantine** moves infected files to `/var/lib/m73mz/quarantine`. Delete them from there only when you are sure you do not need them.
- **Minecraft server**: **Install the server** downloads the latest stable Paper jar and a matching Java runtime if needed, and accepts the Minecraft EULA. The console output stays under **Show details**; type commands in the Command box and press Enter to send them to the running server.
- **Minecraft plugins** go into `<server folder>/plugins`. Leaving the search box empty lists popular plugins for that Minecraft version. Switching a plugin off renames its `.jar` to `.jar.disabled`; a plugin changed while the server is running is flagged "restart the server to apply", and the flag clears by itself once the server starts or stops again.
- **Moderation**: ban and mute actions go to the running server over RCON (`enable-rcon=true` and an `rcon.password` in `server.properties`), so the server has to be running. The ban list is read from `<server folder>/banned-players.json`; temporary bans and mutes are remembered by the app and lifted again when their time runs out (open the Moderation page while the server is running for that to happen). Mutes are also passed to the server's `mute` command, which only exists with a chat plugin such as EssentialsX or LiteBans; without one the mute is still listed and kept by the app. The action log (kick, ban, op, plugin changes, with time and operator) is kept in `~/.config/m73mz/moderation.json`.
- **Sharing links**: **Share on the internet** on the My website or Minecraft server page starts a Cloudflare Quick Tunnel, downloading `cloudflared` into `~/.local/share/m73mz/cloudflared` the first time (or using the one on `PATH`). The public `https://…trycloudflare.com` address works from any network, is copied to the clipboard as soon as it appears, and is shown on the page; **Stop sharing** closes the tunnel and the address stops working. The address is different every time, and Cloudflare gives no uptime promise for Quick Tunnels, so it is for friends and testing rather than a permanent site. The website is plain web traffic, so a link in any browser is enough. Minecraft needs a raw TCP connection, which Cloudflare's free tunnels only carry wrapped in a WebSocket, so a player's computer also runs the free helper — the exact line (`cloudflared access tcp --hostname <address> --url 127.0.0.1:<port>`, then joining `127.0.0.1:<port>`) is written to the log under **Show details** and can be sent together with the address.
- `rkhunter` checks can take a minute or two and print only warnings; `[exit code 0]` with no warnings means nothing was flagged.
- Without a Polkit agent the privileged buttons fail with a pkexec error in the log; run the app in a normal desktop session or install a Polkit authentication agent.

## Building the package

```sh
sh build-deb.sh   # produces dist/m73mz_1.0.0_all.deb (needs dpkg-deb)
```

## Uninstall

```sh
sudo apt remove m73mz                                   # if installed from the .deb
sudo rm -rf /opt/m73mz /usr/bin/m73mz /usr/share/applications/m73mz.desktop   # if installed by install.sh
```
