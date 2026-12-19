# m73mz

A small desktop app for Debian that puts a few security tasks behind simple, plain-language buttons. It is **not an operating system** and not its own security engine: it is one Python/Tk window that drives the tools Debian already has, and shows you their output instead of making you type commands.

The window is designed to be easy for anyone to use: a big status banner on the Home page says whether the firewall is on, and each task is a large button with everyday wording. Technical details stay hidden under **Show details**.

| Page | What it drives | What you can do |
| --- | --- | --- |
| Home | the app itself | See at a glance whether the firewall is on and what was last checked |
| Firewall | `ufw` | Turn the firewall on/off, change who can connect from the internet, add or remove rules by port (under advanced settings) |
| Virus scan | ClamAV (`freshclam`, `clamscan`) | Update the virus list, scan your files or a folder you choose, optionally move harmful files to a safe place |
| Spyware check | `rkhunter`, `chkrootkit` | Check for rootkits, backdoors and local exploits |
| Mine website | built-in Python HTTP server | Show a folder of static website files to other devices at home, open it in the browser, or copy the address for another device |
| Minecraft server | Paper download service and Adoptium Java | Install a Paper server with its Java runtime, start, stop or restart it, see the console, type server commands, and copy the join address |
| Minecraft plugins | Modrinth API | Search plugins that work with your server's Minecraft version, install one with a click, switch installed plugins on or off, and remove them |
| Players | RCON and the server files | See who is online with their gamemode and ping, see who is whitelisted or an operator, and whitelist, op, kick, ban or unban a player by name |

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
- Technical output stays hidden under **Show details** on each page.
- The firewall page shows **advanced settings** only when you ask for them.
- **Quarantine** moves infected files to `/var/lib/m73mz/quarantine`. Delete them from there only when you are sure you do not need them.
- **Minecraft server**: **Install the server** downloads the latest stable Paper jar and a matching Java runtime if needed, and accepts the Minecraft EULA. The console output stays under **Show details**; type commands in the Command box and press Enter to send them to the running server.
- **Minecraft plugins** go into `<server folder>/plugins`. Switching a plugin off renames its `.jar` to `.jar.disabled`; changed plugins are flagged "restart the server to apply".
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
