# m73mz

A small desktop app for Debian that puts a few security tasks behind simple, plain-language buttons. It is **not an operating system** and not its own security engine: it is one Python/Tk window that drives the tools Debian already has, and shows you their output instead of making you type commands.

The window is designed to be easy for anyone to use: a dark sidebar, a dashboard with a status card and a big button for every job, and everyday wording throughout. A coloured status line on each page says what just happened; technical details stay hidden under **Show technical details**.

| Page | What it drives | What you can do |
| --- | --- | --- |
| Home | the app itself | See at a glance whether the firewall is on and what was last checked, check whether a newer version of the app has been released, and choose whether m73mz opens by itself when you log in |
| Security checkup | `ufw` settings, `sshd_config`, `apt-get`, the website and server folders | Run a one-click checkup that scores this computer and lists each item as Pass, Warning or Fail with a Fix button |
| Schedule | the scan, checkup and backup jobs, plus a systemd user timer | Tick what should run on its own, choose daily or weekly with a time of day, see how each job went last time, and set up a timer so the jobs also run while the window is closed |
| Firewall | `ufw` | Turn the firewall on/off, change who can connect from the internet, add or remove rules by port (under advanced settings) |
| Virus scan | ClamAV (`freshclam`, `clamscan`) | Update the virus list, scan your files or a folder you choose, optionally move harmful files to a safe place |
| Spyware check | `rkhunter`, `chkrootkit` | Check for rootkits, backdoors and local exploits |
| My website | built-in Python HTTP server | Show a folder of static website files to other devices at home, open it in the browser, copy the address for another device, lock it with a name and password, or share it on the internet with a temporary public address |
| Minecraft server | Paper download service and Adoptium Java | Install a Paper server with its Java runtime, start, stop or restart it, see the console, type server commands, copy the join address, share it with a public address, and harden its settings |
| Minecraft plugins | Modrinth API | Search plugins that work with your server's Minecraft version, install one with a click, switch installed plugins on or off, and remove them |
| Players | RCON and the server files | See who is online with their gamemode and ping, see who is whitelisted or an operator, and whitelist, op, kick, ban or unban a player by name |
| Moderation | RCON and the server files | See who is banned or muted with the reason and when it ends, kick, ban or mute a player (for a set time or until you lift it), announce a message to everyone, and read the action log |
| Backups | `tarfile` and the app's folders | Save the website folder and the Minecraft server folder in one dated `.tar.gz` under `~/Backups`, see the backups kept with their date and size, and put one back after confirming |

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
- **Visits to my website** (on the My website page) counts the visits written to the access log the built-in web server keeps, `~/.local/share/m73mz/website-access.log`. It reads the log once when the page opens and again when **Refresh** is pressed — nothing runs in the background — and shows how many visits came in today, how many this week (from Monday) and the pages asked for most, naming the busiest one. Only the newest 4 MB of the log are read, so a long log stays quick.
- **Lock down** on the My website page keeps other people out of the site, and applies the next time you press **Start showing my website** (the status line then carries a padlock). The options are: a name and password, asked for with HTTP Basic authentication; directory listings turned off, so nobody can browse the list of files in a folder; the browser security headers `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN` and `Referrer-Policy: no-referrer`; and "only from my home network", which makes the server listen on the home-network address alone. The password is stored as a salted PBKDF2-SHA256 hash in `~/.config/m73mz/website.json`, a file only your account can read; the password itself is never written down. Plain HTTP carries it unencrypted, so use **Share on the internet** (https) once the site leaves your home network.
- **File integrity check** (on the Security checkup page) hashes every file under the website folder and the Minecraft server folder with SHA-256. **Remember how the files are now** saves that list as the trusted copy in `~/.config/m73mz/integrity.json`; **Check for changes** compares the folders with it and lists added, removed and changed files as warnings; **Accept the current state** saves the current files as the new trusted copy. Stop the Minecraft server before remembering or checking, otherwise its world and log files change while you look.
- **Intrusion blocking** (on the Security checkup page) drives `fail2ban`. **Install intrusion blocking** adds the package through `pkexec` and starts it; the app then writes `/etc/fail2ban/jail.d/m73mz.local` with two jails — `sshd` and `m73mz-website` — plus the filter `/etc/fail2ban/filter.d/m73mz-website.conf`, and reloads fail2ban. **Look at intrusion blocking** shows each jail with its state, how many addresses it blocks and how many wrong tries it has counted, and lists every blocked address with the jail it belongs to and when its ban ends (read from fail2ban's own database, so "no end time" is a permanent ban). The chosen jail can be switched on or off, and an address can be blocked or let in again by hand. The website jail watches `~/.local/share/m73mz/website-access.log`, which the built-in web server writes on every visit, and counts what a scanner provokes: 401, 403 and 404 answers.
- **Save a report** (on the Security checkup page) writes a plain-text file `~/m73mz-report-<date>-<time>.txt` with the date, the score, every check with its result and explanation, the last virus and spyware scan summaries and the backups that exist, so it can be sent to a helper. It never contains passwords, keys or tokens, and **Open the report** opens it in the usual text editor. If no checkup has been run yet, **Save a report** runs one first.
- **Only people I choose** (on the Security checkup page) switches remote login to keys instead of passwords: **Allow only keys, no passwords** writes `PasswordAuthentication no` and `PubkeyAuthentication yes` into `/etc/ssh/sshd_config` through `pkexec` (it needs at least one key in `~/.ssh/authorized_keys` first, so you cannot lock yourself out), keeping the old file as `/etc/ssh/sshd_config.bak-<date>`. **Create a key for this computer** runs `ssh-keygen` in `~/.ssh` when this computer has no key pair yet and adds the new public key to `~/.ssh/authorized_keys`; the list shows each key that may log in with its comment, **Remove chosen key** takes one out after asking, and **Switch password login back on** sets `PasswordAuthentication yes` again after asking. Changes to `authorized_keys` and `sshd_config` go through `pkexec`, and the status line says that the remote login service (`sudo systemctl restart ssh`) has to be restarted before the change applies.
- Technical output stays hidden under **Show technical details** on each page.
- The firewall page shows **advanced settings** only when you ask for them.
- **Quarantine** moves infected files to `/var/lib/m73mz/quarantine`. Delete them from there only when you are sure you do not need them.
- **Minecraft server**: **Install the server** downloads the latest stable Paper jar and a matching Java runtime if needed, and accepts the Minecraft EULA. The console output stays under **Show technical details**; type commands in the Command box and press Enter to send them to the running server.
- **Minecraft plugins** go into `<server folder>/plugins`. Leaving the search box empty lists popular plugins for that Minecraft version. Switching a plugin off renames its `.jar` to `.jar.disabled`; a plugin changed while the server is running is flagged "restart the server to apply", and the flag clears by itself once the server starts or stops again.
- **Moderation**: ban and mute actions go to the running server over RCON (`enable-rcon=true` and an `rcon.password` in `server.properties`), so the server has to be running. The ban list is read from `<server folder>/banned-players.json`; temporary bans and mutes are remembered by the app and lifted again when their time runs out (open the Moderation page while the server is running for that to happen). Mutes are also passed to the server's `mute` command, which only exists with a chat plugin such as EssentialsX or LiteBans; without one the mute is still listed and kept by the app. The action log (kick, ban, op, plugin changes, with time and operator) is kept in `~/.config/m73mz/moderation.json`.
- **Sharing links**: **Share on the internet** on the My website or Minecraft server page starts a Cloudflare Quick Tunnel, downloading `cloudflared` into `~/.local/share/m73mz/cloudflared` the first time (or using the one on `PATH`). The public `https://…trycloudflare.com` address works from any network, is copied to the clipboard as soon as it appears, and is shown on the page; **Stop sharing** closes the tunnel and the address stops working. The address is different every time, and Cloudflare gives no uptime promise for Quick Tunnels, so it is for friends and testing rather than a permanent site. The website is plain web traffic, so a link in any browser is enough. Minecraft needs a raw TCP connection, which Cloudflare's free tunnels only carry wrapped in a WebSocket, so a player's computer also runs the free helper — the exact line (`cloudflared access tcp --hostname <address> --url 127.0.0.1:<port>`, then joining `127.0.0.1:<port>`) is written to the log under **Show technical details** and can be sent together with the address.
- **Harden server** on the Minecraft server page writes safer values into `<server folder>/server.properties`, and only while the server is stopped: `online-mode=true`, `white-list=true` with `enforce-whitelist=true`, `spawn-protection=16`, `view-distance=8`, `max-players=10`, RCON switched off (`enable-rcon=false`), and a fresh long random `rcon.password` for whenever RCON is turned back on. It lists every change first and asks before touching anything, keeps the old file as `server.properties.bak-<date>`, leaves comments and other settings alone, and warns that the server must be restarted. Whitelisting on means only names in `whitelist.json` may join, so add your players from the Players page (or with `whitelist add <name>`) before they try.
- **Updates**: the card on the Home page compares the version of this copy (as `dpkg` installed it, or the version built into the app) with the newest release on the project's GitHub page and shows both numbers. A newer release shows its date and a **Download the new version** button that saves the release's `.deb` into `~/Downloads` and opens that folder, ready for the package installer. GitHub is asked at most once a day; the answer is kept in `~/.config/m73mz/update-check.json`, and **Check again** asks straight away.
- **Start m73mz with the computer**: the setting on the Home page adds `~/.config/autostart/m73mz.desktop` to open m73mz when you log in, or removes it again when you switch the setting off. Its two extra options put `--start-website` and `--start-server` into that entry, so the website or the Minecraft server is started as the app opens that way. The choice is kept in `~/.config/m73mz/autostart.json` and takes effect the next time you log in.
- **Storage**: the storage panel on the Home page and on the My website and Minecraft server pages shows how much room is left on the disk that holds the folder — the home folder on Home, the website folder on My website, the server folder on Minecraft server — and how much space that folder takes up. It is read when the page opens, and **Refresh** reads it again. When less than 2 GB remain, or less than a tenth of the disk, the panel turns amber and says so.
- **Backups**: **Back up now** on the Backups page (or **Back up my website and server** / **Back up the Minecraft world** on those two pages) packs the website folder and the Minecraft server folder into one dated file, `~/Backups/m73mz-backup-YYYY-MM-DD-HHMMSS.tar.gz`; inside it they are `website/` and `minecraft/`, with a `backup.json` saying which folders they came from. The page lists the files with their date and size, and only the five newest are kept — older ones are deleted after each new backup. **Put this backup back** asks first, then stops the Minecraft server if it is running and copies the backup's files over the two folders (files that are not in the backup are left alone); the server stays stopped. Every backup and restore is written to the action log with the time and the person who did it. A copy taken while the server is running can catch the world mid-write, so stop it first if the world matters.
- **Schedule**: tick what runs on its own (virus scan, security checkup, backup), choose every day or every week with a time of day, and press **Save these settings**. While the window is open the app checks the clock once a minute and runs the ticked jobs when their time comes; if the app was closed at that moment they run the first time it is open again. **Also run when the window is closed** writes a systemd user timer (`m73mz-schedule.timer` and `.service` in `~/.config/systemd/user`, running `m73mz --run-schedule`) for the same day and time, with `Persistent=true` so a missed time is caught up on the next login. Each job's last run is shown with its result in plain words, stored in `~/.config/m73mz/schedule.json`. The timer runs `m73mz --run-schedule`, which only acts when the time has come, prints what happened, and exits.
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
