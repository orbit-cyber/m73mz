# m73mz

A small desktop app for Debian that puts a few security tasks behind three tabs. It is **not an operating system** and not its own security engine: it is one Python/Tk window that drives the tools Debian already has, and shows you their output instead of making you type commands.

| Tab | What it drives | What you can do |
| --- | --- | --- |
| Firewall | `ufw` | Turn the firewall on/off, see its status and rules, change the default incoming policy, add or delete allow/deny/reject/limit rules by port |
| Antivirus | ClamAV (`freshclam`, `clamscan`) | Update virus signatures, scan a folder, optionally quarantine infected files |
| Antimalware | `rkhunter`, `chkrootkit` | Check for rootkits, backdoors and local exploits |
| Website | built-in Python HTTP server | Serve a folder of static website files on a port with Start/Stop and copy the address for this computer or other devices on the network |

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

- First antivirus use: click **Update signatures** before the first scan.
- **Quarantine** moves infected files to `/var/lib/m73mz/quarantine`. Delete them from there only when you are sure you do not need them.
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
