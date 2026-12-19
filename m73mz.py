#!/usr/bin/env python3
"""m73mz - an easy desktop panel for firewall, antivirus, antimalware and website sharing on Debian.

It does not ship its own security engine: it gives ufw, ClamAV, rkhunter and
chkrootkit big, plain buttons and shows their output under "Details", plus a
built-in static web server for serving a folder.
"""
import os
import queue
import threading
import webbrowser

try:
    import tkinter as tk
    import tkinter.font as tkfont
    from tkinter import filedialog, messagebox, ttk
except ImportError:
    raise SystemExit("m73mz needs Tk. Install it with: sudo apt install python3-tk")

import backend as be

FONT = ("DejaVu Sans", 12)
FONT_SMALL = ("DejaVu Sans", 10)
FONT_BOLD = ("DejaVu Sans", 12, "bold")
HEADING_FONT = ("DejaVu Sans", 22, "bold")
SECTION_FONT = ("DejaVu Sans", 15, "bold")
BIG_BUTTON_FONT = ("DejaVu Sans", 14, "bold")

BG = "#eef2f7"
CARD_BG = "#ffffff"
TEXT = "#1b2733"
MUTED = "#5b6b7b"
GREEN = "#1e7e34"
RED = "#b3261e"
BLUE = "#1f5fa8"

STATUS_COLORS = {
    "info": ("#e8edf3", "#425466"),
    "ok": ("#e6f4ea", GREEN),
    "warn": ("#fdf2e3", "#a05a00"),
    "bad": ("#fdecea", RED),
}


def make_styles(root):
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure(".", font=FONT, background=BG, foreground=TEXT)
    style.configure("TFrame", background=BG)
    style.configure("TLabel", background=BG, foreground=TEXT)
    style.configure("Muted.TLabel", background=BG, foreground=MUTED, font=FONT_SMALL)
    style.configure("Card.TFrame", background=CARD_BG, bordercolor="#d5dde6",
                    relief="solid", borderwidth=1)
    style.configure("CardInner.TFrame", background=CARD_BG)
    style.configure("Card.TLabel", background=CARD_BG, foreground=TEXT)
    style.configure("CardMuted.TLabel", background=CARD_BG, foreground=MUTED)
    style.configure("CardTitle.TLabel", background=CARD_BG, foreground=TEXT, font=SECTION_FONT)
    style.configure("TButton", font=FONT, padding=(14, 8))
    style.configure("Big.TButton", font=BIG_BUTTON_FONT, padding=(20, 12))
    style.configure("Primary.TButton", font=BIG_BUTTON_FONT, padding=(20, 12),
                    background=BLUE, foreground="white")
    style.map("Primary.TButton",
              background=[("active", "#174a82"), ("disabled", "#9bb4cf")],
              foreground=[("disabled", "#f2f5f8")])
    style.configure("Nav.TButton", font=FONT, padding=(16, 14), anchor="w",
                    relief="flat", background=BG)
    style.map("Nav.TButton", background=[("active", "#dbe6f3")])
    style.configure("NavActive.TButton", font=FONT_BOLD, padding=(16, 14), anchor="w",
                    relief="flat", background="#d0e0f5")
    style.configure("Treeview", font=FONT_SMALL, rowheight=26, background=CARD_BG,
                    fieldbackground=CARD_BG, foreground=TEXT)
    style.configure("Treeview.Heading", font=("DejaVu Sans", 10, "bold"), background="#dde5ee")


class LogView(ttk.Frame):
    """Scrollable output box for command output."""

    def __init__(self, master):
        super().__init__(master)
        self.text = tk.Text(
            self, wrap="word", state="disabled", relief="flat", padx=8, pady=6,
            bg="#12161b", fg="#dbe2e8", insertbackground="#dbe2e8",
            font=tkfont.nametofont("TkFixedFont"), height=14,
        )
        scroll = ttk.Scrollbar(self, orient="vertical", command=self.text.yview)
        self.text.configure(yscrollcommand=scroll.set)
        self.text.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)

    def append(self, line):
        self.text.configure(state="normal")
        self.text.insert("end", line + "\n")
        self.text.see("end")
        self.text.configure(state="disabled")

    def clear(self):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.configure(state="disabled")


class Job:
    """Runs work(emit) on a worker thread and streams its output into a LogView."""

    def __init__(self, widget, log, buttons, work, on_finish=None, on_error=None):
        self.widget = widget
        self.log = log
        self.buttons = list(buttons)
        self.work = work
        self.on_finish = on_finish
        self.on_error = on_error
        self.result = None
        self.error = None
        self._q = queue.Queue()
        self._done = False

    def start(self):
        for button in self.buttons:
            button.state(["disabled"])
        threading.Thread(target=self._run, daemon=True).start()
        self.widget.after(100, self._pump)

    def _emit(self, line):
        self._q.put(str(line))

    def _run(self):
        try:
            self.result = self.work(self._emit)
        except Exception as exc:  # shown in the log, not as a traceback
            self.error = exc
            self._emit(f"Error: {exc}")
        finally:
            self._done = True

    def _pump(self):
        try:
            while True:
                self.log.append(self._q.get_nowait())
        except queue.Empty:
            pass
        if self._done and self._q.empty():
            for button in self.buttons:
                button.state(["!disabled"])
            if self.error is not None and self.on_error is not None:
                self.on_error(self.error)
            elif self.on_finish is not None:
                self.on_finish(self.result)
            return
        self.widget.after(100, self._pump)


class BasePage(ttk.Frame):
    """A page with a heading, a status box, and command output hidden under Details."""

    def __init__(self, master, app, title, subtitle):
        super().__init__(master, padding=(28, 24))
        self.app = app
        self.columnconfigure(0, weight=1)
        self.rowconfigure(5, weight=1)

        ttk.Label(self, text=title, font=HEADING_FONT).grid(row=0, column=0, sticky="w")
        ttk.Label(self, text=subtitle, style="Muted.TLabel", wraplength=560,
                  justify="left").grid(row=1, column=0, sticky="w", pady=(6, 16))

        self.body = ttk.Frame(self)
        self.body.grid(row=2, column=0, sticky="ew")
        self.body.columnconfigure(0, weight=1)

        self.status_var = tk.StringVar(value="")
        self.status_label = tk.Label(self, textvariable=self.status_var, font=FONT_BOLD,
                                     anchor="w", justify="left", wraplength=600,
                                     padx=16, pady=12, bg="#e8edf3", fg=TEXT)
        self.status_label.grid(row=3, column=0, sticky="ew", pady=(16, 10))
        self.status_label.grid_remove()

        self.details_btn = ttk.Button(self, text="Show details", command=self.toggle_details)
        self.details_btn.grid(row=4, column=0, sticky="w")

        self.log_frame = ttk.Frame(self)
        self.log_frame.columnconfigure(0, weight=1)
        self.log_frame.rowconfigure(0, weight=1)
        self.log = LogView(self.log_frame)
        self.log.grid(row=0, column=0, sticky="nsew")
        self._details_shown = False

    def set_status(self, text, kind="info"):
        bg, fg = STATUS_COLORS.get(kind, STATUS_COLORS["info"])
        self.status_label.configure(bg=bg, fg=fg)
        self.status_var.set(text)
        self.status_label.grid()

    def toggle_details(self):
        self.show_details(not self._details_shown)

    def show_details(self, show):
        if show:
            self.log_frame.grid(row=5, column=0, sticky="nsew", pady=(8, 0))
            self.details_btn.configure(text="Hide details")
        else:
            self.log_frame.grid_remove()
            self.details_btn.configure(text="Show details")
        self._details_shown = bool(show)

    def run_job(self, work, buttons, busy_text, on_finish=None, on_error=None):
        self.log.clear()
        self.set_status(busy_text, "info")
        all_buttons = list(buttons) + [self.details_btn]

        def error(exc):
            self.show_details(True)
            if on_error is not None:
                on_error(exc)
            else:
                self.set_status("Something went wrong. Look at the details below, or ask for help.", "bad")

        Job(self, self.log, all_buttons, work, on_finish=on_finish, on_error=error).start()


class HomePage(ttk.Frame):
    """Friendly dashboard with a big status banner and four big cards."""

    def __init__(self, master, app):
        super().__init__(master, padding=(28, 24))
        self.app = app
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)

        ttk.Label(self, text="Your computer", font=HEADING_FONT).grid(row=0, column=0, sticky="w")
        ttk.Label(self, text="Simple buttons to keep this computer safe.",
                  style="Muted.TLabel").grid(row=1, column=0, sticky="w", pady=(6, 16))

        self.banner = tk.Label(self, text="", font=("DejaVu Sans", 16, "bold"), anchor="w",
                               justify="left", padx=22, pady=18, wraplength=560,
                               bg="#e8edf3", fg=TEXT)
        self.banner.grid(row=2, column=0, sticky="ew")

        tiles = ttk.Frame(self)
        tiles.grid(row=3, column=0, sticky="nsew", pady=(20, 0))
        tiles.columnconfigure(0, weight=1, uniform="tile")
        tiles.columnconfigure(1, weight=1, uniform="tile")
        tiles.rowconfigure(0, weight=1)
        tiles.rowconfigure(1, weight=1)

        self.firewall_badge = self._card(
            tiles, 0, 0, "Firewall",
            "Stops strangers on the internet from getting into your computer.",
            "Open firewall", "firewall")
        self.virus_badge = self._card(
            tiles, 0, 1, "Virus scan",
            "Looks through your files for viruses and moves harmful ones somewhere safe.",
            "Open virus scan", "antivirus")
        self.spyware_badge = self._card(
            tiles, 1, 0, "Spyware check",
            "Looks for secret programs that watch what you do.",
            "Open spyware check", "antimalware")
        self.website_badge = self._card(
            tiles, 1, 1, "My website",
            "Shows a folder of web pages to phones and computers at home.",
            "Open my website", "website")

    def _card(self, parent, row, col, title, description, button_text, page_key):
        card = ttk.Frame(parent, style="Card.TFrame", padding=20)
        card.grid(row=row, column=col, sticky="nsew",
                  padx=(0 if col == 0 else 8, 0), pady=(0, 12))
        card.columnconfigure(0, weight=1)
        ttk.Label(card, text=title, style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")
        badge = tk.Label(card, text="", font=("DejaVu Sans", 10, "bold"), padx=10, pady=4)
        badge.grid(row=0, column=1, sticky="e")
        ttk.Label(card, text=description, style="CardMuted.TLabel", wraplength=250,
                  justify="left").grid(row=1, column=0, columnspan=2, sticky="w", pady=(10, 16))
        card.rowconfigure(2, weight=1)
        ttk.Button(card, text=button_text, style="Big.TButton",
                   command=lambda k=page_key: self.app.show_page(k)).grid(
            row=2, column=0, columnspan=2, sticky="sw")
        return badge

    def _set_badge(self, badge, text, kind):
        bg, fg = STATUS_COLORS.get(kind, STATUS_COLORS["info"])
        badge.configure(text=text, bg=bg, fg=fg)

    def refresh(self):
        fw = be.firewall_enabled()
        if fw is True:
            self.banner.configure(text="Your firewall is ON. Your computer is protected.",
                                  bg="#e6f4ea", fg=GREEN)
            self._set_badge(self.firewall_badge, "On", "ok")
        elif fw is False:
            self.banner.configure(
                text="Your firewall is OFF. Open “Firewall” and press “Turn firewall on”.",
                bg="#fdecea", fg=RED)
            self._set_badge(self.firewall_badge, "Off", "bad")
        else:
            self.banner.configure(text="Welcome! Choose a button below to get started.",
                                  bg="#e8edf3", fg=TEXT)
            self._set_badge(self.firewall_badge, "Unknown", "info")

        virus = self.app.findings.get("virus")
        if virus == "clean":
            self._set_badge(self.virus_badge, "No viruses", "ok")
        elif virus == "found":
            self._set_badge(self.virus_badge, "Viruses found", "bad")
        else:
            self._set_badge(self.virus_badge, "Not checked", "info")

        spy = self.app.findings.get("spyware")
        if spy == "clean":
            self._set_badge(self.spyware_badge, "All clear", "ok")
        elif spy == "warn":
            self._set_badge(self.spyware_badge, "Warnings", "warn")
        else:
            self._set_badge(self.spyware_badge, "Not checked", "info")

        if self.app.findings.get("website") == "on":
            self._set_badge(self.website_badge, "Running", "ok")
        else:
            self._set_badge(self.website_badge, "Stopped", "info")

    def on_show(self):
        self.refresh()


class FirewallPage(BasePage):
    POLICY_MAP = {"Nobody (recommended)": "deny", "Everyone": "allow", "Refuse and reply": "reject"}
    ACTION_MAP = {"Allow": "allow", "Block": "deny", "Block and reply": "reject",
                  "Allow slowly (limit)": "limit"}
    PROTO_MAP = {"Web and most programs (TCP)": "tcp", "Video and games (UDP)": "udp", "Both": "any"}

    def __init__(self, master, app):
        super().__init__(master, app, "Firewall",
                         "A firewall stops strangers on the internet from connecting to your "
                         "computer. Keep it on.")
        row = ttk.Frame(self.body)
        row.grid(row=0, column=0, sticky="w")
        self.on_btn = ttk.Button(row, text="Turn firewall on", style="Primary.TButton",
                                 command=self.turn_on)
        self.on_btn.grid(row=0, column=0)
        self.off_btn = ttk.Button(row, text="Turn firewall off", style="Big.TButton",
                                  command=self.turn_off)
        self.off_btn.grid(row=0, column=1, padx=(12, 0))
        self.badge = tk.Label(row, text="", font=FONT_BOLD, padx=14, pady=8)
        self.badge.grid(row=0, column=2, padx=(18, 0))

        self._adv_shown = False
        self.adv_btn = ttk.Button(self.body, text="Show advanced firewall settings (for experts)",
                                  command=self.toggle_advanced)
        self.adv_btn.grid(row=1, column=0, sticky="w", pady=(18, 0))

        self.adv_frame = ttk.Frame(self.body, style="Card.TFrame", padding=16)
        adv = self.adv_frame
        ttk.Label(adv, text="Who can connect from the internet?",
                  style="Card.TLabel").grid(row=0, column=0, sticky="w")
        self.policy = tk.StringVar(value="Nobody (recommended)")
        ttk.Combobox(adv, textvariable=self.policy, state="readonly", width=22,
                     values=("Nobody (recommended)", "Everyone", "Refuse and reply")).grid(
            row=0, column=1, sticky="w", padx=(10, 10))
        self.apply_btn = ttk.Button(adv, text="Apply", command=self.apply_policy)
        self.apply_btn.grid(row=0, column=2)

        ttk.Label(adv, text="Open or block a port", font=FONT_BOLD,
                  style="Card.TLabel").grid(row=1, column=0, columnspan=3, sticky="w", pady=(16, 6))
        ttk.Label(adv, text="Port number:", style="Card.TLabel").grid(row=2, column=0, sticky="w")
        self.port = tk.StringVar(value="22")
        ttk.Entry(adv, textvariable=self.port, width=10).grid(row=2, column=1, sticky="w",
                                                               padx=(10, 10))
        self.proto = tk.StringVar(value="Web and most programs (TCP)")
        ttk.Combobox(adv, textvariable=self.proto, state="readonly", width=26,
                     values=("Web and most programs (TCP)", "Video and games (UDP)", "Both")).grid(
            row=2, column=2, sticky="w")

        ttk.Label(adv, text="What to do:", style="Card.TLabel").grid(row=3, column=0,
                                                                      sticky="w", pady=(8, 0))
        self.action = tk.StringVar(value="Allow")
        ttk.Combobox(adv, textvariable=self.action, state="readonly", width=22,
                     values=("Allow", "Block", "Block and reply", "Allow slowly (limit)")).grid(
            row=3, column=1, sticky="w", padx=(10, 10), pady=(8, 0))
        btns = ttk.Frame(adv, style="CardInner.TFrame")
        btns.grid(row=4, column=0, columnspan=3, sticky="w", pady=(12, 0))
        self.add_btn = ttk.Button(btns, text="Add rule", command=self.add_rule)
        self.add_btn.grid(row=0, column=0)
        self.delete_btn = ttk.Button(btns, text="Remove rule", command=self.delete_rule)
        self.delete_btn.grid(row=0, column=1, padx=(8, 0))

    def _action_buttons(self):
        return [self.on_btn, self.off_btn, self.apply_btn, self.add_btn, self.delete_btn]

    def refresh(self):
        state = be.firewall_enabled()
        if state is True:
            self.badge.configure(text="Firewall is ON", bg="#e6f4ea", fg=GREEN)
            self.on_btn.state(["disabled"])
            self.off_btn.state(["!disabled"])
            self.set_status("Your firewall is on. Your computer is protected.", "ok")
        elif state is False:
            self.badge.configure(text="Firewall is OFF", bg="#fdecea", fg=RED)
            self.on_btn.state(["!disabled"])
            self.off_btn.state(["disabled"])
            self.set_status("Your firewall is off. Press “Turn firewall on” to protect this computer.",
                            "bad")
        else:
            self.badge.configure(text="Status unknown", bg="#e8edf3", fg="#425466")
            self.on_btn.state(["!disabled"])
            self.off_btn.state(["!disabled"])
            self.set_status("Press “Turn firewall on” to protect this computer.", "info")

    def on_show(self):
        self.refresh()

    def turn_on(self):
        self.run_job(lambda emit: be.firewall_set(True, emit), self._action_buttons(),
                     "Turning the firewall on… Please enter your password if asked.",
                     on_finish=lambda code: self._after_set(code, True))

    def turn_off(self):
        if not messagebox.askyesno(
                "Turn off the firewall?",
                "If you turn the firewall off, strangers on the internet may be able to get "
                "into your computer.\n\nAre you sure?"):
            return
        self.run_job(lambda emit: be.firewall_set(False, emit), self._action_buttons(),
                     "Turning the firewall off… Please enter your password if asked.",
                     on_finish=lambda code: self._after_set(code, False))

    def _after_set(self, code, want_on):
        self.refresh()
        if code == 0:
            if want_on:
                self.set_status("Firewall is now ON. Your computer is protected.", "ok")
            else:
                self.set_status(
                    "Firewall is now OFF. Remember to turn it back on when you are done.", "bad")
        else:
            self.set_status("The firewall could not be changed. See details below.", "bad")
            self.show_details(True)

    def toggle_advanced(self):
        if self._adv_shown:
            self.adv_frame.grid_remove()
            self.adv_btn.configure(text="Show advanced firewall settings (for experts)")
        else:
            self.adv_frame.grid(row=2, column=0, sticky="ew", pady=(10, 0))
            self.adv_btn.configure(text="Hide advanced firewall settings")
        self._adv_shown = not self._adv_shown

    def apply_policy(self):
        policy = self.POLICY_MAP.get(self.policy.get(), "deny")
        self.run_job(lambda emit: be.firewall_default_incoming(policy, emit),
                     self._action_buttons(),
                     "Saving the setting… Please enter your password if asked.",
                     on_finish=lambda code: self._adv_done(code, "The setting was saved."))

    def add_rule(self):
        action = self.ACTION_MAP.get(self.action.get(), "allow")
        proto = self.PROTO_MAP.get(self.proto.get(), "tcp")
        port = self.port.get()
        self.run_job(lambda emit: be.firewall_add_rule(action, port, proto, emit),
                     self._action_buttons(),
                     "Adding the rule… Please enter your password if asked.",
                     on_finish=lambda code: self._adv_done(code, "The rule was added."))

    def delete_rule(self):
        action = self.ACTION_MAP.get(self.action.get(), "allow")
        proto = self.PROTO_MAP.get(self.proto.get(), "tcp")
        port = self.port.get()
        self.run_job(lambda emit: be.firewall_delete_rule(action, port, proto, emit),
                     self._action_buttons(),
                     "Removing the rule… Please enter your password if asked.",
                     on_finish=lambda code: self._adv_done(code, "The rule was removed."))

    def _adv_done(self, code, message):
        self.refresh()
        if code == 0:
            self.set_status(message, "ok")
        else:
            self.set_status("That change could not be made. See details below.", "bad")
            self.show_details(True)


class AntivirusPage(BasePage):
    def __init__(self, master, app):
        super().__init__(master, app, "Virus scan",
                         "Looks through your files for viruses. It can take a few minutes. "
                         "Please enter your password if a window asks for it.")
        row = ttk.Frame(self.body)
        row.grid(row=0, column=0, sticky="w")
        self.scan_btn = ttk.Button(row, text="Check my files for viruses", style="Primary.TButton",
                                   command=self.scan_home)
        self.scan_btn.grid(row=0, column=0)
        self.folder_btn = ttk.Button(row, text="Scan a different folder…", style="Big.TButton",
                                     command=self.choose_and_scan)
        self.folder_btn.grid(row=0, column=1, padx=(12, 0))
        self.update_btn = ttk.Button(row, text="Update virus list", style="Big.TButton",
                                     command=self.update)
        self.update_btn.grid(row=0, column=2, padx=(12, 0))

        self.quarantine = tk.BooleanVar(value=True)
        ttk.Checkbutton(self.body,
                        text="Move harmful files to a safe place (recommended)",
                        variable=self.quarantine).grid(row=1, column=0, sticky="w", pady=(16, 0))
        self.buttons = [self.scan_btn, self.folder_btn, self.update_btn]

        version = be.clamav_version() if be.has_tool("clamscan") else None
        info = f"Virus protection: {version}" if version else (
            "Virus protection is not installed. Ask for help installing ClamAV.")
        ttk.Label(self.body, text=info, style="Muted.TLabel").grid(
            row=2, column=0, sticky="w", pady=(12, 0))
        self.set_status("Press “Check my files for viruses” to start.", "info")

    def scan_home(self):
        self._start_scan(os.path.expanduser("~"))

    def choose_and_scan(self):
        chosen = filedialog.askdirectory(initialdir=os.path.expanduser("~"),
                                         title="Choose a folder to scan")
        if chosen:
            self._start_scan(chosen)

    def _start_scan(self, folder):
        if not os.path.isdir(folder):
            self.set_status("That folder does not exist. Please choose another one.", "bad")
            return
        quarantine = self.quarantine.get()
        self.run_job(lambda emit: be.scan([folder], emit, quarantine=quarantine),
                     self.buttons,
                     f"Scanning {folder} for viruses… Please wait.",
                     on_finish=lambda code: self._scan_done(code, quarantine))

    def _scan_done(self, code, quarantine):
        if code == 0:
            self.app.findings["virus"] = "clean"
            self.set_status("All done — no viruses were found. Your files are clean.", "ok")
        elif code == 1:
            self.app.findings["virus"] = "found"
            if quarantine:
                self.set_status(
                    "Viruses were found! They have been moved to a safe place. See details below.",
                    "warn")
            else:
                self.set_status("Viruses were found! See details below and ask for help.", "bad")
            self.show_details(True)
        else:
            self.app.findings["virus"] = None
            self.set_status("The scan could not finish. See details below.", "bad")
            self.show_details(True)

    def update(self):
        self.run_job(be.update_signatures, self.buttons,
                     "Updating the virus list… Please enter your password if asked.",
                     on_finish=self._update_done)

    def _update_done(self, code):
        if code == 0:
            self.set_status("The virus list is up to date.", "ok")
        else:
            self.set_status("The virus list could not be updated. See details below.", "bad")
            self.show_details(True)


class AntimalwarePage(BasePage):
    def __init__(self, master, app):
        super().__init__(master, app, "Spyware check",
                         "Spyware is secret software that watches what you do. "
                         "These checks look for it and can take a few minutes.")
        row = ttk.Frame(self.body)
        row.grid(row=0, column=0, sticky="w")
        self.quick_btn = ttk.Button(
            row, text="Check for spyware", style="Primary.TButton",
            command=lambda: self._start(be.chkrootkit_check, "Checking for spyware… Please wait."))
        self.quick_btn.grid(row=0, column=0)
        self.deep_btn = ttk.Button(
            row, text="Deep check (takes longer)", style="Big.TButton",
            command=lambda: self._start(be.rkhunter_check, "Doing a deep check… Please wait."))
        self.deep_btn.grid(row=0, column=1, padx=(12, 0))
        self.buttons = [self.quick_btn, self.deep_btn]
        self.set_status("Press “Check for spyware” to start.", "info")

    def _start(self, work, busy_text):
        self.run_job(work, self.buttons, busy_text, on_finish=self._done)

    def _done(self, code):
        if code == 0:
            self.app.findings["spyware"] = "clean"
            self.set_status("All done — nothing suspicious was found.", "ok")
        else:
            self.app.findings["spyware"] = "warn"
            self.set_status(
                "The check finished with some warnings. See details below, or ask for help.",
                "warn")
            self.show_details(True)


class WebsitePage(BasePage):
    def __init__(self, master, app):
        super().__init__(master, app, "My website",
                         "Shows a folder of web pages to other phones and computers "
                         "on your home network.")
        self.server = be.WebsiteServer()
        self._lines = queue.Queue()
        self._network_url = ""

        row1 = ttk.Frame(self.body)
        row1.grid(row=0, column=0, sticky="ew")
        ttk.Label(row1, text="Folder with my web pages:").grid(row=0, column=0)
        self.folder_var = tk.StringVar(value=be.default_site_folder())
        self.folder_entry = ttk.Entry(row1, textvariable=self.folder_var)
        self.folder_entry.grid(row=0, column=1, sticky="ew", padx=(10, 10))
        self.browse_btn = ttk.Button(row1, text="Choose…", command=self.browse)
        self.browse_btn.grid(row=0, column=2)
        row1.columnconfigure(1, weight=1)

        row2 = ttk.Frame(self.body)
        row2.grid(row=1, column=0, sticky="w", pady=(14, 0))
        self.start_btn = ttk.Button(row2, text="Start showing my website", style="Primary.TButton",
                                    command=self.start)
        self.start_btn.grid(row=0, column=0)
        self.stop_btn = ttk.Button(row2, text="Stop", style="Big.TButton",
                                   command=self.stop, state="disabled")
        self.stop_btn.grid(row=0, column=1, padx=(12, 0))
        self.open_btn = ttk.Button(row2, text="Open in my browser",
                                   command=self.open_browser, state="disabled")
        self.open_btn.grid(row=0, column=2, padx=(12, 0))
        self.copy_btn = ttk.Button(row2, text="Copy address for other devices",
                                   command=self.copy_address, state="disabled")
        self.copy_btn.grid(row=0, column=3, padx=(12, 0))

        row3 = ttk.Frame(self.body)
        row3.grid(row=2, column=0, sticky="w", pady=(8, 0))
        ttk.Label(row3, text="Port number (leave as 8000):").grid(row=0, column=0)
        self.port_var = tk.StringVar(value="8000")
        self.port_entry = ttk.Entry(row3, textvariable=self.port_var, width=8)
        self.port_entry.grid(row=0, column=1, padx=(10, 0))

        self.address_var = tk.StringVar(value="")
        self.address_label = tk.Label(
            self.body, textvariable=self.address_var, font=("DejaVu Sans", 13, "bold"),
            bg="#ffffff", fg=TEXT, anchor="w", justify="left", padx=18, pady=14,
            wraplength=580)
        self.address_label.grid(row=3, column=0, sticky="ew", pady=(16, 0))
        self.address_label.grid_remove()

        self.set_status("Your website is stopped.", "info")
        self.after(150, self._drain)

    def browse(self):
        current = os.path.expanduser(self.folder_var.get().strip() or "~")
        initial = current if os.path.isdir(current) else os.path.expanduser("~")
        chosen = filedialog.askdirectory(initialdir=initial, title="Choose a folder with web pages")
        if chosen:
            self.folder_var.set(chosen)

    def start(self):
        if self.server.running:
            return
        self.log.clear()
        folder = self.folder_var.get().strip() or "~"
        try:
            port = int(self.port_var.get().strip())
        except ValueError:
            self.set_status("Please type a port number such as 8000.", "bad")
            return
        try:
            folder = self.server.start(folder, port, self._lines.put)
        except Exception as exc:
            self.set_status(f"The website could not be started: {exc}", "bad")
            return
        self._set_running(True)
        local = f"http://localhost:{port}/"
        self._network_url = f"http://{be.lan_address()}:{port}/"
        self.address_var.set(f"On this computer, open:\n{local}\n\n"
                             f"On other devices at home, open:\n{self._network_url}")
        self.address_label.grid()
        self.set_status(f"Your website is running! Showing the folder {folder}", "ok")
        self.log.append(f"Serving {folder} on port {port}")
        self.log.append(f"Local address: {local}")
        self.log.append(f"Network address: {self._network_url}")
        self.app.findings["website"] = "on"

    def stop(self):
        self.server.stop()
        self._set_running(False)
        self.address_label.grid_remove()
        self._network_url = ""
        self.set_status("Your website is stopped.", "info")
        self.log.append("Website stopped.")
        self.app.findings["website"] = "off"

    def open_browser(self):
        if not self.server.running:
            self.set_status("Start the website first.", "bad")
            return
        webbrowser.open(f"http://localhost:{self.port_var.get().strip()}/")

    def copy_address(self):
        if not self._network_url:
            return
        self.clipboard_clear()
        self.clipboard_append(self._network_url)
        self.set_status("Address copied. You can now paste it into a message.", "ok")

    def close(self):
        if self.server.running:
            self.server.stop()

    def _set_running(self, running):
        self.start_btn.state(["disabled"] if running else ["!disabled"])
        self.stop_btn.state(["!disabled"] if running else ["disabled"])
        self.open_btn.state(["!disabled"] if running else ["disabled"])
        self.copy_btn.state(["!disabled"] if running else ["disabled"])
        self.folder_entry.state(["disabled"] if running else ["!disabled"])
        self.port_entry.state(["disabled"] if running else ["!disabled"])
        self.browse_btn.state(["disabled"] if running else ["!disabled"])

    def _drain(self):
        try:
            while True:
                self.log.append(self._lines.get_nowait())
        except queue.Empty:
            pass
        self.after(150, self._drain)


class MinecraftPage(BasePage):
    """Plugin management for the Minecraft server: browse Modrinth, install, switch and remove jars."""

    def __init__(self, master, app):
        super().__init__(master, app, "Minecraft plugins",
                         "Find plugins for your Minecraft server, add them with one click, "
                         "and switch them on or off.")
        self._browser_files = []  # the Modrinth search results shown in the list
        self._installed_rows = []
        self._changed = set()  # plugin filenames changed here that need a server restart

        row1 = ttk.Frame(self.body)
        row1.grid(row=0, column=0, sticky="ew")
        ttk.Label(row1, text="Server folder:").grid(row=0, column=0)
        self.folder_var = tk.StringVar(value=be.default_minecraft_folder())
        self.folder_entry = ttk.Entry(row1, textvariable=self.folder_var)
        self.folder_entry.grid(row=0, column=1, sticky="ew", padx=(10, 10))
        self.browse_btn = ttk.Button(row1, text="Choose…", command=self.browse)
        self.browse_btn.grid(row=0, column=2)
        row1.columnconfigure(1, weight=1)

        row2 = ttk.Frame(self.body)
        row2.grid(row=1, column=0, sticky="w", pady=(12, 0))
        ttk.Label(row2, text="Minecraft version:").grid(row=0, column=0)
        self.version_var = tk.StringVar(value=be.detect_minecraft_version(self.folder_var.get()) or "")
        self.version_entry = ttk.Entry(row2, textvariable=self.version_var, width=10)
        self.version_entry.grid(row=0, column=1, padx=(10, 16))
        self.find_btn = ttk.Button(row2, text="Find version", command=self.find_version)
        self.find_btn.grid(row=0, column=2)

        ttk.Label(self.body, text="Find a plugin", font=SECTION_FONT).grid(
            row=2, column=0, sticky="w", pady=(14, 4))
        row3 = ttk.Frame(self.body)
        row3.grid(row=3, column=0, sticky="ew")
        ttk.Label(row3, text="Search:").grid(row=0, column=0)
        self.query_var = tk.StringVar(value="")
        self.query_entry = ttk.Entry(row3, textvariable=self.query_var)
        self.query_entry.grid(row=0, column=1, sticky="ew", padx=(10, 10))
        self.query_entry.bind("<Return>", lambda _event: self.search())
        self.search_btn = ttk.Button(row3, text="Search", command=self.search)
        self.search_btn.grid(row=0, column=2)
        row3.columnconfigure(1, weight=1)

        self.results = tk.Listbox(self.body, height=4, font=FONT_SMALL, activestyle="none",
                                  exportselection=False)
        self.results.grid(row=4, column=0, sticky="nsew", pady=(6, 0))
        self.results.bind("<<ListboxSelect>>", lambda _event: self._show_selected_plugin())
        self.body.rowconfigure(4, weight=1)

        self.detail_var = tk.StringVar(value="Search for a plugin, then choose one from the list.")
        ttk.Label(self.body, textvariable=self.detail_var, wraplength=680,
                  justify="left").grid(row=5, column=0, sticky="w", pady=(6, 0))
        self.install_btn = ttk.Button(self.body, text="Install selected plugin", style="Big.TButton",
                                      command=self.install_selected)
        self.install_btn.grid(row=6, column=0, sticky="w", pady=(8, 0))

        ttk.Label(self.body, text="Installed plugins", font=SECTION_FONT).grid(
            row=7, column=0, sticky="w", pady=(14, 4))
        self.installed = tk.Listbox(self.body, height=4, font=FONT_SMALL, activestyle="none",
                                    exportselection=False)
        self.installed.grid(row=8, column=0, sticky="nsew", pady=(0, 6))
        self.installed.bind("<<ListboxSelect>>", lambda _event: self._update_installed_buttons())
        self.body.rowconfigure(8, weight=1)

        row9 = ttk.Frame(self.body)
        row9.grid(row=9, column=0, sticky="w")
        self.enable_btn = ttk.Button(row9, text="Switch on", command=lambda: self.set_selected(True),
                                     state="disabled")
        self.enable_btn.grid(row=0, column=0)
        self.disable_btn = ttk.Button(row9, text="Switch off",
                                      command=lambda: self.set_selected(False), state="disabled")
        self.disable_btn.grid(row=0, column=1, padx=(8, 0))
        self.remove_btn = ttk.Button(row9, text="Remove", command=self.remove_selected,
                                     state="disabled")
        self.remove_btn.grid(row=0, column=2, padx=(8, 0))
        self.refresh_btn = ttk.Button(row9, text="Refresh list", command=self.refresh_installed)
        self.refresh_btn.grid(row=0, column=3, padx=(8, 0))
        self._job_running = False

        self.set_status("Search for a plugin above, or look at the plugins already in your "
                        "server.", "info")
        self.refresh_installed()

    def on_show(self):
        self.refresh_installed()

    def _job_buttons(self):
        buttons = [self.find_btn, self.search_btn, self.install_btn, self.refresh_btn]
        buttons += [b for b in (self.enable_btn, self.disable_btn, self.remove_btn)
                    if not b.instate(["disabled"])]
        return buttons

    def _start_network_job(self, work, busy_text, on_finish, on_error):
        self._job_running = True

        def finish(result):
            self._job_running = False
            on_finish(result)

        def failed(exc):
            self._job_running = False
            on_error(exc)

        self.run_job(work, self._job_buttons(), busy_text, on_finish=finish, on_error=failed)

    def _server_folder(self):
        return os.path.expanduser(self.folder_var.get().strip() or "~")

    def _version(self):
        return self.version_var.get().strip()

    def browse(self):
        initial = self._server_folder()
        if not os.path.isdir(initial):
            initial = os.path.expanduser("~")
        chosen = filedialog.askdirectory(initialdir=initial, title="Choose your Minecraft server folder")
        if chosen:
            self.folder_var.set(chosen)
            self.find_version()

    def find_version(self):
        self.log.clear()
        version = be.detect_minecraft_version(self._server_folder())
        self.refresh_installed()
        if version:
            self.version_var.set(version)
            self.set_status(f"Found Minecraft {version} in that server folder.", "ok")
        else:
            self.set_status("Could not read the server version. Type it in the box yourself, "
                            "for example 1.21.1.", "warn")

    def search(self):
        version = self._version()
        if not version:
            self.set_status("Type the Minecraft version of your server first, for example 1.21.1.",
                            "warn")
            return
        query = self.query_var.get().strip()
        self._start_network_job(lambda emit: be.modrinth_search_plugins(query, version, emit),
                                "Searching for plugins… Please wait.",
                                self._search_done, self._search_failed)

    def _search_done(self, hits):
        if hits is None:
            return
        self._browser_files = hits or []
        self.results.delete(0, "end")
        for hit in self._browser_files:
            self.results.insert("end", f"{hit['title']}  —  {hit['downloads']:,} downloads")
        self._update_installed_buttons()
        if not self._browser_files:
            self.detail_var.set("No plugins were found for that search and Minecraft version.")
            self.set_status("No plugins were found. Try different words, or check the version.", "info")
            return
        self.detail_var.set("Choose a plugin from the list to read about it.")
        self.set_status(f"Found {len(self._browser_files)} plugin(s). Choose one and press "
                        "“Install selected plugin”.", "ok")

    def _search_failed(self, exc):
        self.set_status("The search did not work. Check your internet connection, then try again.",
                        "bad")
        self.detail_var.set(str(exc))
        self._update_installed_buttons()

    def _show_selected_plugin(self):
        selection = self.results.curselection()
        if not selection or selection[0] >= len(self._browser_files):
            return
        hit = self._browser_files[selection[0]]
        self.detail_var.set(f"{hit['title']}: {hit['description']}")

    def install_selected(self):
        selection = self.results.curselection()
        if not selection or selection[0] >= len(self._browser_files):
            self.set_status("Choose a plugin from the list first.", "warn")
            return
        version = self._version()
        if not version:
            self.set_status("Type the Minecraft version of your server first, for example 1.21.1.",
                            "warn")
            return
        hit = self._browser_files[selection[0]]
        folder = self._server_folder()
        self._start_network_job(
            lambda emit: be.install_modrinth_plugin(hit["id"], version, folder, emit),
            f"Installing {hit['title']}… Please wait.",
            lambda name: self._install_done(name, hit["title"]),
            self._install_failed)

    def _install_failed(self, exc):
        self._update_installed_buttons()
        self.set_status(f"The plugin could not be installed: {exc}", "bad")

    def _install_done(self, filename, title):
        if not filename:
            self._update_installed_buttons()
            return
        self._changed.add(filename)
        self.refresh_installed()
        self.set_status(f"{title} was installed. Restart the Minecraft server to use it.", "ok")

    def refresh_installed(self):
        self.installed.delete(0, "end")
        self._installed_rows = be.list_installed_plugins(self._server_folder())
        for item in self._installed_rows:
            mark = "on" if item["enabled"] else "off"
            line = f"[{mark}] {item['name']}"
            if item["filename"] in self._changed:
                line += "  — restart the server to apply"
            self.installed.insert("end", line)
        self._update_installed_buttons()

    def _selected_installed(self):
        selection = self.installed.curselection()
        if not selection or selection[0] >= len(self._installed_rows):
            return None
        return self._installed_rows[selection[0]]

    def _update_installed_buttons(self):
        item = self._selected_installed()
        busy = self._job_running or item is None
        self.enable_btn.state(["!disabled"] if not busy and not item["enabled"] else ["disabled"])
        self.disable_btn.state(["!disabled"] if not busy and item["enabled"] else ["disabled"])
        self.remove_btn.state(["!disabled"] if not busy else ["disabled"])

    def set_selected(self, enabled):
        item = self._selected_installed()
        if item is None:
            return
        try:
            new_name = be.set_plugin_enabled(self._server_folder(), item["filename"], enabled)
        except Exception as exc:
            self.set_status(f"Could not change {item['name']}: {exc}", "bad")
            return
        self._changed.discard(item["filename"])
        self._changed.add(new_name)
        self.refresh_installed()
        word = "switched on" if enabled else "switched off"
        self.set_status(f"{item['name']} was {word}. Restart the Minecraft server to apply it.", "ok")

    def remove_selected(self):
        item = self._selected_installed()
        if item is None:
            return
        if not messagebox.askyesno("Remove plugin?",
                                   f"Remove {item['name']} from the server?\n\n"
                                   "Its settings in the plugins folder stay unless you delete them."):
            return
        try:
            be.remove_plugin(self._server_folder(), item["filename"])
        except Exception as exc:
            self.set_status(f"Could not remove {item['name']}: {exc}", "bad")
            return
        self._changed.discard(item["filename"])
        self.refresh_installed()
        self.set_status(f"{item['name']} was removed. Restart the Minecraft server to apply it.",
                        "ok")


class PlayersPage(BasePage):
    """Who is on the Minecraft server and changing what players may do, over RCON."""

    ACTIONS = [
        ("whitelist_add", "Whitelist add", "was added to the whitelist"),
        ("whitelist_remove", "Whitelist remove", "was removed from the whitelist"),
        ("op", "Make operator", "is now an operator"),
        ("deop", "Remove operator", "is no longer an operator"),
        ("kick", "Kick", "was kicked"),
        ("ban", "Ban", "was banned"),
        ("unban", "Unban", "was unbanned"),
    ]

    def __init__(self, master, app):
        super().__init__(master, app, "Players",
                         "See who is on your Minecraft server, who is allowed to join, and "
                         "change a player. Changes go to the running server over RCON.")
        self._refreshing = False
        self._busy = False
        self._buttons = []

        row1 = ttk.Frame(self.body)
        row1.grid(row=0, column=0, sticky="ew")
        ttk.Label(row1, text="Server folder:").grid(row=0, column=0)
        self.folder_var = tk.StringVar(value=be.default_minecraft_folder())
        self.folder_entry = ttk.Entry(row1, textvariable=self.folder_var)
        self.folder_entry.grid(row=0, column=1, sticky="ew", padx=(10, 10))
        self.browse_btn = ttk.Button(row1, text="Choose…", command=self.browse)
        self.browse_btn.grid(row=0, column=2)
        row1.columnconfigure(1, weight=1)

        head = ttk.Frame(self.body)
        head.grid(row=1, column=0, sticky="w", pady=(16, 4))
        ttk.Label(head, text="On the server right now", font=SECTION_FONT).grid(row=0, column=0)
        self.refresh_btn = ttk.Button(head, text="Refresh", command=self.refresh)
        self.refresh_btn.grid(row=0, column=1, padx=(12, 0))

        self.online = ttk.Treeview(self.body, columns=("name", "gamemode", "ping"),
                                   show="headings", height=5, selectmode="browse")
        for column, heading in (("name", "Player"), ("gamemode", "Gamemode"), ("ping", "Ping")):
            self.online.heading(column, text=heading)
        self.online.column("name", width=240)
        self.online.column("gamemode", width=160)
        self.online.column("ping", width=120)
        self.online.grid(row=2, column=0, sticky="nsew")
        self.online.bind("<Double-1>", self._use_selected)

        self.online_var = tk.StringVar(value="Open this page to see who is online.")
        ttk.Label(self.body, textvariable=self.online_var, style="Muted.TLabel",
                  wraplength=700, justify="left").grid(row=3, column=0, sticky="w", pady=(4, 0))

        ttk.Label(self.body, text="Allowed players (from the server files)",
                  font=SECTION_FONT).grid(row=4, column=0, sticky="w", pady=(16, 2))
        self.whitelist_var = tk.StringVar(value="")
        self.ops_var = tk.StringVar(value="")
        ttk.Label(self.body, textvariable=self.whitelist_var, wraplength=700,
                  justify="left").grid(row=5, column=0, sticky="w")
        ttk.Label(self.body, textvariable=self.ops_var, wraplength=700,
                  justify="left").grid(row=6, column=0, sticky="w", pady=(2, 0))

        ttk.Label(self.body, text="Change a player", font=SECTION_FONT).grid(
            row=7, column=0, sticky="w", pady=(16, 4))
        row8 = ttk.Frame(self.body)
        row8.grid(row=8, column=0, sticky="w")
        ttk.Label(row8, text="Player name:").grid(row=0, column=0)
        self.name_var = tk.StringVar(value="")
        ttk.Entry(row8, textvariable=self.name_var, width=20).grid(row=0, column=1, padx=(10, 0))
        ttk.Label(row8, text="(double-click someone online to fill this in)",
                  style="Muted.TLabel").grid(row=0, column=2, padx=(10, 0))

        row9 = ttk.Frame(self.body)
        row9.grid(row=9, column=0, sticky="w", pady=(10, 0))
        row10 = ttk.Frame(self.body)
        row10.grid(row=10, column=0, sticky="w", pady=(8, 0))
        for index, (action, label, _done) in enumerate(self.ACTIONS):
            target = row9 if index < 4 else row10
            column = index if index < 4 else index - 4
            button = ttk.Button(target, text=label,
                                command=lambda a=action: self.apply(a))
            button.grid(row=0, column=column, padx=(0 if column == 0 else 8, 0))
            self._buttons.append(button)

        self.set_status("Type a player name, or double-click someone in the list above.", "info")
        self._refresh_lists()
        self.after(2000, self._poll)

    def _action_buttons(self):
        return self._buttons + [self.refresh_btn]

    def _server_folder(self):
        return os.path.expanduser(self.folder_var.get().strip() or "~")

    def browse(self):
        initial = self._server_folder()
        if not os.path.isdir(initial):
            initial = os.path.expanduser("~")
        chosen = filedialog.askdirectory(initialdir=initial,
                                         title="Choose your Minecraft server folder")
        if chosen:
            self.folder_var.set(chosen)
            self.refresh()

    def on_show(self):
        self.refresh()

    def refresh(self):
        self._refresh_lists()
        self._refresh_online()

    def _poll(self):
        if self.winfo_ismapped() and not self._busy:
            self.refresh()
        self.after(5000, self._poll)

    def _refresh_lists(self):
        whitelist, operators = be.server_player_lists(self._server_folder())
        self.whitelist_var.set(
            "Whitelist: " + (", ".join(whitelist) if whitelist else "nobody is on the whitelist"))
        self.ops_var.set(
            "Operators: " + (", ".join(operators) if operators else "no operators"))

    def _refresh_online(self):
        if self._refreshing or self._busy:
            return
        self._refreshing = True
        folder = self._server_folder()

        def work(_emit):
            try:
                return be.online_players(folder)
            except be.RconError as exc:
                return exc

        def done(result):
            self._refreshing = False
            self.online.delete(*self.online.get_children())
            if isinstance(result, Exception):
                self.online_var.set(f"Could not ask the server who is online: {result}")
                return
            for player in result or []:
                self.online.insert("", "end",
                                    values=(player["name"], player["gamemode"], player["ping"]))
            if result:
                self.online_var.set(f"{len(result)} player(s) online right now.")
            else:
                self.online_var.set("Nobody is online right now.")

        Job(self, self.log, [], work, on_finish=done, on_error=self._online_failed).start()

    def _online_failed(self, exc):
        self._refreshing = False
        self.online_var.set(f"Could not ask the server who is online: {exc}")

    def _use_selected(self, _event):
        selection = self.online.selection()
        if not selection:
            return
        values = self.online.item(selection[0], "values")
        if values:
            self.name_var.set(values[0])

    def apply(self, action):
        try:
            name = be.check_player_name(self.name_var.get())
        except ValueError as exc:
            self.set_status(str(exc), "warn")
            return
        folder = self._server_folder()
        self._busy = True
        self.run_job(lambda emit: be.rcon_player_action(folder, action, name, emit),
                     self._action_buttons(),
                     "Telling the Minecraft server… Please wait.",
                     on_finish=lambda reply: self._action_done(action, name, reply),
                     on_error=lambda exc: self._action_failed(name, exc))

    def _action_done(self, action, name, reply):
        self._busy = False
        word = next(word for a, _label, word in self.ACTIONS if a == action)
        if be.reply_looks_like_error(reply):
            self.set_status(f"The server answered: {reply or '(no reply)'}", "warn")
        else:
            self.set_status(f"{name} {word}.", "ok")
        self.refresh()

    def _action_failed(self, name, exc):
        self._busy = False
        self.set_status(f"Could not change {name} over RCON: {exc}", "bad")


class MinecraftServerPage(BasePage):
    """Installs and runs the Paper Minecraft server and shows its console."""

    def __init__(self, master, app):
        super().__init__(master, app, "Minecraft server",
                         "Install and run a Paper Minecraft server. Friends on the same "
                         "network can join with the address shown below.")
        self.server = be.MinecraftServer()
        self._lines = queue.Queue()
        self._running_ui = False
        self._transitioning = False
        self._address = ""

        row1 = ttk.Frame(self.body)
        row1.grid(row=0, column=0, sticky="ew")
        ttk.Label(row1, text="Server folder:").grid(row=0, column=0)
        self.folder_var = tk.StringVar(value=be.default_minecraft_folder())
        self.folder_entry = ttk.Entry(row1, textvariable=self.folder_var)
        self.folder_entry.grid(row=0, column=1, sticky="ew", padx=(10, 10))
        self.browse_btn = ttk.Button(row1, text="Choose…", command=self.browse)
        self.browse_btn.grid(row=0, column=2)
        row1.columnconfigure(1, weight=1)

        row2 = ttk.Frame(self.body)
        row2.grid(row=1, column=0, sticky="w", pady=(12, 0))
        ttk.Label(row2, text="Minecraft version:").grid(row=0, column=0)
        self.version_var = tk.StringVar(
            value=be.detect_minecraft_version(self.folder_var.get()) or "")
        self.version_entry = ttk.Entry(row2, textvariable=self.version_var, width=10)
        self.version_entry.grid(row=0, column=1, padx=(10, 14))
        self.install_btn = ttk.Button(row2, text="Install the server", style="Big.TButton",
                                       command=self.install)
        self.install_btn.grid(row=0, column=2)
        ttk.Label(row2, text="(leave empty for the newest version)",
                  style="Muted.TLabel").grid(row=0, column=3, padx=(10, 0))

        row3 = ttk.Frame(self.body)
        row3.grid(row=2, column=0, sticky="w", pady=(12, 0))
        self.start_btn = ttk.Button(row3, text="Start the server", style="Primary.TButton",
                                     command=self.start)
        self.start_btn.grid(row=0, column=0)
        self.stop_btn = ttk.Button(row3, text="Stop the server", style="Big.TButton",
                                    command=self.stop, state="disabled")
        self.stop_btn.grid(row=0, column=1, padx=(10, 0))
        self.restart_btn = ttk.Button(row3, text="Restart the server", style="Big.TButton",
                                       command=self.restart, state="disabled")
        self.restart_btn.grid(row=0, column=2, padx=(10, 0))

        self._address_row = ttk.Frame(self.body)
        self._address_row.grid(row=3, column=0, sticky="ew", pady=(14, 0))
        self.address_var = tk.StringVar(value="")
        self.address_label = tk.Label(self._address_row, textvariable=self.address_var,
                                      font=FONT_BOLD, bg="#ffffff", fg=TEXT, anchor="w",
                                      justify="left", padx=14, pady=10)
        self.address_label.grid(row=0, column=0, sticky="ew")
        self.copy_btn = ttk.Button(self._address_row, text="Copy address",
                                    command=self.copy_address, state="disabled")
        self.copy_btn.grid(row=0, column=1, padx=(10, 0))
        self._address_row.columnconfigure(0, weight=1)
        self._address_row.grid_remove()

        row5 = ttk.Frame(self.body)
        row5.grid(row=4, column=0, sticky="ew", pady=(12, 0))
        ttk.Label(row5, text="Command:").grid(row=0, column=0)
        self.command_var = tk.StringVar(value="")
        self.command_entry = ttk.Entry(row5, textvariable=self.command_var, state="disabled")
        self.command_entry.grid(row=0, column=1, sticky="ew", padx=(10, 10))
        self.command_entry.bind("<Return>", lambda _event: self.send_command())
        self.send_btn = ttk.Button(row5, text="Send", command=self.send_command,
                                    state="disabled")
        self.send_btn.grid(row=0, column=2)
        row5.columnconfigure(1, weight=1)

        self.set_status("Press “Install the server” to download Paper and Java.", "info")
        self.after(150, self._drain)

    def _server_folder(self):
        return os.path.expanduser(self.folder_var.get().strip() or "~")

    def _version(self):
        return self.version_var.get().strip()

    def browse(self):
        initial = self._server_folder()
        if not os.path.isdir(initial):
            initial = os.path.expanduser("~")
        chosen = filedialog.askdirectory(initialdir=initial,
                                         title="Choose your Minecraft server folder")
        if chosen:
            self.folder_var.set(chosen)
            found = be.detect_minecraft_version(chosen)
            if found:
                self.version_var.set(found)

    def install(self):
        folder = self._server_folder()
        version = self._version()

        def work(emit):
            chosen = version
            if not chosen:
                emit("Looking up the newest Minecraft version Paper has…")
                chosen = be.paper_latest_version(emit)
            be.install_paper_server(folder, chosen, emit)
            return be.detect_minecraft_version(folder) or chosen

        self.run_job(work, [self.install_btn],
                     "Installing the Minecraft server… Please wait.",
                     on_finish=self._installed, on_error=self._install_failed)

    def _installed(self, version):
        if version:
            self.version_var.set(version)
        self.set_status("The Minecraft server is installed. Press “Start the server” when you "
                        "are ready.", "ok")

    def _install_failed(self, exc):
        self.set_status(f"The Minecraft server could not be installed: {exc}", "bad")

    def start(self):
        if self.server.running:
            return
        folder = self._server_folder()
        try:
            self.server.start(folder, self._version(), self._lines.put)
        except Exception as exc:
            self.set_status(f"The Minecraft server could not start: {exc}", "bad")
            return
        self._set_running(True)
        self._show_address(folder)
        self.set_status("The Minecraft server is starting. Friends can join in a few seconds.",
                        "ok")

    def stop(self):
        if not self.server.running:
            self._set_running(False)
            return
        self._transitioning = True
        self.set_status("Stopping the Minecraft server… Please wait.", "info")
        Job(self, self.log, [], self.server.stop, on_finish=self._stopped).start()

    def _stopped(self, _result):
        self._transitioning = False
        self._set_running(False)
        self.set_status("The Minecraft server is stopped. Press “Start the server” to run it "
                        "again.", "info")

    def restart(self):
        if not self.server.running:
            self.start()
            return
        folder = self._server_folder()
        version = self._version()
        self._transitioning = True
        self.set_status("Restarting the Minecraft server… Please wait.", "info")

        def work(emit):
            self.server.stop(emit)
            self.server.start(folder, version, self._lines.put)

        Job(self, self.log, [], work, on_finish=self._restarted,
            on_error=self._restart_failed).start()

    def _restarted(self, _result):
        self._transitioning = False
        running = self.server.running
        self._set_running(running)
        if running:
            self._show_address(self._server_folder())
            self.set_status("The Minecraft server was restarted and is running.", "ok")
        else:
            self.set_status("The Minecraft server stopped and could not start again.", "bad")

    def _restart_failed(self, exc):
        self._transitioning = False
        self._set_running(self.server.running)
        self.set_status(f"The Minecraft server could not restart: {exc}", "bad")

    def send_command(self):
        command = self.command_var.get().strip()
        if not command:
            return
        try:
            self.server.say(command)
        except Exception as exc:
            self.set_status(f"The command could not be sent: {exc}", "bad")
            return
        self.command_var.set("")
        self.log.append(f"> {command}")

    def _show_address(self, folder):
        self._address = be.server_address(folder)
        self.address_var.set(f"Join at:  {self._address}")
        self._address_row.grid()

    def copy_address(self):
        if not self._address:
            return
        self.clipboard_clear()
        self.clipboard_append(self._address)
        self.set_status("The address is copied. Paste it into a message to your friends.", "ok")

    def close(self):
        if self.server.running:
            self.server.stop()

    def _set_running(self, running):
        self._running_ui = running
        want_stopped = ["!disabled"] if running else ["disabled"]
        self.start_btn.state(["disabled"] if running else ["!disabled"])
        self.stop_btn.state(want_stopped)
        self.restart_btn.state(want_stopped)
        self.copy_btn.state(want_stopped)
        self.command_entry.state(want_stopped)
        self.send_btn.state(want_stopped)
        self.folder_entry.state(["disabled"] if running else ["!disabled"])
        self.browse_btn.state(["disabled"] if running else ["!disabled"])
        self.version_entry.state(["disabled"] if running else ["!disabled"])
        self.install_btn.state(["disabled"] if running else ["!disabled"])
        if running:
            self._address_row.grid()
        else:
            self._address_row.grid_remove()

    def _drain(self):
        try:
            while True:
                self.log.append(self._lines.get_nowait())
        except queue.Empty:
            pass
        if self._running_ui and not self._transitioning and not self.server.running:
            self._set_running(False)
            self.set_status("The Minecraft server stopped.", "info")
        self.after(150, self._drain)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("m73mz - Easy Computer Care")
        self.geometry("1040x760")
        self.minsize(900, 640)
        self.configure(bg=BG)
        make_styles(self)
        self.findings = {"virus": None, "spyware": None, "website": "off"}

        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)

        sidebar = ttk.Frame(self, padding=(12, 16))
        sidebar.grid(row=0, column=0, sticky="ns")
        ttk.Label(sidebar, text="m73mz", font=("DejaVu Sans", 20, "bold")).pack(
            anchor="w", padx=8, pady=(4, 2))
        ttk.Label(sidebar, text="Easy computer care", style="Muted.TLabel").pack(
            anchor="w", padx=8, pady=(0, 16))
        nav_specs = [
            ("home", "Home"),
            ("firewall", "Firewall"),
            ("antivirus", "Virus scan"),
            ("antimalware", "Spyware check"),
            ("website", "My website"),
            ("server", "Minecraft server"),
            ("minecraft", "Minecraft plugins"),
            ("players", "Players"),
        ]
        self.nav_buttons = {}
        for key, label in nav_specs:
            btn = ttk.Button(sidebar, text=label, style="Nav.TButton",
                             command=lambda k=key: self.show_page(k))
            btn.pack(fill="x", pady=3)
            self.nav_buttons[key] = btn
        ttk.Label(sidebar, text="Tip: A password window may open.\nThat is normal.",
                  style="Muted.TLabel", justify="left").pack(side="bottom", anchor="w",
                                                            padx=8, pady=8)

        self.content = ttk.Frame(self)
        self.content.grid(row=0, column=1, sticky="nsew")
        self.content.columnconfigure(0, weight=1)
        self.content.rowconfigure(0, weight=1)

        self.pages = {
            "home": HomePage(self.content, self),
            "firewall": FirewallPage(self.content, self),
            "antivirus": AntivirusPage(self.content, self),
            "antimalware": AntimalwarePage(self.content, self),
            "website": WebsitePage(self.content, self),
            "server": MinecraftServerPage(self.content, self),
            "minecraft": MinecraftPage(self.content, self),
            "players": PlayersPage(self.content, self),
        }
        for page in self.pages.values():
            page.grid(row=0, column=0, sticky="nsew")
        self.show_page("home")
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def show_page(self, key):
        for k, page in self.pages.items():
            if k != key:
                page.grid_remove()
            self.nav_buttons[k].configure(
                style="NavActive.TButton" if k == key else "Nav.TButton")
        page = self.pages[key]
        page.grid()
        if hasattr(page, "on_show"):
            page.on_show()

    def _on_close(self):
        self.pages["website"].close()
        self.pages["server"].close()
        self.destroy()


def main():
    App().mainloop()


if __name__ == "__main__":
    main()
