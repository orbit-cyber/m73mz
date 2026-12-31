#!/usr/bin/env python3
"""m73mz - an easy desktop panel for firewall, antivirus, antimalware and website sharing on Debian.

It does not ship its own security engine: it gives ufw, ClamAV, rkhunter and
chkrootkit big, plain buttons and shows their output under "Details", plus a
built-in static web server for serving a folder.
"""
import os
import queue
import sys
import threading
import time
import webbrowser

try:
    import tkinter as tk
    import tkinter.font as tkfont
    from tkinter import filedialog, messagebox, simpledialog, ttk
except ImportError:
    raise SystemExit("m73mz needs Tk. Install it with: sudo apt install python3-tk")

import backend as be

FONT = ("DejaVu Sans", 11)
FONT_SMALL = ("DejaVu Sans", 10)
FONT_BOLD = ("DejaVu Sans", 11, "bold")
FONT_TINY = ("DejaVu Sans", 9, "bold")
HEADING_FONT = ("DejaVu Sans", 26, "bold")
HERO_FONT = ("DejaVu Sans", 22, "bold")
BRAND_FONT = ("DejaVu Sans", 22, "bold")
SECTION_FONT = ("DejaVu Sans", 14, "bold")
BIG_BUTTON_FONT = ("DejaVu Sans", 12, "bold")

BG = "#eef2f8"
CARD_BG = "#ffffff"
BORDER = "#dbe4ef"
LINE = "#c6d2e1"
SIDEBAR_BG = "#0b1324"
SIDEBAR_TEXT = "#94a6c0"
SIDEBAR_HOVER = "#16223a"
SIDEBAR_ACTIVE = "#1d2f50"
SIDEBAR_MARK = "#6ea8ff"
SIDEBAR_HEADING = "#6b7f9c"
TEXT = "#0d1a2b"
MUTED = "#5b6b80"
GREEN = "#07815a"
RED = "#b3261e"
AMBER = "#a15a07"
BLUE = "#2a5bd7"
BLUE_DARK = "#2049b8"
BLUE_SOFT = "#e8effd"

STATUS_COLORS = {
    "info": ("#eef2f8", "#475569"),
    "ok": ("#e7f7f0", GREEN),
    "warn": ("#fff5e4", AMBER),
    "bad": ("#fdeeee", RED),
}

STATUS_BORDERS = {
    "info": "#d9e2ee",
    "ok": "#bfe5d3",
    "warn": "#f1d3a4",
    "bad": "#efc5c1",
}

STATUS_ACCENTS = {
    "info": BLUE,
    "ok": GREEN,
    "warn": AMBER,
    "bad": RED,
}


def make_badge(master, **options):
    """A small coloured status pill with a border that matches its state."""
    options.setdefault("text", "")
    options.setdefault("font", FONT_TINY)
    options.setdefault("padx", 11)
    options.setdefault("pady", 4)
    return tk.Label(master, highlightthickness=1,
                    highlightbackground=STATUS_BORDERS["info"], **options)


def paint_badge(label, text, kind="info"):
    """Colour a badge for its state: ok, warn, bad or info."""
    bg, fg = STATUS_COLORS.get(kind, STATUS_COLORS["info"])
    edge = STATUS_BORDERS.get(kind, STATUS_BORDERS["info"])
    label.configure(text=text, bg=bg, fg=fg, highlightbackground=edge)


PADLOCK = (
    "...####...",
    "..#....#..",
    "..#....#..",
    "..#....#..",
    ".########.",
    "##########",
    "####..####",
    "###....###",
    "##########",
    ".########.",
)


def padlock_image(background, colour):
    """A small padlock drawn pixel by pixel, so the status line shows a lock in any font."""
    image = tk.PhotoImage(width=len(PADLOCK[0]), height=len(PADLOCK))
    for row, cells in enumerate(PADLOCK):
        line = "{" + " ".join(colour if cell == "#" else background for cell in cells) + "}"
        image.put(line, (0, row))
    return image


TEST_TUBE = (
    "..#####..",
    "..#####..",
    "..#...#..",
    "..#...#..",
    "..#...#..",
    "..#...#..",
    "..#...#..",
    "..#...#..",
    "..#####..",
    "...###...",
    "....#....",
)


def test_tube_image(background, colour):
    """A small test tube drawn pixel by pixel for the Quarantine row in the sidebar."""
    image = tk.PhotoImage(width=len(TEST_TUBE[0]), height=len(TEST_TUBE))
    for row, cells in enumerate(TEST_TUBE):
        line = "{" + " ".join(colour if cell == "#" else background for cell in cells) + "}"
        image.put(line, (0, row))
    return image.zoom(2, 2)


def make_styles(root):
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure(".", font=FONT, background=BG, foreground=TEXT)
    style.configure("TFrame", background=BG)
    style.configure("TLabel", background=BG, foreground=TEXT)
    style.configure("Heading.TLabel", background=BG, foreground=TEXT, font=HEADING_FONT)
    style.configure("Sub.TLabel", background=BG, foreground=MUTED, font=FONT)
    style.configure("Muted.TLabel", background=BG, foreground=MUTED, font=FONT_SMALL)
    style.configure("Card.TFrame", background=CARD_BG, bordercolor=BORDER,
                    relief="solid", borderwidth=1)
    style.configure("CardInner.TFrame", background=CARD_BG)
    style.configure("Card.TLabel", background=CARD_BG, foreground=TEXT)
    style.configure("CardMuted.TLabel", background=CARD_BG, foreground=MUTED, font=FONT_SMALL)
    style.configure("CardTitle.TLabel", background=CARD_BG, foreground=TEXT, font=SECTION_FONT)
    style.configure("RowTitle.TLabel", background=CARD_BG, foreground=TEXT, font=FONT_BOLD)

    style.configure("TButton", font=FONT_BOLD, padding=(15, 9), background=CARD_BG,
                    foreground=TEXT, bordercolor=LINE, relief="flat", borderwidth=1)
    style.map("TButton",
              background=[("pressed", "#e3ebf6"), ("active", "#f2f6fc"),
                          ("disabled", "#f5f7fa")],
              foreground=[("disabled", "#9aa7b8")],
              bordercolor=[("disabled", "#e4eaf2")])
    style.configure("Big.TButton", font=BIG_BUTTON_FONT, padding=(18, 10), background=CARD_BG,
                    foreground=TEXT, bordercolor=LINE, relief="flat", borderwidth=1)
    style.map("Big.TButton",
              background=[("pressed", "#e3ebf6"), ("active", "#f2f6fc"),
                          ("disabled", "#f5f7fa")],
              foreground=[("disabled", "#9aa7b8")],
              bordercolor=[("disabled", "#e4eaf2")])
    style.configure("Primary.TButton", font=BIG_BUTTON_FONT, padding=(20, 11),
                    background=BLUE, foreground="#ffffff", bordercolor=BLUE,
                    relief="flat", borderwidth=1)
    style.map("Primary.TButton",
              background=[("pressed", "#173a94"), ("active", BLUE_DARK),
                          ("disabled", "#bccdf5")],
              bordercolor=[("active", BLUE_DARK), ("disabled", "#bccdf5")],
              foreground=[("disabled", "#f3f7ff")])
    style.configure("Danger.TButton", font=FONT_BOLD, padding=(15, 9), background=CARD_BG,
                    foreground=RED, bordercolor="#efc5c1", relief="flat", borderwidth=1)
    style.map("Danger.TButton",
              background=[("pressed", "#fbe5e4"), ("active", "#fef4f3"),
                          ("disabled", "#f8f4f4")],
              foreground=[("disabled", "#c9a6a2")])
    style.configure("Ghost.TButton", font=FONT_SMALL, padding=(10, 6), background=BG,
                    foreground=MUTED, bordercolor=BG, relief="flat", borderwidth=0)
    style.map("Ghost.TButton", background=[("active", "#e3eaf6")],
              foreground=[("active", TEXT), ("disabled", "#a7b2c2")])
    style.configure("TEntry", fieldbackground="#ffffff", foreground=TEXT, bordercolor=LINE,
                    lightcolor="#ffffff", darkcolor="#ffffff", padding=(10, 7))
    style.map("TEntry", bordercolor=[("focus", BLUE)],
              fieldbackground=[("disabled", "#f4f6fa")],
              foreground=[("disabled", MUTED)])
    style.configure("TCombobox", fieldbackground="#ffffff", background="#ffffff",
                    foreground=TEXT, bordercolor=LINE, arrowcolor=MUTED,
                    lightcolor="#ffffff", darkcolor="#ffffff", padding=(9, 6))
    style.map("TCombobox",
              fieldbackground=[("readonly", "#ffffff")],
              selectbackground=[("readonly", "#ffffff")],
              selectforeground=[("readonly", TEXT)],
              bordercolor=[("focus", BLUE)])
    style.configure("TCheckbutton", background=BG, foreground=TEXT, font=FONT,
                    padding=(2, 4))
    style.map("TCheckbutton", background=[("active", BG)], foreground=[("active", TEXT)])
    style.configure("Treeview", font=FONT_SMALL, rowheight=32, background=CARD_BG,
                    fieldbackground=CARD_BG, foreground=TEXT, bordercolor=BORDER,
                    borderwidth=0)
    style.configure("Treeview.Heading", font=("DejaVu Sans", 10, "bold"),
                    background="#f4f7fb", foreground=MUTED, relief="flat",
                    borderwidth=0, padding=(10, 8))
    style.map("Treeview.Heading", background=[("active", "#eaf0f8")])
    style.map("Treeview", background=[("selected", "#dce9fc")],
              foreground=[("selected", TEXT)])
    style.configure("Card.TCheckbutton", background=CARD_BG, foreground=TEXT, font=FONT,
                    padding=(2, 4))
    style.map("Card.TCheckbutton", background=[("active", CARD_BG)],
              foreground=[("active", TEXT)])
    style.configure("Vertical.TScrollbar", background="#c5d1e1", troughcolor=BG,
                    bordercolor=BG, arrowcolor=MUTED, lightcolor="#c5d1e1",
                    darkcolor="#c5d1e1", relief="flat", borderwidth=0, arrowsize=12)
    style.map("Vertical.TScrollbar", background=[("active", "#9fb2c9")])
    style.configure("Horizontal.TScrollbar", background="#c5d1e1", troughcolor=BG,
                    bordercolor=BG, arrowcolor=MUTED, lightcolor="#c5d1e1",
                    darkcolor="#c5d1e1", relief="flat", borderwidth=0, arrowsize=12)
    style.map("Horizontal.TScrollbar", background=[("active", "#9fb2c9")])
    style.configure("Dark.Vertical.TScrollbar", background="#26374f", troughcolor="#0c1424",
                    bordercolor="#0c1424", arrowcolor="#93a7c2", lightcolor="#26374f",
                    darkcolor="#26374f", relief="flat", borderwidth=0, arrowsize=12)
    style.map("Dark.Vertical.TScrollbar", background=[("active", "#3a4f6c")])

    try:
        tkfont.nametofont("TkFixedFont").configure(size=10)
    except tk.TclError:
        pass
    # List boxes and the drop-down lists of combo boxes are classic Tk widgets, so they
    # are given the palette through the option database instead of ttk styles.
    for pattern, value in (
            ("*Listbox.background", CARD_BG),
            ("*Listbox.foreground", TEXT),
            ("*Listbox.selectBackground", BLUE_SOFT),
            ("*Listbox.selectForeground", TEXT),
            ("*Listbox.highlightThickness", 1),
            ("*Listbox.highlightBackground", BORDER),
            ("*Listbox.relief", "flat"),
            ("*Listbox.borderWidth", 1),
            ("*TCombobox*Listbox.background", CARD_BG),
            ("*TCombobox*Listbox.foreground", TEXT),
            ("*TCombobox*Listbox.selectBackground", BLUE_SOFT),
            ("*TCombobox*Listbox.selectForeground", TEXT)):
        root.option_add(pattern, value)


class LogView(ttk.Frame):
    """Scrollable output box for command output."""

    def __init__(self, master):
        super().__init__(master)
        self.text = tk.Text(
            self, wrap="word", state="disabled", relief="flat", padx=16, pady=13,
            bg="#0c1424", fg="#d4ddea", insertbackground="#d4ddea",
            selectbackground=BLUE, selectforeground="#ffffff",
            highlightthickness=1, highlightbackground="#22324b",
            font=tkfont.nametofont("TkFixedFont"), height=12,
        )
        scroll = ttk.Scrollbar(self, orient="vertical", command=self.text.yview,
                               style="Dark.Vertical.TScrollbar")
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


class QuietLog:
    """Stands in for a LogView where nobody needs to read the output (the Home page)."""

    def append(self, _line):
        pass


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


def open_sharing_link(emit, tunnel, local_address, lines):
    """Download cloudflared if needed, open the tunnel and return its public address."""
    be.ensure_cloudflared(emit)
    ready = queue.Queue()
    tunnel.start(local_address, lines.put, ready.put)
    deadline = time.time() + 45
    while time.time() < deadline:
        try:
            return ready.get(timeout=0.5)
        except queue.Empty:
            if not tunnel.running:
                raise RuntimeError("cloudflared stopped before it could give a public address.")
    tunnel.stop()
    raise RuntimeError("Cloudflare did not send a public address in time. "
                       "Check the internet connection, then try again.")


def open_playit_agent(emit, agent, lines):
    """Install Playit's package if needed, then attach to its agent for the Minecraft server."""
    be.ensure_playit(emit)
    agent.start(lines.put)
    deadline = time.time() + 2
    while time.time() < deadline:
        if not agent.running:
            raise RuntimeError("Playit stopped before it could start. See technical details below.")
        time.sleep(0.1)
    emit("Playit is running. Follow its setup link if this computer is not connected yet.")
    return True


MINECRAFT_LINKS = (("server", "Server"), ("minecraft", "Plugins"),
                   ("players", "Players"), ("moderation", "Moderation"))


class PageLinks(tk.Frame):
    """A short row of links to the pages of one group, with the page you are on marked."""

    def __init__(self, master, entries, current, command):
        super().__init__(master, bg=BG)
        self.command = command
        self.current = current
        self.links = {}
        for key, label in entries:
            link = tk.Label(self, text=label, font=FONT_SMALL, bg=BG, fg=BLUE, cursor="hand2",
                            padx=12, pady=5)
            link.pack(side="left", padx=(0, 8))
            link.bind("<Button-1>", lambda _event, k=key: self.command(k))
            link.bind("<Enter>", lambda _event, k=key: self._hover(k, True))
            link.bind("<Leave>", lambda _event, k=key: self._hover(k, False))
            self.links[key] = link
        self.set_active(current)

    def _hover(self, key, over):
        if key == self.current:
            return
        self.links[key].configure(bg="#e3ecfb" if over else BG,
                                  fg=BLUE_DARK if over else BLUE)

    def set_active(self, key):
        """Mark the page the user is on, so the row says where they are."""
        self.current = key
        for link_key, link in self.links.items():
            if link_key == key:
                link.configure(bg=BLUE, fg="#ffffff", font=FONT_BOLD)
            else:
                link.configure(bg=BG, fg=BLUE, font=FONT_SMALL)


class BasePage(ttk.Frame):
    """A page with a heading, a status line, and the command log hidden behind a button."""

    def __init__(self, master, app, title, subtitle, links=None):
        super().__init__(master, padding=(36, 28, 36, 24))
        self.app = app
        self.columnconfigure(0, weight=1)
        self.rowconfigure(5, weight=1)

        head = ttk.Frame(self)
        head.grid(row=0, column=0, sticky="w")
        tk.Frame(head, bg=BLUE, width=5, height=28).pack(side="left", padx=(0, 12))
        ttk.Label(head, text=title, style="Heading.TLabel").pack(side="left")
        heading = ttk.Frame(self)
        heading.grid(row=1, column=0, sticky="ew", pady=(8, 18))
        ttk.Label(heading, text=subtitle, style="Sub.TLabel", wraplength=820,
                  justify="left").pack(anchor="w")
        self.page_links = None
        if links is not None:
            current, entries = links
            self.page_links = PageLinks(heading, entries, current,
                                        lambda key: self.app.show_page(key))
            self.page_links.pack(anchor="w", pady=(10, 0))
        tk.Frame(heading, bg=BORDER, height=1).pack(fill="x", pady=(16, 0))

        self.body = ttk.Frame(self)
        self.body.grid(row=2, column=0, sticky="ew")
        self.body.columnconfigure(0, weight=1)

        self.status_var = tk.StringVar(value="")
        self.status_box = tk.Frame(self, bg=STATUS_COLORS["info"][0])
        self.status_box.grid(row=3, column=0, sticky="ew", pady=(20, 10))
        self.status_box.grid_remove()
        self.status_stripe = tk.Frame(self.status_box, width=5,
                                      bg=STATUS_ACCENTS["info"])
        self.status_stripe.pack(side="left", fill="y")
        self.status_label = tk.Label(
            self.status_box, textvariable=self.status_var, font=FONT_BOLD, anchor="w",
            justify="left", wraplength=800, padx=16, pady=12,
            bg=STATUS_COLORS["info"][0], fg=TEXT,
            highlightthickness=1, highlightbackground=STATUS_BORDERS["info"])
        self.status_label.pack(side="left", fill="x", expand=True)

        self.details_btn = ttk.Button(self, text="Show technical details", style="Ghost.TButton",
                                      command=self.toggle_details)
        self.details_btn.grid(row=4, column=0, sticky="w")

        self.log_frame = ttk.Frame(self)
        self.log_frame.columnconfigure(0, weight=1)
        self.log_frame.rowconfigure(0, weight=1)
        self.log = LogView(self.log_frame)
        self.log.grid(row=0, column=0, sticky="nsew")
        self._details_shown = False

    def set_status(self, text, kind="info", lock=False):
        bg, fg = STATUS_COLORS.get(kind, STATUS_COLORS["info"])
        edge = STATUS_BORDERS.get(kind, STATUS_BORDERS["info"])
        self.status_box.configure(bg=bg)
        self.status_stripe.configure(bg=STATUS_ACCENTS.get(kind, BLUE))
        self.status_label.configure(bg=bg, fg=fg, highlightbackground=edge)
        if lock:
            self._lock_icon = padlock_image(bg, fg)
            self.status_label.configure(image=self._lock_icon, compound="left")
        else:
            self.status_label.configure(image="", compound="none")
        self.status_var.set(text)
        self.status_box.grid()

    def toggle_details(self):
        self.show_details(not self._details_shown)

    def show_details(self, show):
        if show:
            self.log_frame.grid(row=5, column=0, sticky="nsew", pady=(10, 0))
            self.details_btn.configure(text="Hide technical details")
        else:
            self.log_frame.grid_remove()
            self.details_btn.configure(text="Show technical details")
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


class StoragePanel(ttk.Frame):
    """How much room is left on the disk holding a folder, and how big that folder is."""

    def __init__(self, master, folder_getter, title="Storage"):
        super().__init__(master, style="Card.TFrame", padding=(18, 12))
        self.folder_getter = folder_getter
        self._job = None
        self.columnconfigure(0, weight=1)
        ttk.Label(self, text=title, style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")
        self.badge = make_badge(self)
        self.badge.grid(row=0, column=1, sticky="e")
        self.refresh_btn = ttk.Button(self, text="Refresh", command=self.refresh)
        self.refresh_btn.grid(row=0, column=2, sticky="e", padx=(10, 0))
        self.text_var = tk.StringVar(value="Checking the free space…")
        self.text = tk.Label(self, textvariable=self.text_var, font=FONT, bg=CARD_BG, fg=TEXT,
                             anchor="w", justify="left", wraplength=760)
        self.text.grid(row=1, column=0, columnspan=3, sticky="ew", pady=(8, 0))
        self._set_badge("Checking…", "info")

    def _set_badge(self, text, kind):
        paint_badge(self.badge, text, kind)

    def _show_text(self, bg, fg):
        self.text.configure(bg=bg, fg=fg, padx=10 if bg != CARD_BG else 0,
                            pady=8 if bg != CARD_BG else 0)

    def refresh(self):
        """Read the free space again, on a worker thread so a big folder does not freeze."""
        if self._job is not None:
            return
        folder = self.folder_getter()
        self._set_badge("Checking…", "info")
        self._show_text(CARD_BG, TEXT)
        self.text_var.set(f"Checking the free space on the disk holding {folder}…")
        job = Job(self, QuietLog(), [self.refresh_btn],
                  lambda emit: be.storage_report(folder),
                  on_finish=self._show, on_error=self._failed)
        self._job = job
        job.start()

    def _show(self, report):
        self._job = None
        try:
            text = be.describe_storage(report)
        except Exception as exc:
            self._failed(exc)
            return
        self.text_var.set(text)
        if report["low"]:
            self._set_badge("Space is low", "warn")
            self._show_text(STATUS_COLORS["warn"][0], AMBER)
        else:
            self._set_badge("Space is fine", "ok")
            self._show_text(CARD_BG, TEXT)

    def _failed(self, exc):
        self._job = None
        self._set_badge("Could not read", "warn")
        self._show_text(STATUS_COLORS["warn"][0], AMBER)
        self.text_var.set(f"The free space could not be read: {exc}")


class TrafficPanel(ttk.Frame):
    """How many visits the website had today and this week, and the page asked for most."""

    def __init__(self, master, title="Visits to my website"):
        super().__init__(master, style="Card.TFrame", padding=(18, 12))
        self._job = None
        self.columnconfigure(0, weight=1)
        ttk.Label(self, text=title, style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")
        self.badge = make_badge(self)
        self.badge.grid(row=0, column=1, sticky="e")
        self.refresh_btn = ttk.Button(self, text="Refresh", command=self.refresh)
        self.refresh_btn.grid(row=0, column=2, sticky="e", padx=(10, 0))

        self.today_var = tk.StringVar(value="Visits today: —")
        self.week_var = tk.StringVar(value="Visits this week: —")
        self.busiest_var = tk.StringVar(value="Busiest page: —")
        counts = ttk.Frame(self, style="CardInner.TFrame")
        counts.grid(row=1, column=0, columnspan=3, sticky="w", pady=(12, 0))
        for column, var in enumerate((self.today_var, self.week_var, self.busiest_var)):
            ttk.Label(counts, textvariable=var, style="RowTitle.TLabel").grid(
                row=0, column=column, sticky="w", padx=(0, 28))

        ttk.Label(self, text="Visits each day", style="RowTitle.TLabel").grid(
            row=2, column=0, columnspan=3, sticky="w", pady=(14, 0))
        self.daily = ttk.Treeview(self, columns=("day", "visits"), show="headings", height=7,
                                  selectmode="none")
        for column, heading, width in (("day", "Day", 260), ("visits", "Visits", 100)):
            self.daily.heading(column, text=heading)
            self.daily.column(column, width=width, anchor="w")
        self.daily.grid(row=3, column=0, columnspan=3, sticky="ew", pady=(6, 0))
        self.daily_var = tk.StringVar(value="")
        ttk.Label(self, textvariable=self.daily_var, style="CardMuted.TLabel",
                  wraplength=780, justify="left").grid(row=4, column=0, columnspan=3,
                                                       sticky="w", pady=(8, 0))

        self.text_var = tk.StringVar(value="")
        ttk.Label(self, textvariable=self.text_var, style="CardMuted.TLabel", wraplength=780,
                  justify="left").grid(row=5, column=0, columnspan=3, sticky="w", pady=(10, 0))
        self._set_badge("Not read yet", "info")

    def _set_badge(self, text, kind):
        paint_badge(self.badge, text, kind)

    def refresh(self):
        """Read the access log again, on a worker thread so the window never waits."""
        if self._job is not None:
            return
        self._set_badge("Reading…", "info")
        job = Job(self, QuietLog(), [self.refresh_btn], lambda emit: be.website_traffic(),
                  on_finish=self._show, on_error=self._failed)
        self._job = job
        job.start()

    def _show(self, traffic):
        self._job = None
        self.today_var.set(f"Visits today: {traffic['today']}")
        self.week_var.set(f"Visits this week: {traffic['week']}")
        self.busiest_var.set(f"Busiest page: {traffic['busiest'] or 'none yet'}")
        self.daily.delete(*self.daily.get_children())
        for day in traffic.get("daily") or []:
            self.daily.insert("", "end", values=(day.get("label", day.get("date", "")),
                                                 day.get("count", 0)))
        self.daily_var.set(be.describe_daily_visits(traffic))
        self.text_var.set(be.describe_traffic(traffic))
        if not traffic["available"]:
            self._set_badge("No log yet", "info")
        elif traffic["today"]:
            self._set_badge("Visits counted", "ok")
        else:
            self._set_badge("No visits today", "info")

    def _failed(self, exc):
        self._job = None
        self.today_var.set("Visits today: —")
        self.week_var.set("Visits this week: —")
        self.busiest_var.set("Busiest page: —")
        self.daily.delete(*self.daily.get_children())
        self.daily_var.set(f"The daily visits could not be read: {exc}")
        self.text_var.set(f"The visits could not be read: {exc}")
        self._set_badge("Could not read", "warn")


class RecentVisitorsPanel(ttk.Frame):
    """The newest visits to the website from the access log, newest first."""

    def __init__(self, master):
        super().__init__(master, style="Card.TFrame", padding=(18, 12))
        self._job = None
        self.columnconfigure(0, weight=1)
        header = ttk.Frame(self, style="CardInner.TFrame")
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(0, weight=1)
        ttk.Label(header, text="Recent visitors", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        self.refresh_btn = ttk.Button(header, text="Refresh", command=self.refresh)
        self.refresh_btn.grid(row=0, column=1)
        self.clear_btn = ttk.Button(header, text="Clear list", command=self.clear)
        self.clear_btn.grid(row=0, column=2, padx=(8, 0))

        self.visits = ttk.Treeview(self, columns=("time", "address", "page", "answer"),
                                    show="headings", height=4, selectmode="none")
        for column, heading, width in (("time", "When", 130), ("address", "Address", 140),
                                        ("page", "Page", 260), ("answer", "Answer", 80)):
            self.visits.heading(column, text=heading)
            self.visits.column(column, width=width, anchor="w")
        self.visits.grid(row=1, column=0, sticky="ew", pady=(10, 0))

        self.today_var = tk.StringVar(value="")
        ttk.Label(self, textvariable=self.today_var, style="CardMuted.TLabel", wraplength=780,
                  justify="left").grid(row=2, column=0, sticky="w", pady=(8, 0))
        self.note_var = tk.StringVar(value="")
        ttk.Label(self, textvariable=self.note_var, style="CardMuted.TLabel", wraplength=780,
                  justify="left").grid(row=3, column=0, sticky="w", pady=(4, 0))

    def refresh(self):
        if self._job is not None:
            return
        job = Job(self, QuietLog(), [self.refresh_btn], lambda emit: be.website_visitors(),
                  on_finish=self._show, on_error=self._failed)
        self._job = job
        job.start()

    def _show(self, report):
        self._job = None
        self.visits.delete(*self.visits.get_children())
        for visit in report["visits"]:
            self.visits.insert("", "end", values=(
                visit["time"], visit["address"], visit["page"], visit["status"]))
        if report["today"]:
            counted = ", ".join(f"{item['address']} ({item['count']})"
                                for item in report["today"])
            self.today_var.set(f"Visits today from each address: {counted}")
        else:
            self.today_var.set("No visits from any address today.")
        if not report["available"]:
            self.note_var.set("The log is empty or the website has not been started yet.")
        elif not report["visits"]:
            self.note_var.set("No visits are in the log yet.")
        else:
            self.note_var.set("Newest visits first. “Clear list” only empties this list, "
                              "not the log file.")

    def _failed(self, exc):
        self._job = None
        self.note_var.set(f"The recent visitors could not be read: {exc}")

    def clear(self):
        self.visits.delete(*self.visits.get_children())
        self.today_var.set("")
        self.note_var.set("The list was cleared. It did not change the log file. "
                          "Press Refresh to read the log again.")


class WebsiteVisitsPanel(ttk.Frame):
    """Who visited the website today, who was refused, and the last visits asked for."""

    def __init__(self, master):
        super().__init__(master, style="Card.TFrame", padding=(18, 12))
        self._job = None
        self.columnconfigure(0, weight=1)
        ttk.Label(self, text="Website visits", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        self.badge = make_badge(self)
        self.badge.grid(row=0, column=1, sticky="e")
        self.refresh_btn = ttk.Button(self, text="Refresh", command=self.refresh)
        self.refresh_btn.grid(row=0, column=2, sticky="e", padx=(10, 0))

        counts = ttk.Frame(self, style="CardInner.TFrame")
        counts.grid(row=1, column=0, columnspan=3, sticky="w", pady=(12, 0))
        self.today_var = tk.StringVar(value="Visits today: —")
        self.refused_var = tk.StringVar(value="Refused today: —")
        for column, var in enumerate((self.today_var, self.refused_var)):
            ttk.Label(counts, textvariable=var, style="RowTitle.TLabel").grid(
                row=0, column=column, sticky="w", padx=(0, 28))

        self.visits = ttk.Treeview(self, columns=("time", "address", "page", "answer"),
                                    show="headings", height=6, selectmode="none")
        for column, heading, width in (("time", "When", 140), ("address", "Device", 150),
                                        ("page", "Page", 250),
                                        ("answer", "Allowed or refused", 130)):
            self.visits.heading(column, text=heading)
            self.visits.column(column, width=width, anchor="w")
        self.visits.grid(row=2, column=0, columnspan=3, sticky="ew", pady=(10, 0))

        self.note_var = tk.StringVar(value="")
        ttk.Label(self, textvariable=self.note_var, style="CardMuted.TLabel", wraplength=780,
                  justify="left").grid(row=3, column=0, columnspan=3, sticky="w", pady=(8, 0))
        self._set_badge("Not read yet", "info")

    def _set_badge(self, text, kind):
        paint_badge(self.badge, text, kind)

    def refresh(self):
        """Read the access log again, on a worker thread so the window never waits."""
        if self._job is not None:
            return
        self._set_badge("Reading…", "info")
        job = Job(self, QuietLog(), [self.refresh_btn], lambda emit: be.website_visit_report(),
                  on_finish=self._show, on_error=self._failed)
        self._job = job
        job.start()

    def _show(self, report):
        self._job = None
        self.visits.delete(*self.visits.get_children())
        for visit in report["visits"]:
            self.visits.insert("", "end", values=(
                visit["time"], visit["address"], visit["page"], visit["answer"]))
        if not report["available"]:
            self.today_var.set("Visits today: —")
            self.refused_var.set("Refused today: —")
            self.note_var.set("No visits yet: the website has not been started yet, so there "
                              "is no access log.")
            self._set_badge("Not started", "info")
            return
        self.today_var.set(f"Visits today: {report['today']}")
        self.refused_var.set(f"Refused today: {report['refused']}")
        if not report["visits"]:
            self.note_var.set("The access log is empty: nobody has opened your website yet.")
            self._set_badge("Log is empty", "info")
            return
        self.note_var.set("Last 20 visits, newest first. “Refused” means 401, 403 or 404, such "
                          "as a wrong password or a page that does not exist.")
        if report["refused"]:
            self._set_badge("Refused visits", "warn")
        else:
            self._set_badge("Visits allowed", "ok")

    def _failed(self, exc):
        self._job = None
        self.today_var.set("Visits today: —")
        self.refused_var.set("Refused today: —")
        self.note_var.set(f"The website visits could not be read: {exc}")
        self._set_badge("Could not read", "bad")


class HomePage(ttk.Frame):
    """Friendly dashboard: how protected this computer is, and a button for every job."""

    def __init__(self, master, app):
        super().__init__(master, padding=(36, 28, 36, 24))
        self.app = app
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)

        self.scroll = ScrollArea(self)
        self.scroll.grid(row=0, column=0, sticky="nsew")
        page = self.scroll.inner
        page.columnconfigure(0, weight=1)

        head = ttk.Frame(page)
        head.grid(row=0, column=0, sticky="w")
        tk.Frame(head, bg=BLUE, width=5, height=28).pack(side="left", padx=(0, 12))
        ttk.Label(head, text="Your computer", style="Heading.TLabel").pack(side="left")
        top = ttk.Frame(page)
        top.grid(row=1, column=0, sticky="ew", pady=(8, 18))
        ttk.Label(top, text="Everything this app can do, with a button for each job.",
                  style="Sub.TLabel").pack(anchor="w")
        tk.Frame(top, bg=BORDER, height=1).pack(fill="x", pady=(16, 0))

        hero = tk.Frame(page, bg=CARD_BG, highlightthickness=1, highlightbackground=BORDER)
        hero.grid(row=2, column=0, sticky="ew")
        hero.columnconfigure(1, weight=1)
        self.hero_bar = tk.Frame(hero, bg=BLUE, width=5)
        self.hero_bar.grid(row=0, column=0, sticky="ns")
        inner = tk.Frame(hero, bg=CARD_BG)
        inner.grid(row=0, column=1, sticky="ew", padx=28, pady=26)
        inner.columnconfigure(0, weight=1)

        self.pill = make_badge(inner, text="Checking this computer…", padx=12, pady=5,
                               bg=STATUS_COLORS["info"][0], fg=STATUS_COLORS["info"][1])
        self.pill.grid(row=0, column=0, sticky="w")
        self.banner = tk.Label(inner, text="", font=HERO_FONT, bg=CARD_BG,
                               fg=TEXT, anchor="w", justify="left", wraplength=760)
        self.banner.grid(row=1, column=0, sticky="w", pady=(12, 6))
        self.note = tk.Label(inner, text="", font=FONT, bg=CARD_BG, fg=MUTED, anchor="w",
                             justify="left", wraplength=760)
        self.note.grid(row=2, column=0, sticky="w")

        actions = tk.Frame(inner, bg=CARD_BG)
        actions.grid(row=3, column=0, sticky="w", pady=(18, 0))
        self.firewall_btn = ttk.Button(actions, text="Open firewall", style="Primary.TButton",
                                       command=self.open_firewall)
        self.firewall_btn.grid(row=0, column=0)
        ttk.Button(actions, text="Check this computer", style="Big.TButton",
                   command=lambda: self.app.show_page("security")).grid(row=0, column=1,
                                                                        padx=(10, 0))
        ttk.Button(actions, text="Refresh", command=self.refresh).grid(row=0, column=2,
                                                                      padx=(10, 0))

        self._build_get_started(page)

        tiles = ttk.Frame(page)
        tiles.grid(row=4, column=0, sticky="nsew", pady=(20, 0))
        for column in (0, 1, 2):
            tiles.columnconfigure(column, weight=1, uniform="tile")
        tiles.rowconfigure(0, weight=1)
        tiles.rowconfigure(1, weight=1)

        self.firewall_badge = self._card(
            tiles, 0, 0, "Firewall",
            "Stops strangers on the internet from getting into this computer.",
            "Open firewall", "firewall")
        self.virus_badge = self._card(
            tiles, 0, 1, "Virus scan",
            "Looks through your files for viruses and moves harmful ones somewhere safe.",
            "Open virus scan", "antivirus")
        self.spyware_badge = self._card(
            tiles, 0, 2, "Spyware check",
            "Looks for secret programs that watch what you do.",
            "Open spyware check", "antimalware")
        self.website_badge = self._card(
            tiles, 1, 0, "My website",
            "Shows a folder of web pages to phones and computers at home.",
            "Open my website", "website")
        self.server_badge = self._card(
            tiles, 1, 1, "Minecraft server",
            "Runs your own Minecraft server and shows the address friends join at.",
            "Open Minecraft server", "server")
        self.security_badge = self._card(
            tiles, 1, 2, "Security checkup",
            "Checks the protections on this computer, scores them and fixes what it can.",
            "Open security checkup", "security")

        updates = ttk.Frame(page, style="Card.TFrame", padding=18)
        updates.grid(row=5, column=0, sticky="ew", pady=(0, 4))
        updates.columnconfigure(0, weight=1)
        ttk.Label(updates, text="Updates", style="CardTitle.TLabel").grid(row=0, column=0,
                                                                          sticky="w")
        self.update_badge = make_badge(updates)
        self.update_badge.grid(row=0, column=1, sticky="e")
        self.update_var = tk.StringVar(value="Working out which version this is…")
        ttk.Label(updates, textvariable=self.update_var, style="CardMuted.TLabel",
                  wraplength=780, justify="left").grid(row=1, column=0, columnspan=2,
                                                       sticky="w", pady=(10, 0))
        update_buttons = ttk.Frame(updates, style="CardInner.TFrame")
        update_buttons.grid(row=2, column=0, columnspan=2, sticky="w", pady=(13, 0))
        self.update_download_btn = ttk.Button(update_buttons, text="Download the new version",
                                              style="Primary.TButton",
                                              command=self.download_update, state="disabled")
        self.update_download_btn.grid(row=0, column=0)
        self.update_check_btn = ttk.Button(update_buttons, text="Check again",
                                           command=lambda: self.check_updates(force=True))
        self.update_check_btn.grid(row=0, column=1, padx=(10, 0))

        self.auto_update_var = tk.BooleanVar(value=be.read_auto_update()["enabled"])
        self._started_version = be.installed_version()
        tk.Frame(updates, bg=BORDER, height=1).grid(row=3, column=0, columnspan=2, sticky="ew",
                                                    pady=(16, 0))
        ttk.Checkbutton(updates, text="Install new versions by itself",
                        variable=self.auto_update_var, style="Card.TCheckbutton",
                        command=self.save_auto_update).grid(row=4, column=0, columnspan=2,
                                                            sticky="w", pady=(12, 0))
        self.auto_update_note = tk.Label(updates, text="", font=FONT_SMALL, bg=CARD_BG, fg=MUTED,
                                         anchor="w", justify="left", wraplength=780)
        self.auto_update_note.grid(row=5, column=0, columnspan=2, sticky="w", padx=(24, 0),
                                   pady=(6, 0))
        self._show_auto_update_note()

        self._backing_up = False
        self.backup_card = tk.Frame(page, bg=CARD_BG, highlightthickness=1,
                                    highlightbackground=BORDER)
        self.backup_card.grid(row=6, column=0, sticky="ew", pady=(12, 4))
        self.backup_card.columnconfigure(0, weight=1)
        self.backup_title = tk.Label(self.backup_card, text="Backups", font=FONT_BOLD,
                                      bg=CARD_BG, fg=TEXT, anchor="w")
        self.backup_title.grid(row=0, column=0, sticky="w", padx=18, pady=(16, 0))
        self.backup_note = tk.Label(self.backup_card, text="", font=FONT, bg=CARD_BG, fg=MUTED,
                                     anchor="w", justify="left", wraplength=760)
        self.backup_note.grid(row=1, column=0, sticky="w", padx=18, pady=(8, 0))
        self.backup_now_btn = ttk.Button(self.backup_card, text="Back up now",
                                          style="Big.TButton", command=self.back_up_now)
        self.backup_now_btn.grid(row=2, column=0, sticky="w", padx=18, pady=(12, 16))
        self.refresh_backup()

        self.storage = StoragePanel(page, lambda: os.path.expanduser("~"),
                                   "Storage on this computer")
        self.storage.grid(row=7, column=0, sticky="ew", pady=(12, 0))
        self._build_autostart(page)
        self._build_attention(page)
        self._build_minecraft(page)
        self.scroll.bind_wheel()

        self._update_job = None
        self._update_info = None
        self._downloaded = ""
        self._auto_running = False

    def _card(self, parent, row, col, title, description, button_text, page_key):
        card = ttk.Frame(parent, style="Card.TFrame", padding=(20, 18))
        card.grid(row=row, column=col, sticky="nsew",
                  padx=(0, 14) if col < 2 else (0, 0), pady=(0, 14))
        card.columnconfigure(0, weight=1)
        title_label = ttk.Label(card, text=title, style="CardTitle.TLabel")
        title_label.grid(row=0, column=0, sticky="w")
        badge = make_badge(card)
        badge.grid(row=0, column=1, sticky="e")
        description_label = ttk.Label(card, text=description, style="CardMuted.TLabel",
                                      wraplength=220, justify="left")
        description_label.grid(row=1, column=0, columnspan=2, sticky="nw", pady=(10, 16))
        card.rowconfigure(2, weight=1)
        ttk.Button(card, text=button_text, style="Big.TButton",
                   command=lambda k=page_key: self.app.show_page(k)).grid(
            row=2, column=0, columnspan=2, sticky="w")
        for widget in (card, title_label, badge, description_label):
            widget.configure(cursor="hand2")
            widget.bind("<Button-1>", lambda _event, k=page_key: self.app.show_page(k))
        return badge

    def _set_badge(self, badge, text, kind):
        paint_badge(badge, text, kind)

    def _set_pill(self, text, kind):
        paint_badge(self.pill, text, kind)
        self.hero_bar.configure(bg=STATUS_ACCENTS.get(kind, BLUE))

    GET_STARTED = (
        ("virus_list", "Update the virus list", "antivirus", "Open virus scan"),
        ("scan", "Run a virus scan", "antivirus", "Open virus scan"),
        ("firewall", "Turn the firewall on", "firewall", "Open firewall"),
        ("website", "Start the website", "website", "Open my website"),
        ("server", "Install the Minecraft server", "server", "Open Minecraft server"),
        ("backup", "Make the first backup", "backups", "Open backups"),
    )

    def _build_get_started(self, page):
        """The first things a new user should do, ticked off from what the app knows."""
        self._get_started_hidden = False
        self.get_started_card = ttk.Frame(page, style="Card.TFrame", padding=18)
        self.get_started_card.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        self.get_started_card.columnconfigure(0, weight=1)
        head = ttk.Frame(self.get_started_card, style="CardInner.TFrame")
        head.grid(row=0, column=0, sticky="ew")
        head.columnconfigure(0, weight=1)
        ttk.Label(head, text="Get started", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        ttk.Button(head, text="Hide this", command=self.hide_get_started).grid(
            row=0, column=1, sticky="e")

        self.get_started_rows = []
        for index, (key, label, page_key, button_text) in enumerate(self.GET_STARTED, 1):
            row = tk.Frame(self.get_started_card, bg=CARD_BG)
            row.grid(row=index, column=0, sticky="ew", padx=18,
                     pady=(10 if index == 1 else 6, 0))
            row.columnconfigure(1, weight=1)
            tick = tk.Label(row, text="•", font=FONT_BOLD, bg=CARD_BG, fg=MUTED, width=2)
            tick.grid(row=0, column=0, sticky="w")
            ttk.Label(row, text=label, style="Card.TLabel").grid(row=0, column=1, sticky="w",
                                                                  padx=(6, 10))
            ttk.Button(row, text=button_text,
                       command=lambda k=page_key: self.app.show_page(k)).grid(
                row=0, column=2, sticky="e")
            self.get_started_rows.append({"key": key, "row": row, "tick": tick})

        self.get_started_all = tk.Label(
            page, text="The basics are done — every first step is ticked off.", font=FONT,
            bg=CARD_BG, fg=GREEN, anchor="w", justify="left", padx=18, pady=12,
            highlightthickness=1, highlightbackground=BORDER)
        self.get_started_all.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        self.get_started_all.grid_remove()

    def hide_get_started(self):
        """Hide the Get started card for now."""
        self._get_started_hidden = True
        self.get_started_card.grid_remove()
        self.get_started_all.grid_remove()

    def _update_get_started(self, firewall):
        """Tick off the first steps the app already knows are done."""
        folder = os.path.expanduser(self.app.server_folder.get().strip() or "~")
        done = {
            "virus_list": bool(self.app.findings.get("virus_list")),
            "scan": self.app.findings.get("virus") in ("clean", "found"),
            "firewall": firewall is True,
            "website": self.app.findings.get("website") == "on",
            "server": be.server_installed(folder),
            "backup": bool(be.list_backups()),
        }
        for item in self.get_started_rows:
            if done[item["key"]]:
                item["tick"].configure(text="✓", fg=GREEN)
            else:
                item["tick"].configure(text="•", fg=MUTED)
        if self._get_started_hidden:
            return
        if all(done.values()):
            self.get_started_card.grid_remove()
            self.get_started_all.grid()
        else:
            self.get_started_all.grid_remove()
            self.get_started_card.grid()

    def _build_autostart(self, page):
        """The setting that opens m73mz by itself when the computer logs in."""
        self._autostart = be.read_autostart()
        card = ttk.Frame(page, style="Card.TFrame", padding=18)
        card.grid(row=8, column=0, sticky="ew", pady=(12, 4))
        card.columnconfigure(0, weight=1)
        ttk.Label(card, text="Start m73mz with the computer",
                  style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")

        self.autostart_var = tk.BooleanVar(value=self._autostart["enabled"])
        ttk.Checkbutton(card, text="Open m73mz by itself when I log in",
                        variable=self.autostart_var, style="Card.TCheckbutton",
                        command=self.save_autostart).grid(row=1, column=0, sticky="w",
                                                         pady=(10, 0))
        self.autostart_website_var = tk.BooleanVar(value=self._autostart["website"])
        self.autostart_server_var = tk.BooleanVar(value=self._autostart["server"])
        self._autostart_boxes = []
        for offset, (var, text) in enumerate((
                (self.autostart_website_var,
                 "Also start my website when m73mz opens that way"),
                (self.autostart_server_var,
                 "Also start the Minecraft server when m73mz opens that way"))):
            box = ttk.Checkbutton(card, text=text, variable=var, style="Card.TCheckbutton",
                                  command=self.save_autostart)
            box.grid(row=2 + offset, column=0, sticky="w", padx=(26, 0),
                     pady=(6, 0) if offset == 0 else (4, 0))
            self._autostart_boxes.append(box)

        self.autostart_note = tk.Label(card, text="", font=FONT_SMALL, bg=CARD_BG, fg=MUTED,
                                       anchor="w", justify="left", wraplength=780)
        self.autostart_note.grid(row=4, column=0, sticky="w", pady=(12, 0))
        self._show_autostart_boxes()
        self._show_autostart_note("info")

    def save_autostart(self):
        """Remember the choice and add or remove the login entry to match."""
        state = {"enabled": bool(self.autostart_var.get()),
                 "website": bool(self.autostart_website_var.get()),
                 "server": bool(self.autostart_server_var.get())}
        try:
            self._autostart = be.save_autostart(state)
        except OSError as exc:
            self._autostart = state
            self._show_autostart_boxes()
            self._show_autostart_note("bad", f"The choice could not be saved: {exc}")
            return
        self._show_autostart_boxes()
        self._show_autostart_note("ok")

    def _show_autostart_boxes(self):
        """Grey out the two server options while autostart itself is switched off."""
        enabled = bool(self.autostart_var.get())
        for box in self._autostart_boxes:
            box.state(["!disabled"] if enabled else ["disabled"])

    def _show_autostart_note(self, kind, message=""):
        text = be.describe_autostart(self._autostart)
        if message:
            text = f"{message} {text}"
        self.autostart_note.configure(
            text=text, fg=STATUS_COLORS.get(kind, STATUS_COLORS["info"])[1])

    def _build_attention(self, page):
        """The one switch that turns desktop messages about things that need attention on or off."""
        card = ttk.Frame(page, style="Card.TFrame", padding=18)
        card.grid(row=9, column=0, sticky="ew", pady=(12, 4))
        card.columnconfigure(0, weight=1)
        ttk.Label(card, text="Tell me when something needs attention",
                  style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")
        self.attention_var = tk.BooleanVar(value=be.read_attention()["enabled"])
        ttk.Checkbutton(card, text="Show a desktop message when something needs a look",
                        variable=self.attention_var, style="Card.TCheckbutton",
                        command=self.save_attention).grid(row=1, column=0, sticky="w",
                                                         pady=(10, 0))
        self.attention_note = tk.Label(card, text="", font=FONT_SMALL, bg=CARD_BG, fg=MUTED,
                                        anchor="w", justify="left", wraplength=780)
        self.attention_note.grid(row=2, column=0, sticky="w", pady=(10, 0))
        self._show_attention_note()

    def save_attention(self):
        """Remember the switch in the app's config folder and announce anything new."""
        enabled = bool(self.attention_var.get())
        try:
            be.set_attention_enabled(enabled)
        except OSError as exc:
            self._show_attention_note(message=f"The choice could not be saved: {exc}")
            return
        self.check_attention()

    def _show_attention_note(self, message=""):
        text = be.describe_attention(self.attention_var.get())
        if message:
            text = f"{message} {text}"
        missing = not be.has_tool("notify-send")
        colour = AMBER if missing else MUTED
        self.attention_note.configure(text=text, fg=colour)

    def check_attention(self):
        """Send a desktop message for anything new that needs attention."""
        try:
            be.check_attention()
        except Exception as exc:
            self._show_attention_note(message=f"The desktop message could not be sent: {exc}")
            return
        self._show_attention_note()

    def _build_minecraft(self, page):
        """Whether the Minecraft server runs and who is on it, with a Start or Stop button."""
        self._mc_players_job = None
        self._mc_players_folder = ""
        self._mc_running = False
        self._mc_folder = ""
        self.minecraft_card = tk.Frame(page, bg=CARD_BG, highlightthickness=1,
                                      highlightbackground=BORDER)
        self.minecraft_card.grid(row=10, column=0, sticky="ew", pady=(12, 4))
        self.minecraft_card.columnconfigure(0, weight=1)
        header = tk.Frame(self.minecraft_card, bg=CARD_BG)
        header.grid(row=0, column=0, sticky="ew", padx=18, pady=(16, 0))
        header.columnconfigure(0, weight=1)
        tk.Label(header, text="Minecraft server", font=FONT_BOLD, bg=CARD_BG, fg=TEXT,
                 anchor="w").grid(row=0, column=0, sticky="w")
        self.minecraft_card_badge = make_badge(header)
        self.minecraft_card_badge.grid(row=0, column=1, sticky="e")
        self.minecraft_card_note = tk.Label(self.minecraft_card, text="", font=FONT, bg=CARD_BG,
                                           fg=MUTED, anchor="w", justify="left",
                                           wraplength=760)
        self.minecraft_card_note.grid(row=1, column=0, sticky="w", padx=18, pady=(8, 0))
        self.minecraft_card_btn = ttk.Button(self.minecraft_card, text="Start the server",
                                             style="Big.TButton",
                                             command=self.change_minecraft, state="disabled")
        self.minecraft_card_btn.grid(row=2, column=0, sticky="w", padx=18, pady=(12, 16))
        self.app.server_folder.trace_add("write", lambda *_args: self.refresh_minecraft())

    def _set_mc_badge(self, text, kind):
        paint_badge(self.minecraft_card_badge, text, kind)

    def refresh_minecraft(self):
        """Read whether the server runs, who is on it, and which folder it uses."""
        folder = os.path.expanduser(self.app.server_folder.get().strip() or "~")
        page = getattr(self.app, "pages", {}).get("server")
        running = bool(page is not None and (page.server.running or page._service_running()))
        busy = bool(page is not None and page._transitioning)
        installed = be.server_installed(folder)
        self._mc_running = running
        self._mc_folder = folder
        if running:
            self._set_mc_badge("Running", "ok")
            self.minecraft_card_btn.configure(text="Stop the server")
            self.minecraft_card_btn.state(["disabled"] if busy else ["!disabled"])
            if busy:
                self.minecraft_card_note.configure(
                    text=f"Folder: {folder}\nThe server is starting or stopping. "
                         "Please wait a moment.")
            else:
                self.minecraft_card_note.configure(
                    text=f"Folder: {folder}\nChecking who is on the server right now…")
                self._check_mc_players(folder)
        elif installed:
            self._set_mc_badge("Stopped", "info")
            self.minecraft_card_btn.configure(text="Start the server")
            self.minecraft_card_btn.state(["disabled"] if busy else ["!disabled"])
            self.minecraft_card_note.configure(
                text=f"Folder: {folder}\n"
                     + ("The server is starting or stopping. Please wait a moment." if busy
                        else "The server is stopped."))
        else:
            self._set_mc_badge("Not installed", "warn")
            self.minecraft_card_btn.configure(text="Start the server")
            self.minecraft_card_btn.state(["disabled"])
            self.minecraft_card_note.configure(
                text=f"Folder: {folder}\nThe server still has to be installed. Open "
                     "“Minecraft server” to install it.")

    def _check_mc_players(self, folder):
        if self._mc_players_job is not None:
            return
        self._mc_players_folder = folder
        job = Job(self, QuietLog(), [], lambda emit: be.online_players(folder),
                  on_finish=self._mc_players_checked, on_error=self._mc_players_failed)
        self._mc_players_job = job
        job.start()

    def _mc_players_checked(self, players):
        self._mc_players_job = None
        folder = os.path.expanduser(self.app.server_folder.get().strip() or "~")
        if not self._mc_running:
            return
        if folder != self._mc_players_folder:
            self.refresh_minecraft()
            return
        count = len(players or [])
        if count == 1:
            text = "1 player is on the server right now."
        elif count:
            text = f"{count} players are on the server right now."
        else:
            text = "Nobody is playing on the server right now."
        self.minecraft_card_note.configure(text=f"Folder: {self._mc_folder}\n{text}")

    def _mc_players_failed(self, exc):
        self._mc_players_job = None
        folder = os.path.expanduser(self.app.server_folder.get().strip() or "~")
        if not self._mc_running:
            return
        if folder != self._mc_players_folder:
            self.refresh_minecraft()
            return
        enabled, _port, _password = be.rcon_settings(self._mc_folder)
        if isinstance(exc, be.RconError) and not enabled:
            text = "Players right now cannot be checked while RCON is switched off."
        else:
            text = f"Players right now cannot be checked: {exc}"
        self.minecraft_card_note.configure(text=f"Folder: {self._mc_folder}\n{text}")

    def change_minecraft(self):
        """Do the same as the Start or Stop button on the Minecraft server page."""
        page = getattr(self.app, "pages", {}).get("server")
        if page is None or page._transitioning:
            return
        if page.server.running or page._service_running():
            page.stop()
        else:
            page.start()
        self.refresh_minecraft()

    def open_firewall(self):
        """Open the firewall page; if the firewall is not on yet, turn it on from here."""
        self.app.show_page("firewall")
        if be.firewall_enabled() is not True:
            self.app.pages["firewall"].turn_on()

    def refresh(self):
        fw = be.firewall_enabled()
        self._update_get_started(fw)
        if fw is True:
            self._set_pill("Protected", "ok")
            self.banner.configure(text="Your firewall is ON")
            self.note.configure(
                text="Strangers on the internet cannot connect to this computer. Open the "
                     "firewall page to change which programs may be reached.")
            self._set_badge(self.firewall_badge, "On", "ok")
            self.firewall_btn.configure(text="Open firewall")
        elif fw is False:
            self._set_pill("Needs attention", "bad")
            self.banner.configure(text="Your firewall is OFF")
            self.note.configure(
                text="With the firewall off, anything on the network can reach this computer. "
                     "One button turns it on.")
            self._set_badge(self.firewall_badge, "Off", "bad")
            self.firewall_btn.configure(text="Turn the firewall on")
        else:
            self._set_pill("Not checked yet", "info")
            self.banner.configure(text="Let's keep this computer safe")
            self.note.configure(
                text="Choose a button below — each one does a job and tells you the result in "
                     "plain words.")
            self._set_badge(self.firewall_badge, "Unknown", "info")
            self.firewall_btn.configure(text="Open firewall")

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

        server_page = self.app.pages.get("server")
        server_running = bool(server_page is not None and server_page.server.running)
        self._set_badge(self.server_badge, "Running" if server_running else "Stopped",
                        "ok" if server_running else "info")

        security_page = self.app.pages.get("security")
        results = getattr(security_page, "_results", None) if security_page is not None else None
        if results:
            score = be.security_score(results)
            kind = "ok" if score >= 85 else ("warn" if score >= 60 else "bad")
            self._set_badge(self.security_badge, f"{score} / 100", kind)
        else:
            self._set_badge(self.security_badge, "Not checked", "info")

        self.storage.refresh()
        self.refresh_backup()
        self.check_updates()
        self._show_attention_note()
        self._show_auto_update_note()
        self.refresh_minecraft()

    def refresh_backup(self):
        """The Backups card turns amber while there is no fresh backup."""
        info = be.backup_reminder()
        if info["needed"]:
            bg, fg = STATUS_COLORS["warn"]
            self.backup_card.configure(bg=bg, highlightbackground=fg)
            self.backup_title.configure(bg=bg, fg=fg)
            self.backup_note.configure(bg=bg, fg=fg, text=info["text"])
        else:
            self.backup_card.configure(bg=CARD_BG, highlightbackground=BORDER)
            self.backup_title.configure(bg=CARD_BG, fg=TEXT)
            self.backup_note.configure(bg=CARD_BG, fg=MUTED, text=info["text"])
        self.backup_now_btn.state(["disabled"] if self._backing_up else ["!disabled"])

    def back_up_now(self):
        """Make a backup the same way the Backups page does, with the folders kept there."""
        if self._backing_up:
            return
        site = os.path.expanduser(self.app.site_folder.get().strip() or "~")
        server = os.path.expanduser(self.app.server_folder.get().strip() or "~")
        page = getattr(self.app, "pages", {}).get("server")
        running = bool(page is not None and page.server.running)
        self._backing_up = True
        self.backup_now_btn.state(["disabled"])
        self.backup_note.configure(text="Saving your website and your Minecraft world…")

        def work(emit):
            if running:
                emit("The Minecraft server is still running, so its world can change while it "
                     "is copied. Stop the server first for a completely still copy.")
            return be.create_backup(site, server, emit)

        Job(self, QuietLog(), [], work, on_finish=self._backup_made,
            on_error=self._backup_failed).start()

    def _backup_made(self, path):
        self._backing_up = False
        self.refresh_backup()
        if not path:
            self.backup_note.configure(text="The backup could not be made. Try again.")

    def _backup_failed(self, exc):
        self._backing_up = False
        self.refresh_backup()
        self.backup_note.configure(text=f"The backup could not be made: {exc}")

    def check_updates(self, force=False):
        """Ask GitHub which version is newest; at most once a day unless force is set."""
        if self._update_job is not None:
            return
        self.update_check_btn.state(["disabled"])
        self.update_download_btn.state(["disabled"])
        self._set_update_badge("Checking…", "info")
        if not force:
            self.update_var.set("Comparing this copy with the newest version on GitHub…")
        job = Job(self, QuietLog(), [],
                  lambda emit: be.check_for_update(emit, force=force),
                  on_finish=self._updates_checked, on_error=self._updates_failed)
        self._update_job = job
        job.start()

    def _updates_checked(self, info):
        self._update_job = None
        self._update_info = info
        self.update_check_btn.state(["!disabled"])
        when = be.format_time(info["checked_at"])
        if not info["newer"]:
            self._set_update_badge("Up to date", "ok")
            self.update_var.set(
                f"This copy is version {info['current']}. The newest version on GitHub is "
                f"{info['latest']}, so this copy is up to date. Checked {when}.")
            self.update_download_btn.state(["disabled"])
            self.update_download_btn.grid_remove()
            return
        self._set_update_badge("New version ready", "warn")
        released = be.release_date(info["date"])
        text = (f"This copy is version {info['current']}. The newest version on GitHub is "
                f"{info['latest']}")
        text += f", released on {released}. " if released else ". "
        text += f"Checked {when}."
        if self._downloaded:
            text += f" It has been downloaded to {self._downloaded}."
        if not info["deb_url"]:
            text += " That release has no installer file to download; open its page on GitHub."
        self.update_var.set(text)
        if info["deb_url"]:
            self.update_download_btn.grid()
            self.update_download_btn.state(["!disabled"])
        else:
            self.update_download_btn.grid_remove()
        if be.should_auto_update(info):
            self.auto_update_now(info)

    def _updates_failed(self, exc):
        self._update_job = None
        self.update_check_btn.state(["!disabled"])
        self.update_download_btn.state(["disabled"])
        self.update_download_btn.grid_remove()
        self._set_update_badge("Could not check", "info")
        self.update_var.set(f"The newest version could not be looked up: {exc}")

    def _set_update_badge(self, text, kind):
        paint_badge(self.update_badge, text, kind)

    def download_update(self):
        info = self._update_info
        if not info or not info.get("deb_url"):
            return
        self.update_download_btn.state(["disabled"])
        self.update_check_btn.state(["disabled"])
        self.update_var.set(f"Downloading version {info['latest']} into your Downloads folder…")
        Job(self, QuietLog(), [],
            lambda emit: be.download_update(info["deb_url"], info["deb_name"], emit),
            on_finish=self._update_downloaded, on_error=self._update_download_failed).start()

    def _update_downloaded(self, path):
        self._downloaded = path
        self.update_check_btn.state(["!disabled"])
        self.update_download_btn.state(["!disabled"])
        folder = os.path.dirname(path)
        self.update_var.set(
            f"Version {self._update_info['latest']} is saved as {path}, and the folder is open. "
            "Open the file and your computer's package installer will offer to install it.")
        try:
            be.open_folder(folder)
        except Exception as exc:
            self.update_var.set(
                f"Version {self._update_info['latest']} is saved in {folder}, but the folder "
                f"could not be opened: {exc}")

    def _update_download_failed(self, exc):
        self.update_check_btn.state(["!disabled"])
        self.update_download_btn.state(["!disabled"])
        self.update_var.set(f"The new version could not be downloaded: {exc}")

    def save_auto_update(self):
        """Remember the switch, which says whether a new version installs itself."""
        try:
            be.set_auto_update_enabled(bool(self.auto_update_var.get()))
        except OSError as exc:
            self._show_auto_update_note(f"The choice could not be saved: {exc}")
            return
        self._show_auto_update_note()
        if self.auto_update_var.get() and self._update_info:
            info = self._update_info
            if info.get("newer") and be.should_auto_update(info):
                self.auto_update_now(info)

    def _show_auto_update_note(self, message=""):
        text = be.describe_auto_update(bool(self.auto_update_var.get()), self._started_version)
        if message:
            text = f"{message} {text}"
        colour = STATUS_COLORS["bad"][1] if message else MUTED
        self.auto_update_note.configure(text=text, fg=colour)

    def auto_update_now(self, info):
        """Download the new release and install it, as the switch on this card asks."""
        if self._auto_running:
            return
        self._auto_running = True
        try:
            be.mark_auto_update_tried(info["latest"])
        except OSError:
            pass
        self._set_update_badge("Updating…", "warn")
        self.update_download_btn.state(["disabled"])
        self.update_check_btn.state(["disabled"])
        self.update_var.set(f"Downloading version {info['latest']} and installing it. Your "
                            "computer will ask for the administrator password.")

        def work(emit):
            path = be.download_update(info["deb_url"], info["deb_name"], emit)
            return be.install_update(path, emit)

        Job(self, QuietLog(), [], work, on_finish=self._auto_update_installed,
            on_error=self._auto_update_failed).start()

    def _auto_update_installed(self, version):
        self._auto_running = False
        try:
            be.record_auto_update(version=version)
        except OSError:
            pass
        self._show_auto_update_note()
        self.update_check_btn.state(["!disabled"])
        self.update_download_btn.grid_remove()
        self._set_update_badge("Updated", "ok")
        self.update_var.set(f"Version {version} is installed. Close m73mz and open it again to "
                            "use it.")
        if be.notifications_available():
            try:
                be.send_notification("m73mz is up to date",
                                     f"Version {version} is installed. Open m73mz again to use it.")
            except Exception:
                pass

    def _auto_update_failed(self, exc):
        self._auto_running = False
        try:
            be.record_auto_update(error=str(exc))
        except OSError:
            pass
        self._show_auto_update_note()
        self.update_check_btn.state(["!disabled"])
        self.update_download_btn.state(["!disabled"])
        self._set_update_badge("Update failed", "bad")
        latest = (self._update_info or {}).get("latest", "")
        name = f"Version {latest}" if latest else "The new version"
        self.update_var.set(f"{name} could not be installed: {exc}")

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
        self.badge = make_badge(row, font=FONT_BOLD, padx=14, pady=8)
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

        ttk.Label(adv, text="Source IP address or CIDR:", style="Card.TLabel").grid(
            row=5, column=0, sticky="w", pady=(12, 0))
        self.source = tk.StringVar(value="")
        self.source_entry = ttk.Entry(adv, textvariable=self.source, width=38)
        self.source_entry.grid(row=5, column=1, columnspan=2, sticky="w", padx=(10, 0),
                               pady=(12, 0))
        self.source_add_btn = ttk.Button(adv, text="Add address rule",
                                         command=self.add_source_rule)
        self.source_add_btn.grid(row=6, column=0, sticky="w", pady=(10, 0))

        rules_card = ttk.Frame(self.body, style="Card.TFrame", padding=(16, 12))
        rules_card.grid(row=3, column=0, sticky="ew", pady=(16, 0))
        rules_card.columnconfigure(0, weight=1)
        ttk.Label(rules_card, text="Rules your firewall has", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        rule_buttons = ttk.Frame(rules_card, style="CardInner.TFrame")
        rule_buttons.grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.rules_btn = ttk.Button(rule_buttons, text="Look at the rules",
                                     command=self.read_rules)
        self.rules_btn.grid(row=0, column=0)
        self.remove_rule_btn = ttk.Button(rule_buttons, text="Remove selected",
                                           command=self.remove_rule, state="disabled")
        self.remove_rule_btn.grid(row=0, column=1, padx=(8, 0))

        self.rules_var = tk.StringVar(
            value="Press “Look at the rules” to see them. Your password will be asked for.")
        ttk.Label(rules_card, textvariable=self.rules_var, style="CardMuted.TLabel",
                  wraplength=760, justify="left").grid(row=2, column=0, sticky="w", pady=(8, 0))

        self.rules = ttk.Treeview(rules_card, columns=("action", "port", "protocol", "from",
                                                        "removable"),
                                    show="headings", height=4, selectmode="browse")
        for column, heading, width in (("action", "What it does", 170),
                                        ("port", "Port", 100),
                                        ("protocol", "Protocol", 90),
                                        ("from", "Where it applies", 210),
                                        ("removable", "Remove here", 140)):
            self.rules.heading(column, text=heading)
            self.rules.column(column, width=width, anchor="w")
        self.rules.grid(row=3, column=0, sticky="ew", pady=(8, 0))
        self.rules.bind("<<TreeviewSelect>>", lambda _event: self._update_rule_buttons())
        self._rules = {}

    def _action_buttons(self):
        return [self.on_btn, self.off_btn, self.apply_btn, self.add_btn, self.delete_btn,
                self.source_add_btn]

    def _rule_buttons(self):
        return [self.rules_btn, self.remove_rule_btn]

    def _selected_rule(self):
        selection = self.rules.selection()
        if not selection:
            return None
        return self._rules.get(selection[0])

    def _update_rule_buttons(self):
        rule = self._selected_rule()
        self.remove_rule_btn.state(
            ["!disabled"] if rule and rule.get("number") else ["disabled"])

    def read_rules(self):
        self.run_job(be.firewall_rules, self._rule_buttons(),
                     "Reading the firewall rules… Please enter your password if asked.",
                     on_finish=self._show_rules)

    def _show_rules(self, status, message=None):
        for item in self.rules.get_children():
            self.rules.delete(item)
        self._rules = {}
        default = status.get("default") or ""
        rules = status.get("rules") or []
        if default:
            iid = self.rules.insert("", "end", values=(
                "Default policy", "—", "—", default, "No — ufw keeps it"))
            self._rules[iid] = {"number": None}
        for rule in rules:
            iid = self.rules.insert("", "end", values=(
                rule["action"], rule["port"], rule["protocol"], rule["from"], "Yes"))
            self._rules[iid] = rule
        if not default and not rules:
            self.rules_var.set("The firewall is off, so ufw is not showing any rules. "
                               "Turn it on to see them.")
            self.set_status(message or "The firewall is off, so there are no rules to show.", "warn")
        else:
            word = "rule" if len(rules) == 1 else "rules"
            self.rules_var.set(f"Showing {len(rules)} {word} of ufw. Rules ufw keeps by itself "
                               "are marked as not removable here.")
            if message:
                self.set_status(message, "ok")
            elif rules:
                self.set_status(f"These are the {len(rules)} {word} your firewall has.", "ok")
            else:
                self.set_status("Your firewall has no rules of its own yet.", "info")
        self._update_rule_buttons()

    def remove_rule(self):
        rule = self._selected_rule()
        if not rule or not rule.get("number"):
            return
        shown = "{} {}/{}\nfrom {}".format(rule["action"], rule["port"], rule["protocol"],
                                           rule["from"])
        if not messagebox.askyesno(
                "Remove this rule?",
                f"This rule will be removed from the firewall:\n\n{shown}\n\nRemove it?"):
            return
        number = rule["number"]
        self.run_job(lambda emit: be.firewall_remove_rule(number, emit),
                     self._rule_buttons(),
                     "Removing the rule… Please enter your password if asked.",
                     on_finish=self._after_remove)

    def _after_remove(self, status):
        self._show_rules(status, message="The rule was removed. The list above is the new one.")

    def refresh(self):
        state = be.firewall_enabled()
        if state is True:
            paint_badge(self.badge, "Firewall is ON", "ok")
            self.on_btn.state(["disabled"])
            self.off_btn.state(["!disabled"])
            self.set_status("Your firewall is on. Your computer is protected.", "ok")
        elif state is False:
            paint_badge(self.badge, "Firewall is OFF", "bad")
            self.on_btn.state(["!disabled"])
            self.off_btn.state(["disabled"])
            self.set_status("Your firewall is off. Press “Turn firewall on” to protect this computer.",
                            "bad")
        else:
            paint_badge(self.badge, "Status unknown", "info")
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

    def add_source_rule(self):
        action = self.ACTION_MAP.get(self.action.get(), "allow")
        proto = self.PROTO_MAP.get(self.proto.get(), "tcp")
        try:
            rule = be.firewall_source_rule(action, self.port.get(), proto, self.source.get())
        except ValueError as exc:
            self.set_status(str(exc), "warn")
            return
        if not messagebox.askyesno(
                "Add this address rule?",
                "This exact rule will be added to the firewall:\n\n"
                f"{rule['command']}\n\nAdd it?"):
            return
        self.run_job(
            lambda emit: be.firewall_add_source_rule(
                rule["action"], rule["port"], rule["protocol"], rule["source"], emit),
            self._action_buttons(),
            "Adding the address rule… Please enter your password if asked.",
            on_finish=self._after_source_rule)

    def _after_source_rule(self, status):
        self._show_rules(status, message="The address rule was added. The rules above are refreshed.")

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


class ScrollArea(ttk.Frame):
    """A vertical scrolling area: add widgets to .inner."""

    def __init__(self, master):
        super().__init__(master)
        self.canvas = tk.Canvas(self, bg=BG, highlightthickness=0, borderwidth=0, height=340)
        scroll = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = ttk.Frame(self.canvas)
        self.inner.columnconfigure(0, weight=1)
        window = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self._window = window
        self.canvas.configure(yscrollcommand=scroll.set)
        self.canvas.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        self.inner.bind("<Configure>",
                        lambda _event: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>",
                         lambda event: self.canvas.itemconfigure(self._window, width=event.width))

    def bind_wheel(self):
        """Let the mouse wheel scroll this area wherever the pointer is inside it."""
        self._bind_wheel(self)

    def _bind_wheel(self, widget):
        for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            widget.bind(sequence, self._scroll)
        for child in widget.winfo_children():
            self._bind_wheel(child)

    def _scroll(self, event):
        if event.num == 4:
            step = -1
        elif event.num == 5:
            step = 1
        else:
            step = -1 if event.delta > 0 else 1
        self.canvas.yview_scroll(step, "units")

    def clear(self):
        for child in self.inner.winfo_children():
            child.destroy()


class SecurityPage(BasePage):
    """One-click hardening checkup with a score and a Fix button per item."""

    LABELS = {be.PASS: ("Pass", "ok"), be.WARN: ("Warning", "warn"), be.FAIL: ("Fail", "bad")}

    def __init__(self, master, app):
        super().__init__(master, app, "Security checkup",
                         "Checks the important protections on this computer and scores them. "
                         "Press the button to start — it takes a few seconds.")
        self.rowconfigure(2, weight=1)
        self.rowconfigure(5, weight=0)
        self.body.grid_configure(sticky="nsew")
        self.body.rowconfigure(2, weight=1)
        self._results = []
        self._ssh_choice = False
        self._intrusion = None
        self._report_path = None
        self._save_after_check = False

        top = ttk.Frame(self.body)
        top.grid(row=0, column=0, sticky="ew")
        self.check_btn = ttk.Button(top, text="Check this computer", style="Primary.TButton",
                                    command=self.check)
        self.check_btn.grid(row=0, column=0)
        self.score_var = tk.StringVar(value="Not checked yet")
        self.score_label = tk.Label(top, textvariable=self.score_var, font=FONT_BOLD,
                                    padx=18, pady=10, bg=STATUS_COLORS["info"][0], fg=TEXT,
                                    highlightthickness=1,
                                    highlightbackground=STATUS_BORDERS["info"])
        self.score_label.grid(row=0, column=1, padx=(16, 0), sticky="w")

        report_row = ttk.Frame(self.body)
        report_row.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        self.report_btn = ttk.Button(report_row, text="Save a report", style="Big.TButton",
                                      command=self.save_report)
        self.report_btn.grid(row=0, column=0)
        self.open_report_btn = ttk.Button(report_row, text="Open the report",
                                           command=self.open_report, state="disabled")
        self.open_report_btn.grid(row=0, column=1, padx=(10, 0))
        self.open_report_btn.grid_remove()
        self.report_var = tk.StringVar(value="")
        ttk.Label(report_row, textvariable=self.report_var, style="Muted.TLabel",
                  wraplength=360, justify="left").grid(row=0, column=2, padx=(12, 0), sticky="w")

        self.scroll = ScrollArea(self.body)
        self.scroll.grid(row=2, column=0, sticky="nsew", pady=(16, 0))
        self.set_status("Press “Check this computer” to see how safe this computer is.", "info")
        self._render()

    def on_show(self):
        self._update_preview()
        self._update_integrity_summary()
        self._refresh_intrusion_view()
        self._refresh_ssh_panel()
        self._refresh_recent_ssh_logins()

    def save_report(self):
        """Save the report into the home folder; without a checkup, run one first."""
        self._report_path = None
        self.report_var.set("")
        self.open_report_btn.state(["disabled"])
        self.open_report_btn.grid_remove()
        if not self._results:
            self._save_after_check = True
            self.check()
            return
        self._write_report()

    def _write_report(self):
        backups = be.list_backups()
        findings = dict(self.app.findings)
        try:
            path = be.save_security_report(self._results, findings, backups)
        except OSError as exc:
            self.set_status(f"The report could not be saved: {exc}", "bad")
            return
        self._report_path = path
        self.report_var.set(f"Saved in your home folder as {os.path.basename(path)}")
        self.open_report_btn.grid()
        self.open_report_btn.state(["!disabled"])
        self.set_status(f"The report was saved as {path}. Send that file to your helper, or "
                        "press “Open the report” to read it. It has no passwords in it.", "ok")

    def open_report(self):
        if not self._report_path:
            return
        try:
            be.open_file(self._report_path)
        except Exception as exc:
            self.set_status(f"The report could not be opened: {exc}", "bad")

    def _build_recent_ssh_logins(self):
        card = ttk.Frame(self.scroll.inner, style="Card.TFrame", padding=14)
        card.grid(row=4, column=0, sticky="ew", pady=(0, 12))
        card.columnconfigure(0, weight=1)
        heading = ttk.Frame(card, style="CardInner.TFrame")
        heading.grid(row=0, column=0, sticky="ew")
        heading.columnconfigure(0, weight=1)
        ttk.Label(heading, text="Recent SSH logins", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        self.ssh_log_refresh_btn = ttk.Button(
            heading, text="Refresh", command=self._refresh_recent_ssh_logins)
        self.ssh_log_refresh_btn.grid(row=0, column=1, sticky="e")
        ttk.Label(card, style="CardMuted.TLabel", wraplength=540, justify="left",
                  text="Recent successful and failed remote logins. Passwords and key details "
                       "are never shown.").grid(row=1, column=0, sticky="w", pady=(4, 8))

        table = ttk.Frame(card, style="CardInner.TFrame")
        table.grid(row=2, column=0, sticky="ew")
        table.columnconfigure(0, weight=1)
        self.ssh_logins = ttk.Treeview(
            table, columns=("time", "username", "address", "result"), show="headings",
            height=6, selectmode="browse")
        for column, title, width in (("time", "Time", 170), ("username", "Username", 130),
                                     ("address", "Source address", 210), ("result", "Result", 100)):
            self.ssh_logins.heading(column, text=title)
            self.ssh_logins.column(column, width=width, anchor="w")
        scroll = ttk.Scrollbar(table, orient="vertical", command=self.ssh_logins.yview)
        self.ssh_logins.configure(yscrollcommand=scroll.set)
        self.ssh_logins.grid(row=0, column=0, sticky="ew")
        scroll.grid(row=0, column=1, sticky="ns")
        self.ssh_log_status = tk.StringVar(value="")
        ttk.Label(card, textvariable=self.ssh_log_status, style="CardMuted.TLabel",
                  wraplength=540, justify="left").grid(row=3, column=0, sticky="w", pady=(6, 0))
        self._refresh_recent_ssh_logins()

    def _refresh_recent_ssh_logins(self):
        if not hasattr(self, "ssh_logins"):
            return
        self.ssh_log_refresh_btn.state(["disabled"])
        self.ssh_log_status.set("Reading the system authentication log…")
        self.ssh_logins.delete(*self.ssh_logins.get_children())
        try:
            report = be.recent_ssh_logins()
        except Exception:
            report = {"available": False,
                      "message": "The system authentication log is unavailable because it "
                                 "could not be read.",
                      "attempts": []}
        if not report.get("available"):
            self.ssh_log_status.set(report.get(
                "message", "The system authentication log could not be read."))
        else:
            for item in report.get("attempts") or []:
                self.ssh_logins.insert(
                    "", "end", values=(item["time"], item["username"], item["address"],
                                        item["result"]))
            self.ssh_log_status.set(report.get("message") or
                                    "No recent SSH login attempts were found.")
        self.ssh_log_refresh_btn.state(["!disabled"])

    def _build_ssh_keys(self):
        card = ttk.Frame(self.scroll.inner, style="Card.TFrame", padding=14)
        card.grid(row=3, column=0, sticky="ew", pady=(0, 12))
        card.columnconfigure(0, weight=1)
        ttk.Label(card, text="Only people I choose", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        ttk.Label(card, style="CardMuted.TLabel", wraplength=540, justify="left",
                  text="Lets you log in to this computer from another computer with a key "
                       "instead of a password.").grid(row=1, column=0, sticky="w", pady=(4, 8))
        self.ssh_var = tk.StringVar(value="")
        ttk.Label(card, textvariable=self.ssh_var, style="CardMuted.TLabel", wraplength=540,
                  justify="left").grid(row=2, column=0, sticky="w", pady=(0, 6))

        first = ttk.Frame(card, style="CardInner.TFrame")
        first.grid(row=3, column=0, sticky="w")
        self.keys_only_btn = ttk.Button(first, text="Allow only keys, no passwords",
                                         command=self.use_only_keys)
        self.keys_only_btn.grid(row=0, column=0)
        self.make_key_btn = ttk.Button(first, text="Create a key for this computer",
                                        command=self.create_key)
        self.make_key_btn.grid(row=0, column=1, padx=(10, 0))

        self.ssh_keys = ttk.Treeview(card, columns=("comment", "type"), show="headings",
                                      height=3, selectmode="browse")
        for column, heading, width in (("comment", "Comment", 360), ("type", "Kind of key", 150)):
            self.ssh_keys.heading(column, text=heading)
            self.ssh_keys.column(column, width=width, anchor="w")
        self.ssh_keys.grid(row=4, column=0, sticky="ew", pady=(8, 0))
        self.ssh_keys.bind("<<TreeviewSelect>>", lambda _event: self._update_ssh_buttons())

        second = ttk.Frame(card, style="CardInner.TFrame")
        second.grid(row=5, column=0, sticky="w", pady=(8, 0))
        self.remove_key_btn = ttk.Button(second, text="Remove chosen key",
                                          command=self.remove_key, state="disabled")
        self.remove_key_btn.grid(row=0, column=0)
        self.password_btn = ttk.Button(second, text="Switch password login back on",
                                        command=self.allow_passwords, state="disabled")
        self.password_btn.grid(row=0, column=1, padx=(10, 0))

        self._ssh_keys_rows = {}
        self._ssh_installed = False
        self._ssh_password_auth = None
        self._ssh_has_own_key = False
        self._refresh_ssh_panel()

    def _ssh_buttons(self):
        return [self.keys_only_btn, self.make_key_btn, self.remove_key_btn, self.password_btn]

    def _refresh_ssh_panel(self):
        installed, _root, password_auth = be.ssh_login_settings()
        keys = be.authorized_keys()
        own = be.find_own_key()
        for item in self.ssh_keys.get_children():
            self.ssh_keys.delete(item)
        self._ssh_keys_rows = {}
        for key in keys:
            iid = self.ssh_keys.insert("", "end", values=(
                key["comment"] or "(no comment)", key["type"]))
            self._ssh_keys_rows[iid] = key
        if not installed:
            self.ssh_var.set("Remote login (SSH) is not installed on this computer, so nobody "
                             "can log in from another computer yet.")
        else:
            count = len(keys)
            word = "key" if count == 1 else "keys"
            if password_auth == "no":
                text = (f"Password logins are off. Only the {count} {word} in the list can log "
                        "in." if count else
                        "Password logins are off, but no key can log in. Create a key for this "
                        "computer first.")
            else:
                text = (f"Password logins are on. {count} {word} can also log in without a "
                        "password." if count else
                        "Password logins are on. No key can log in yet.")
            text += (" This computer has its own key." if own else
                     " This computer has no key of its own yet.")
            self.ssh_var.set(text)
        self._ssh_installed = installed
        self._ssh_password_auth = password_auth
        self._ssh_has_own_key = own is not None
        self._update_ssh_buttons()

    def _update_ssh_buttons(self):
        installed = self._ssh_installed
        self.keys_only_btn.state(
            ["!disabled"] if installed and self._ssh_password_auth != "no" else ["disabled"])
        self.make_key_btn.state(
            ["!disabled"] if installed and not self._ssh_has_own_key else ["disabled"])
        self.password_btn.state(
            ["!disabled"] if installed and self._ssh_password_auth == "no" else ["disabled"])
        self.remove_key_btn.state(
            ["!disabled"] if installed and self.ssh_keys.selection() else ["disabled"])

    def use_only_keys(self):
        self.run_job(be.ssh_keys_only, self._ssh_buttons(),
                     "Turning off password logins… Please enter your password if asked.",
                     on_finish=self._ssh_changed, on_error=self._ssh_failed)

    def allow_passwords(self):
        if not messagebox.askyesno(
                "Switch password login back on?",
                "People will again be able to log in from another computer with the password "
                "of a user on this computer, not only with a key.\n\nSwitch it back on?"):
            return
        self.run_job(be.ssh_passwords_again, self._ssh_buttons(),
                     "Switching password login back on… Please enter your password if asked.",
                     on_finish=self._ssh_changed, on_error=self._ssh_failed)

    def create_key(self):
        self.run_job(be.create_own_key, self._ssh_buttons(),
                     "Making a key for this computer… Please enter your password if asked.",
                     on_finish=self._ssh_key_made, on_error=self._ssh_failed)

    def _ssh_key_made(self, paths):
        self._refresh_ssh_panel()
        self.set_status(f"A key was made for this computer ({paths[0]}) and added to the list "
                        "of keys that may log in.", "ok")

    def remove_key(self):
        selection = self.ssh_keys.selection()
        if not selection or selection[0] not in self._ssh_keys_rows:
            return
        key = self._ssh_keys_rows[selection[0]]
        label = key["comment"] or "this key"
        question = f"The key “{label}” will no longer be able to log in to this computer."
        if self._ssh_password_auth == "no" and len(self._ssh_keys_rows) == 1:
            question += ("\n\nIt is the last key and password logins are off, so after this "
                         "only a key you add another way can log in.")
        question += "\n\nRemove it?"
        if not messagebox.askyesno("Remove this key?", question):
            return
        self.run_job(lambda emit: be.remove_authorized_key(key["key"], emit),
                     self._ssh_buttons(),
                     "Removing the key… Please enter your password if asked.",
                     on_finish=self._ssh_key_removed, on_error=self._ssh_failed)

    def _ssh_key_removed(self, _result):
        self._refresh_ssh_panel()
        self.set_status("The key was removed. It can no longer log in to this computer.", "ok")

    def _ssh_changed(self, backup):
        self._refresh_ssh_panel()
        self.show_details(True)
        self.set_status(
            "Done. Restart the remote login service (sudo systemctl restart ssh) for the "
            f"change to apply. The old settings were kept as {backup}.", "ok")

    def _ssh_failed(self, exc):
        self.show_details(True)
        self.set_status(f"That did not work: {exc}", "bad")

    def _preset_ports(self):
        try:
            website_page = self.app.pages["website"]
            server_page = self.app.pages["server"]
        except (KeyError, AttributeError):
            raise ValueError("The website and Minecraft server pages are not ready yet.")
        text = website_page.port_var.get().strip() or "8000"
        try:
            website = int(text)
        except ValueError:
            raise ValueError("The website port is not a number. Change it on the My website page.")
        folder = server_page._server_folder()
        _enabled, rcon, _password = be.rcon_settings(folder)
        return website, be.server_port(folder), rcon

    def _build_preset(self):
        card = ttk.Frame(self.scroll.inner, style="Card.TFrame", padding=14)
        card.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        card.columnconfigure(0, weight=1)
        ttk.Label(card, text="Hosting firewall preset", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        ttk.Label(card, style="CardMuted.TLabel", wraplength=540, justify="left",
                  text="Opens only the ports your website and Minecraft server use, and blocks "
                       "everything else coming in from other computers.").grid(
            row=1, column=0, sticky="w", pady=(4, 8))
        self.ssh_var = tk.BooleanVar(value=self._ssh_choice)
        ttk.Checkbutton(card, text="Also allow SSH logins on port 22", style="Card.TCheckbutton",
                        variable=self.ssh_var, command=self._ssh_toggled).grid(
            row=2, column=0, sticky="w")
        ttk.Label(card, text="Rules that will be added:", style="RowTitle.TLabel").grid(
            row=3, column=0, sticky="w", pady=(10, 4))
        self._preview_box = tk.Listbox(card, height=7, font=FONT_SMALL, activestyle="none",
                                        exportselection=False, relief="flat", bg="#f8fafc",
                                        highlightthickness=1, highlightbackground=BORDER,
                                        selectbackground=BLUE_SOFT, selectforeground=TEXT)
        self._preview_box.grid(row=4, column=0, sticky="ew")
        self._ports_var = tk.StringVar(value="")
        ttk.Label(card, textvariable=self._ports_var, style="CardMuted.TLabel").grid(
            row=5, column=0, sticky="w", pady=(6, 0))
        self._preset_btn = ttk.Button(card, text="Apply these firewall rules",
                                       style="Primary.TButton", command=self.apply_preset)
        self._preset_btn.grid(row=6, column=0, sticky="w", pady=(10, 0))
        self._update_preview()

    def _build_integrity(self):
        card = ttk.Frame(self.scroll.inner, style="Card.TFrame", padding=14)
        card.grid(row=2, column=0, sticky="ew", pady=(0, 12))
        card.columnconfigure(0, weight=1)
        ttk.Label(card, text="File integrity check", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        ttk.Label(card, style="CardMuted.TLabel", wraplength=540, justify="left",
                  text="Remembers what the files in your website and Minecraft server folders "
                       "look like, so a file that was added, removed or changed shows up here.").grid(
            row=1, column=0, sticky="w", pady=(4, 8))

        buttons = ttk.Frame(card, style="CardInner.TFrame")
        buttons.grid(row=2, column=0, sticky="w")
        self.baseline_btn = ttk.Button(buttons, text="Remember how the files are now",
                                        command=self.remember_files)
        self.baseline_btn.grid(row=0, column=0)
        self.verify_btn = ttk.Button(buttons, text="Check for changes", command=self.verify_files)
        self.verify_btn.grid(row=0, column=1, padx=(10, 0))
        self.accept_btn = ttk.Button(buttons, text="Accept the current state",
                                      command=self.accept_files, state="disabled")
        self.accept_btn.grid(row=0, column=2, padx=(10, 0))

        self.integrity_var = tk.StringVar(value="")
        ttk.Label(card, textvariable=self.integrity_var, style="CardMuted.TLabel",
                  wraplength=540, justify="left").grid(row=3, column=0, sticky="w", pady=(10, 0))

        self.changes = ttk.Treeview(card, columns=("folder", "file", "change"),
                                     show="headings", height=6, selectmode="browse")
        for column, heading, width in (("folder", "Folder", 150), ("file", "File", 330),
                                        ("change", "What happened", 150)):
            self.changes.heading(column, text=heading)
            self.changes.column(column, width=width)
        self.changes.tag_configure("warn", foreground="#a05a00")
        self.changes.grid(row=4, column=0, sticky="ew", pady=(8, 0))
        self.changes.grid_remove()
        self._update_integrity_summary()

    def _update_integrity_summary(self):
        summary = be.integrity_summary()
        if summary is None:
            self.integrity_var.set("Nothing is remembered yet. Press “Remember how the files "
                                   "are now” to start.")
        else:
            made, folders, files = summary
            self.integrity_var.set(f"Remembered on {made or 'an earlier day'}: {files} "
                                   f"file{'s' if files != 1 else ''} in {folders} "
                                   f"folder{'s' if folders != 1 else ''}.")

    def _integrity_folders(self):
        site, server = self._folders()
        folders = []
        for folder in (site, server):
            path = os.path.abspath(os.path.expanduser(folder))
            if os.path.isdir(path) and path not in folders:
                folders.append(path)
        return folders

    def _integrity_buttons(self):
        return [self.baseline_btn, self.verify_btn, self.accept_btn, self.check_btn]

    def _integrity_ready(self):
        folders = self._integrity_folders()
        if not folders:
            self.set_status("There is no folder to check yet. Choose your website folder or "
                            "your Minecraft server folder first.", "warn")
            return None
        return folders

    def remember_files(self):
        folders = self._integrity_ready()
        if folders is None:
            return
        self._clear_changes()
        self.run_job(lambda emit: be.build_integrity_baseline(folders, emit),
                     self._integrity_buttons(),
                     "Remembering how your files look now… Please wait.",
                     on_finish=self._remembered)

    def _remembered(self, _state):
        self._update_integrity_summary()
        self.accept_btn.state(["disabled"])
        self.set_status("Saved. From now on “Check for changes” compares your files with "
                        "this.", "ok")

    def accept_files(self):
        if not messagebox.askyesno(
                "Accept the current state?",
                "The files will be remembered as they are now.\n\n"
                "Do this only when the changes above are ones you expected."):
            return
        self.remember_files()

    def verify_files(self):
        folders = self._integrity_ready()
        if folders is None:
            return
        if be.integrity_summary() is None:
            self.set_status("Press “Remember how the files are now” first, so there is "
                            "something to compare with.", "warn")
            return
        self.run_job(lambda emit: be.integrity_changes(folders, emit),
                     self._integrity_buttons(),
                     "Comparing your files with what was remembered… Please wait.",
                     on_finish=self._changes_found)

    def _clear_changes(self):
        for item in self.changes.get_children():
            self.changes.delete(item)
        self.changes.grid_remove()
        self.accept_btn.state(["disabled"])

    def _changes_found(self, changes):
        self._clear_changes()
        if not changes:
            self.set_status("No changes: every file is exactly as it was remembered.", "ok")
            return
        home = os.path.expanduser("~")
        for change in changes:
            self.changes.insert("", "end", tags=("warn",), values=(
                change["folder"].replace(home, "~"),
                change["path"],
                {"added": "Added", "removed": "Removed",
                 "changed": "Changed"}.get(change["kind"], change["kind"])))
        self.changes.grid()
        self.accept_btn.state(["!disabled"])
        count = len(changes)
        self.set_status(
            f"{count} file{'s' if count != 1 else ''} differ from what was remembered. Look "
            "at the list, and press “Accept the current state” if the changes are expected.",
            "warn")

    def _ssh_toggled(self):
        self._ssh_choice = self.ssh_var.get()
        self._update_preview()

    def _update_preview(self):
        self._preview_box.delete(0, "end")
        try:
            website, minecraft, rcon = self._preset_ports()
            steps = be.hosting_preset_commands(website, minecraft, rcon, self._ssh_choice)
        except ValueError as exc:
            self._ports_var.set("")
            self._preview_box.insert("end", str(exc))
            return
        self._ports_var.set(f"Website port {website} · Minecraft port {minecraft} · "
                            f"RCON port {rcon}")
        for number, (description, _args) in enumerate(steps, 1):
            self._preview_box.insert("end", f"{number}. {description}")

    def apply_preset(self):
        try:
            website, minecraft, rcon = self._preset_ports()
            be.hosting_preset_commands(website, minecraft, rcon, self._ssh_choice)
        except ValueError as exc:
            self.set_status(str(exc), "warn")
            return
        if not be.find_tool("ufw"):
            self.set_status("The firewall program (ufw) is not installed. Install it with: "
                            "sudo apt install ufw", "bad")
            return
        allow_ssh = self._ssh_choice
        self.run_job(
            lambda emit: be.apply_hosting_preset(website, minecraft, rcon, allow_ssh, emit),
            [self.check_btn, self._preset_btn],
            "Applying the hosting firewall rules… Please enter your password if asked.",
            on_finish=self._preset_done)

    def _preset_done(self, code):
        self.show_details(True)
        if code == 0:
            self.set_status("The hosting firewall preset is on. Only the ports you chose are "
                            "open from other computers.", "ok")
        else:
            self.set_status("Some of the firewall rules could not be added. See details below.",
                            "bad")

    def _build_intrusion(self):
        card = ttk.Frame(self.scroll.inner, style="Card.TFrame", padding=14)
        card.grid(row=1, column=0, sticky="ew", pady=(0, 12))
        card.columnconfigure(0, weight=1)
        ttk.Label(card, text="Intrusion blocking", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        ttk.Label(card, style="CardMuted.TLabel", wraplength=540, justify="left",
                  text="Watches the SSH login and the visits to your website, and blocks a "
                       "computer that keeps trying names and passwords that are wrong.").grid(
            row=1, column=0, sticky="w", pady=(4, 8))

        top = ttk.Frame(card, style="CardInner.TFrame")
        top.grid(row=2, column=0, sticky="w")
        self.intrusion_btn = ttk.Button(top, text="Look at intrusion blocking",
                                        command=self.check_intrusion)
        self.intrusion_btn.grid(row=0, column=0)
        self.install_btn = ttk.Button(top, text="Install intrusion blocking",
                                      command=self.install_intrusion, state="disabled")
        self.install_btn.grid(row=0, column=1, padx=(10, 0))

        self.jails_var = tk.StringVar(value="")
        ttk.Label(card, textvariable=self.jails_var, style="CardMuted.TLabel",
                  wraplength=540, justify="left").grid(row=3, column=0, sticky="w", pady=(10, 6))

        self.jails = ttk.Treeview(card, columns=("jail", "state", "banned", "failed"),
                                  show="headings", height=2, selectmode="browse")
        for column, heading, width in (("jail", "What is watched", 250),
                                       ("state", "State", 70),
                                       ("banned", "Blocked now", 100),
                                       ("failed", "Wrong tries", 100)):
            self.jails.heading(column, text=heading)
            self.jails.column(column, width=width, anchor="w")
        self.jails.grid(row=4, column=0, sticky="ew")
        self.jails.bind("<<TreeviewSelect>>", lambda _event: self._update_intrusion_buttons())

        jail_buttons = ttk.Frame(card, style="CardInner.TFrame")
        jail_buttons.grid(row=5, column=0, sticky="w", pady=(8, 0))
        self.enable_jail_btn = ttk.Button(jail_buttons, text="Turn the chosen one on",
                                          command=lambda: self.toggle_jail(True), state="disabled")
        self.enable_jail_btn.grid(row=0, column=0)
        self.disable_jail_btn = ttk.Button(jail_buttons, text="Turn the chosen one off",
                                           command=lambda: self.toggle_jail(False),
                                           state="disabled")
        self.disable_jail_btn.grid(row=0, column=1, padx=(8, 0))

        ttk.Label(card, text="Blocked computers", style="RowTitle.TLabel").grid(
            row=6, column=0, sticky="w", pady=(12, 4))
        self.bans = ttk.Treeview(card, columns=("jail", "ip", "until"), show="headings",
                                 height=4, selectmode="browse")
        for column, heading, width in (("jail", "What it tried", 220),
                                       ("ip", "Address", 180),
                                       ("until", "Blocked until", 160)):
            self.bans.heading(column, text=heading)
            self.bans.column(column, width=width, anchor="w")
        self.bans.grid(row=7, column=0, sticky="ew")
        self.bans.bind("<<TreeviewSelect>>", lambda _event: self._update_intrusion_buttons())

        manual = ttk.Frame(card, style="CardInner.TFrame")
        manual.grid(row=8, column=0, sticky="ew", pady=(8, 0))
        ttk.Label(manual, text="Address to block or let in:", style="Card.TLabel").grid(
            row=0, column=0)
        self.ip_var = tk.StringVar(value="")
        ttk.Entry(manual, textvariable=self.ip_var, width=20).grid(row=0, column=1, padx=(8, 8))
        self.ban_ip_btn = ttk.Button(manual, text="Block it", command=self.ban_ip)
        self.ban_ip_btn.grid(row=0, column=2)
        self.unban_ip_btn = ttk.Button(manual, text="Let it in", command=self.unban_ip)
        self.unban_ip_btn.grid(row=0, column=3, padx=(8, 0))
        self.unban_btn = ttk.Button(manual, text="Let the chosen one in",
                                    command=self.unban_selected, state="disabled")
        self.unban_btn.grid(row=0, column=4, padx=(8, 0))
        manual.columnconfigure(5, weight=1)

        self._refresh_intrusion_view()

    def _intrusion_buttons(self):
        return [self.intrusion_btn, self.install_btn, self.enable_jail_btn,
                self.disable_jail_btn, self.ban_ip_btn, self.unban_ip_btn, self.unban_btn]

    def _chosen_jail(self):
        selection = self.jails.selection()
        return selection[0] if selection else None

    def _chosen_ban(self):
        selection = self.bans.selection()
        if not selection:
            return None
        jail, _sep, ip = selection[0].partition("|")
        return jail, ip

    def _update_intrusion_buttons(self):
        chosen = self._chosen_jail()
        self.enable_jail_btn.state(["!disabled"] if chosen else ["disabled"])
        self.disable_jail_btn.state(["!disabled"] if chosen else ["disabled"])
        self.unban_btn.state(["!disabled"] if self._chosen_ban() else ["disabled"])

    def _refresh_intrusion_view(self, report=None):
        """Fill the two lists from the last report, or from the saved jail settings."""
        if report is not None:
            self._intrusion = report
        installed = be.has_tool("fail2ban-client")
        self.install_btn.state(["disabled"] if installed else ["!disabled"])
        flags = be.intrusion_jail_flags()
        jails = (self._intrusion or {}).get("jails") or {}
        labels = dict(be.INTRUSION_JAILS)

        for item in self.jails.get_children():
            self.jails.delete(item)
        for item in self.bans.get_children():
            self.bans.delete(item)
        blocked = 0
        for name, label in be.INTRUSION_JAILS:
            info = jails.get(name) or {"enabled": flags.get(name, False), "banned": [],
                                       "failed": None}
            bans = info.get("banned") or []
            blocked += len(bans)
            self.jails.insert("", "end", iid=name, values=(
                label, "on" if info.get("enabled") else "off", len(bans),
                info.get("failed") if info.get("failed") is not None else "—"))
            for ban in bans:
                until = be.format_time(ban["until"]) if ban.get("until") else "no end time"
                self.bans.insert("", "end", iid="{}|{}".format(name, ban["ip"]),
                                 values=(label, ban["ip"], until))

        if not installed:
            self.jails_var.set("Not installed yet. Press “Install intrusion blocking” and this "
                               "computer will start blocking computers that keep trying.")
        elif self._intrusion is None:
            on = [labels[name] for name, _label in be.INTRUSION_JAILS if flags.get(name)]
            self.jails_var.set(
                "Installed. Watching: {}.".format(", ".join(on)) if on else
                "Installed, but nothing is being watched yet. Press “Look at intrusion "
                "blocking”.")
        elif not self._intrusion.get("running"):
            self.jails_var.set("Installed but not running. Restart this computer, then press "
                               "“Look at intrusion blocking” again.")
        else:
            watching = sum(1 for name, _label in be.INTRUSION_JAILS
                           if (jails.get(name) or {}).get("enabled"))
            self.jails_var.set("Running. Watching {} of {} · {} blocked right now.".format(
                watching, len(be.INTRUSION_JAILS), blocked))
        self._update_intrusion_buttons()

    def check_intrusion(self):
        if not be.has_tool("fail2ban-client"):
            self.set_status("Intrusion blocking is not installed yet. Press “Install intrusion "
                            "blocking”, or install it with: sudo apt install fail2ban", "warn")
            self._refresh_intrusion_view()
            return
        self.run_job(
            be.fail2ban_report, self._intrusion_buttons(),
            "Looking at what intrusion blocking is doing… Please enter your password if asked.",
            on_finish=self._intrusion_checked,
            on_error=lambda exc: self._jail_failed(exc))

    def _intrusion_checked(self, report):
        self._refresh_intrusion_view(report)
        if not report.get("running"):
            self.set_status("Intrusion blocking is installed but not running. Restart this "
                            "computer, then look again.", "warn")
            return
        blocked = sum(len(info.get("banned") or []) for info in report["jails"].values())
        if blocked:
            word = "address" if blocked == 1 else "addresses"
            self.set_status("Intrusion blocking is on and is blocking {} {} right now.".format(
                blocked, word), "ok")
        else:
            self.set_status("Intrusion blocking is on. Nothing is blocked right now.", "ok")

    def install_intrusion(self):
        self.run_job(
            be.install_intrusion_blocking, self._intrusion_buttons(),
            "Installing intrusion blocking… Please enter your password if asked. This can "
            "take a minute.",
            on_finish=self._intrusion_installed)

    def _intrusion_installed(self, code):
        self._intrusion = None
        self._refresh_intrusion_view()
        if code == 0:
            self.set_status("Intrusion blocking is installed and watching SSH and your website.",
                            "ok")
        else:
            self.set_status("Intrusion blocking could not be installed. See details below.",
                            "bad")
            self.show_details(True)

    def toggle_jail(self, enabled):
        name = self._chosen_jail()
        if name is None:
            return
        flags = be.intrusion_jail_flags()
        for jail, info in ((self._intrusion or {}).get("jails") or {}).items():
            if jail in flags:
                flags[jail] = bool(info.get("enabled"))
        flags[name] = enabled
        label = dict(be.INTRUSION_JAILS).get(name, name)
        self.run_job(
            lambda emit: be.write_intrusion_settings(flags, emit),
            self._intrusion_buttons(),
            "Turning the {} watcher {}… Please enter your password if asked.".format(
                label, "on" if enabled else "off"),
            on_finish=lambda code: self._jail_toggled(code, name, enabled),
            on_error=lambda exc: self._jail_failed(exc))

    def _jail_toggled(self, code, name, enabled):
        label = dict(be.INTRUSION_JAILS).get(name, name)
        if code == 0:
            jails = (self._intrusion or {}).get("jails") or {}
            if name in jails:
                jails[name]["enabled"] = enabled
            self._refresh_intrusion_view()
            self.set_status("The {} watcher is now {}.".format(label, "on" if enabled else "off"),
                            "ok")
        else:
            self._refresh_intrusion_view()
            self.set_status("The {} watcher could not be changed. See details below.".format(
                label), "bad")
            self.show_details(True)

    def _jail_failed(self, exc):
        self._refresh_intrusion_view()
        self.set_status(str(exc), "bad")

    def ban_ip(self):
        jail = self._chosen_jail() or be.INTRUSION_JAILS[0][0]
        label = dict(be.INTRUSION_JAILS).get(jail, jail)
        try:
            ip = be.check_ip(self.ip_var.get())
        except ValueError as exc:
            self.set_status(str(exc), "warn")
            return
        self.run_job(
            lambda emit: be.fail2ban_ban(ip, jail, emit), self._intrusion_buttons(),
            "Blocking {} for {}… Please enter your password if asked.".format(ip, label),
            on_finish=lambda result: self._blocked(result, ip, jail, True),
            on_error=lambda exc: self._jail_failed(exc))

    def unban_ip(self):
        jail = self._chosen_jail() or be.INTRUSION_JAILS[0][0]
        try:
            ip = be.check_ip(self.ip_var.get())
        except ValueError as exc:
            self.set_status(str(exc), "warn")
            return
        self._unblock(jail, ip)

    def unban_selected(self):
        chosen = self._chosen_ban()
        if chosen is None:
            return
        self._unblock(*chosen)

    def _unblock(self, jail, ip):
        label = dict(be.INTRUSION_JAILS).get(jail, jail)
        self.run_job(
            lambda emit: be.fail2ban_unban(ip, jail, emit), self._intrusion_buttons(),
            "Letting {} in again… Please enter your password if asked.".format(ip),
            on_finish=lambda result: self._blocked(result, ip, jail, False),
            on_error=lambda exc: self._jail_failed(exc))

    def _blocked(self, result, ip, jail, blocking):
        code, text = result if isinstance(result, tuple) else (1, str(result))
        label = dict(be.INTRUSION_JAILS).get(jail, jail)
        if code == 0 and not blocking and self._intrusion:
            info = (self._intrusion.get("jails") or {}).get(jail)
            if info is not None:
                info["banned"] = [ban for ban in info.get("banned") or []
                                  if ban.get("ip") != ip]
        self._refresh_intrusion_view()
        if code == 0:
            self.ip_var.set("")
            self.set_status("{} is {} for {}.".format(
                ip, "blocked" if blocking else "let in again", label), "ok")
            return
        last = (text or "").splitlines()[-1:] or ["no answer"]
        self.set_status("fail2ban said: {}".format(last[0]), "warn")

    def _folders(self):
        site = self.app.pages["website"].folder_var.get().strip() or be.default_site_folder()
        server = self.app.pages["server"]._server_folder()
        return site, server

    def check(self):
        site, server = self._folders()
        self.run_job(lambda emit: be.security_checkup(server, site, emit),
                     [self.check_btn, self.report_btn],
                     "Checking this computer… This can take a few seconds.",
                     on_finish=self._show_results, on_error=self._check_failed)

    def _check_failed(self, exc):
        self._save_after_check = False
        self.show_details(True)
        self.set_status("The checkup could not finish. See details below.", "bad")

    def _show_results(self, results):
        self._results = list(results or [])
        score = be.security_score(self._results)
        passed = sum(1 for item in self._results if item["status"] == be.PASS)
        warned = sum(1 for item in self._results if item["status"] == be.WARN)
        failed = sum(1 for item in self._results if item["status"] == be.FAIL)
        if failed:
            kind, word = "bad", "Needs attention"
        elif warned:
            kind, word = "warn", "Mostly fine"
        else:
            kind, word = "ok", "All good"
        bg, fg = STATUS_COLORS[kind]
        self.score_var.set(f"Score {score} / 100 · {word}")
        self.score_label.configure(bg=bg, fg=fg, highlightbackground=STATUS_BORDERS[kind])
        self.set_status(
            f"{passed} passed · {warned} warning{'s' if warned != 1 else ''} · "
            f"{failed} failed", kind)
        self.check_btn.configure(text="Check again")
        self._render()
        if self._save_after_check:
            self._save_after_check = False
            self._write_report()

    def _render(self):
        self.scroll.clear()
        self._build_preset()
        self._build_intrusion()
        self._build_ssh_keys()
        self._build_integrity()
        self._build_recent_ssh_logins()
        if not self._results:
            ttk.Label(self.scroll.inner, text="Nothing has been checked yet.").grid(
                row=5, column=0, sticky="w")
            self.scroll.bind_wheel()
            return
        for index, item in enumerate(self._results, 5):
            self._add_row(index, item)
        self.scroll.bind_wheel()

    def _add_row(self, index, item):
        card = ttk.Frame(self.scroll.inner, style="Card.TFrame", padding=14)
        card.grid(row=index, column=0, sticky="ew", pady=(0, 10))
        card.columnconfigure(1, weight=1)
        label, kind = self.LABELS.get(item["status"], ("Unknown", "info"))
        chip = make_badge(card, font=("DejaVu Sans", 10, "bold"), padx=10, pady=4, width=8)
        paint_badge(chip, label, kind)
        chip.grid(row=0, column=0, sticky="nw")
        ttk.Label(card, text=item["title"], style="RowTitle.TLabel").grid(
            row=0, column=1, sticky="w", padx=(12, 0))
        ttk.Label(card, text=item["detail"], style="CardMuted.TLabel", wraplength=520,
                  justify="left").grid(row=1, column=1, sticky="w", padx=(12, 0), pady=(6, 0))
        fix = item.get("fix")
        if fix:
            ttk.Button(card, text=fix["label"],
                       command=lambda f=fix: self._apply_fix(f)).grid(
                row=0, column=2, rowspan=2, sticky="e", padx=(12, 0))

    def _apply_fix(self, fix):
        if fix["kind"] == "page":
            self.app.show_page(fix["page"])
            return
        commands = [list(command) for command in fix["commands"]]

        def work(emit):
            return be.run_fix_commands(commands, emit)

        self.run_job(work, [self.check_btn],
                     f"{fix['label']}… Please enter your password if asked.",
                     on_finish=self._fixed)

    def _fixed(self, code):
        if code == 0:
            self.set_status("Done. Checking again to see the change…", "ok")
            self.check()
        else:
            self.set_status("That change could not be made. See details below.", "bad")
            self.show_details(True)


class SchedulePage(BasePage):
    """What runs on its own, how often, at what time, and how each job went last time."""

    FREQUENCY_CHOICES = (
        ("Every day", "daily"),
        ("Every week", "weekly"),
        ("Weekdays (Mon to Fri)", "weekdays"),
        ("Every month", "monthly"),
        ("Every few hours", "interval"),
    )
    FREQUENCIES = tuple(label for label, _key in FREQUENCY_CHOICES)
    INTERVAL_CHOICES = ("1 hour", "2 hours", "3 hours", "4 hours", "6 hours", "8 hours",
                        "12 hours")

    def __init__(self, master, app):
        super().__init__(master, app, "Schedule",
                         "Let m73mz look after this computer on its own: tick what should "
                         "happen, choose how often and at what time.")
        self._running = False
        self._state = be.read_schedule()
        self.rowconfigure(5, weight=0)
        self.rowconfigure(2, weight=1)
        self.body.grid_configure(sticky="nsew")
        self.body.rowconfigure(0, weight=1)
        self.scroll = ScrollArea(self.body)
        self.scroll.grid(row=0, column=0, sticky="nsew")
        page = self.scroll.inner
        page.columnconfigure(0, weight=1)

        when = ttk.Frame(page, style="Card.TFrame", padding=(18, 16))
        when.grid(row=0, column=0, sticky="ew")
        when.columnconfigure(4, weight=1)
        ttk.Label(when, text="When it runs", style="CardTitle.TLabel").grid(
            row=0, column=0, columnspan=6, sticky="w")

        self.enabled_var = tk.BooleanVar(value=self._state["enabled"])
        ttk.Checkbutton(when, text="Run these jobs on their own", variable=self.enabled_var,
                        style="Card.TCheckbutton",
                        command=self._enabled_toggled).grid(
            row=1, column=0, columnspan=6, sticky="w", pady=(10, 12))

        ttk.Label(when, text="How often:", style="Card.TLabel").grid(row=2, column=0, sticky="w")
        self.frequency_var = tk.StringVar(
            value=self._label_for_key(self._state["frequency"]))
        self.frequency_box = ttk.Combobox(when, textvariable=self.frequency_var, width=20,
                                          state="readonly", values=self.FREQUENCIES)
        self.frequency_box.grid(row=2, column=1, sticky="w", padx=(10, 16))
        self.frequency_box.bind("<<ComboboxSelected>>", lambda _event: self._frequency_changed())

        self.weekday_var = tk.StringVar(value=be.WEEKDAYS[self._state["weekday"]])
        self.weekday_box = ttk.Combobox(when, textvariable=self.weekday_var, width=12,
                                        state="readonly", values=be.WEEKDAYS)
        self.weekday_box.grid(row=2, column=2, sticky="w")

        self.monthday_frame = ttk.Frame(when, style="CardInner.TFrame")
        ttk.Label(self.monthday_frame, text="Day", style="Card.TLabel").pack(side="left")
        self.monthday_var = tk.StringVar(value=str(self._state["monthday"]))
        self.monthday_box = ttk.Combobox(
            self.monthday_frame, textvariable=self.monthday_var, width=4, state="readonly",
            values=[str(day) for day in range(1, 29)])
        self.monthday_box.pack(side="left", padx=(6, 4))
        ttk.Label(self.monthday_frame, text="of the month", style="CardMuted.TLabel").pack(
            side="left")

        self.interval_frame = ttk.Frame(when, style="CardInner.TFrame")
        ttk.Label(self.interval_frame, text="Every", style="Card.TLabel").pack(side="left")
        self.every_hours_var = tk.StringVar(value=self._interval_label(self._state["every_hours"]))
        self.every_hours_box = ttk.Combobox(
            self.interval_frame, textvariable=self.every_hours_var, width=9, state="readonly",
            values=self.INTERVAL_CHOICES)
        self.every_hours_box.pack(side="left", padx=(6, 0))

        ttk.Label(when, text="At:", style="Card.TLabel").grid(row=2, column=3,
                                                              padx=(18, 10), sticky="w")
        self.time_var = tk.StringVar(value=self._state["time"])
        ttk.Entry(when, textvariable=self.time_var, width=18).grid(row=2, column=4, sticky="w")
        self.time_hint_var = tk.StringVar(value="")
        ttk.Label(when, textvariable=self.time_hint_var, style="CardMuted.TLabel",
                  wraplength=700, justify="left").grid(
            row=3, column=0, columnspan=6, sticky="w", pady=(8, 0))

        self.save_btn = ttk.Button(when, text="Save these settings", style="Primary.TButton",
                                   command=self.save)
        self.save_btn.grid(row=4, column=0, columnspan=2, sticky="w", pady=(14, 0))

        jobs = ttk.Frame(page, style="Card.TFrame", padding=(18, 16))
        jobs.grid(row=1, column=0, sticky="ew", pady=(14, 0))
        jobs.columnconfigure(1, weight=1)
        ttk.Label(jobs, text="What it does", style="CardTitle.TLabel").grid(
            row=0, column=0, columnspan=2, sticky="w")
        self.job_vars = {}
        self.job_labels = {}
        self.job_run_buttons = {}
        for index, job in enumerate(be.SCHEDULE_JOB_ORDER, 1):
            self.job_vars[job] = tk.BooleanVar(value=self._state["jobs"][job])
            ttk.Checkbutton(jobs, text=be.SCHEDULE_JOB_NAMES[job],
                            variable=self.job_vars[job], style="Card.TCheckbutton").grid(
                row=index, column=0, sticky="w", pady=(10, 0))
            self.job_labels[job] = ttk.Label(jobs, text="", style="CardMuted.TLabel",
                                             wraplength=560, justify="left")
            self.job_labels[job].grid(row=index, column=1, sticky="w", padx=(24, 0),
                                      pady=(10, 0))
            self.job_run_buttons[job] = ttk.Button(
                jobs, text="Run now", command=lambda name=job: self.run_job_now(name))
            self.job_run_buttons[job].grid(row=index, column=2, sticky="e",
                                           padx=(16, 0), pady=(10, 0))

        background = ttk.Frame(page, style="Card.TFrame", padding=(18, 16))
        background.grid(row=2, column=0, sticky="ew", pady=(14, 0))
        background.columnconfigure(0, weight=1)
        ttk.Label(background, text="When this window is closed", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        self.timer_var = tk.StringVar(value="")
        ttk.Label(background, textvariable=self.timer_var, style="CardMuted.TLabel",
                  wraplength=560, justify="left").grid(row=1, column=0, sticky="w", pady=(6, 0))
        self.timer_btn = ttk.Button(background, text="", command=self.toggle_timer)
        self.timer_btn.grid(row=2, column=0, sticky="w", pady=(12, 0))

        notice = ttk.Frame(page, style="Card.TFrame", padding=(18, 16))
        notice.grid(row=3, column=0, sticky="ew", pady=(14, 0))
        notice.columnconfigure(0, weight=1)
        ttk.Label(notice, text="When a job finishes", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        self.notify_var = tk.BooleanVar(value=self._state["notify"])
        ttk.Checkbutton(notice,
                        text="Send a desktop message saying what ran and how it went",
                        variable=self.notify_var, style="Card.TCheckbutton").grid(
            row=1, column=0, sticky="w", pady=(10, 0))
        self.notify_text_var = tk.StringVar(value="")
        ttk.Label(notice, textvariable=self.notify_text_var, style="CardMuted.TLabel",
                  wraplength=760, justify="left").grid(row=2, column=0, sticky="w",
                                                       pady=(8, 0))
        self.test_notify_btn = ttk.Button(notice, text="Test notification",
                                           command=self.test_notification)
        self.test_notify_btn.grid(row=3, column=0, sticky="w", pady=(12, 0))

        self.scroll.bind_wheel()
        self._refresh()

    # ---------------------------------------------------------------- showing

    def _folders(self):
        site = self.app.pages["website"].folder_var.get().strip() or be.default_site_folder()
        server = self.app.pages["server"]._server_folder()
        return site, server

    def on_show(self):
        self._refresh()

    def _refresh(self):
        self._state = be.read_schedule()
        self.enabled_var.set(self._state["enabled"])
        self.frequency_var.set(self._label_for_key(self._state["frequency"]))
        self.weekday_var.set(be.WEEKDAYS[self._state["weekday"]])
        self.monthday_var.set(str(self._state["monthday"]))
        self.every_hours_var.set(self._interval_label(self._state["every_hours"]))
        pairs = be.schedule_times(self._state)
        self.time_var.set(", ".join(f"{hour:02d}:{minute:02d}" for hour, minute in pairs)
                          or self._state["time"])
        for job, var in self.job_vars.items():
            var.set(self._state["jobs"][job])
        self._frequency_changed()
        self._update_job_rows()
        self._update_timer_line()
        self.notify_var.set(self._state["notify"])
        self.notify_text_var.set(be.describe_notifications())
        self.test_notify_btn.state(["!disabled"] if be.notifications_available()
                                  else ["disabled"])
        kind = "ok" if self._state["enabled"] else "info"
        self.set_status(be.describe_next_run(self._state), kind)

    def _label_for_key(self, key):
        for label, name in self.FREQUENCY_CHOICES:
            if name == key:
                return label
        return self.FREQUENCY_CHOICES[1][0]

    def _key_for_label(self):
        chosen = self.frequency_var.get()
        for label, name in self.FREQUENCY_CHOICES:
            if label == chosen:
                return name
        return "weekly"

    def _interval_label(self, hours):
        try:
            hours = int(hours)
        except (TypeError, ValueError):
            hours = 4
        return "1 hour" if hours == 1 else f"{hours} hours"

    def _frequency_changed(self):
        key = self._key_for_label()
        if key == "weekly":
            self.weekday_box.grid(row=2, column=2, sticky="w")
            self.weekday_box.state(["!disabled"])
        else:
            self.weekday_box.grid_remove()
        if key == "monthly":
            self.monthday_frame.grid(row=2, column=2, sticky="w")
        else:
            self.monthday_frame.grid_remove()
        if key == "interval":
            self.interval_frame.grid(row=2, column=2, sticky="w")
            self.time_hint_var.set(
                "Runs every 1, 2, 3, 4, 6, 8 or 12 hours from the hour you type, e.g. 04:00 "
                "means 04:00, 08:00, 12:00 and so on. The time is on the 24-hour clock.")
        elif key == "monthly":
            self.interval_frame.grid_remove()
            self.time_hint_var.set(
                "Runs on this day of the month at the time you type (24-hour clock). Type "
                "one time such as 03:30, or several separated by commas: 03:00, 15:00.")
        elif key == "weekdays":
            self.interval_frame.grid_remove()
            self.time_hint_var.set(
                "Runs Monday to Friday at the time you type (24-hour clock). Type one time "
                "such as 03:30, or several separated by commas: 03:00, 15:00.")
        else:
            self.interval_frame.grid_remove()
            day_word = "every day" if key == "daily" else "each chosen weekday"
            self.time_hint_var.set(
                f"Runs {day_word} at the time you type (24-hour clock). Type one time such "
                "as 03:30, or several separated by commas: 03:00, 15:00.")

    def _update_job_rows(self):
        for job, label in self.job_labels.items():
            entry = self._state["last"].get(job)
            if not entry:
                label.configure(text="Has not run yet.")
                continue
            if entry.get("skipped"):
                label.configure(text=f"Last run {entry.get('when', '')} — Skipped. "
                                     f"{entry.get('detail', '')}")
                continue
            went = "Worked" if entry.get("ok") else "Needs a look"
            label.configure(text=f"Last run {entry.get('when', '')} — {went}. "
                                 f"{entry.get('detail', '')}")

    def run_job_now(self, job):
        """Run one job straight away, even when the schedule is off or the job is not ticked."""
        if self._running:
            return
        if job == "restart" and not messagebox.askyesno(
                "Restart the Minecraft server?",
                "Restart the Minecraft server now?\n\nPlayers who are on it will be "
                "disconnected for a moment."):
            return
        site, server = self._folders()
        self._running = True
        self.run_job(
            lambda emit: be.run_scheduled_jobs([job], site, server, emit,
                                               restart=self._restart_server),
            list(self.job_run_buttons.values()),
            f"Running the {be.SCHEDULE_JOB_NAMES[job].lower()} now…",
            on_finish=lambda results: self._ran_now(job, results),
            on_error=lambda exc: self._run_now_failed(job, exc))

    def _ran_now(self, job, results):
        self._running = False
        state = be.read_schedule()
        be.record_schedule_run(state, results or {})
        if job == "restart":
            self._sync_server_page()
        self._refresh()
        entry = (results or {}).get(job)
        if entry is None:
            return
        try:
            be.notify_schedule_run(results, self.log.append)
        except Exception as exc:  # a message that cannot be shown must not undo the run
            self.log.append(f"The desktop message could not be shown: {exc}")
        name = be.SCHEDULE_JOB_NAMES[job]
        detail = entry.get("detail", "")
        if entry.get("skipped"):
            self.set_status(f"{name} skipped: {detail}", "info")
        elif entry.get("ok"):
            self.set_status(f"{name} finished: {detail}", "ok")
        else:
            self.set_status(f"{name} needs a look: {detail}", "warn")
            self.show_details(True)

    def _run_now_failed(self, job, exc):
        self._running = False
        self._refresh()
        self.set_status(f"{be.SCHEDULE_JOB_NAMES[job]} could not run: {exc}", "bad")
        self.show_details(True)

    def _update_timer_line(self):
        if be.timer_installed():
            self.timer_var.set("The jobs also run while this window is closed and you are "
                               "logged in.")
            self.timer_btn.configure(text="Stop running in the background")
        else:
            self.timer_var.set("Right now the jobs only run while this window is open.")
            self.timer_btn.configure(text="Also run when the window is closed")

    # ---------------------------------------------------------------- saving

    def _collect(self):
        """The settings on the page as a schedule, or None when a field is wrong."""
        time_text = self.time_var.get().strip()
        try:
            times = be.parse_schedule_times(time_text)
        except ValueError as exc:
            self.set_status(str(exc), "warn")
            return None
        if self._key_for_label() == "interval" and len(times) > 1:
            self.set_status("For “Every few hours” type one starting time, for example 04:00.",
                            "warn")
            return None
        try:
            monthday = be.parse_schedule_monthday(self.monthday_var.get())
        except ValueError as exc:
            self.set_status(str(exc), "warn")
            return None
        try:
            every_hours = be.parse_schedule_interval(self.every_hours_var.get())
        except ValueError as exc:
            self.set_status(str(exc), "warn")
            return None
        state = be.read_schedule()
        state["enabled"] = self.enabled_var.get()
        state["frequency"] = self._key_for_label()
        try:
            state["weekday"] = be.WEEKDAYS.index(self.weekday_var.get())
        except ValueError:
            state["weekday"] = 0
        state["monthday"] = monthday
        state["every_hours"] = every_hours
        state["time"] = times[0]
        state["times"] = times
        state["jobs"] = {job: var.get() for job, var in self.job_vars.items()}
        state["notify"] = self.notify_var.get()
        site, server = self._folders()
        state["site_folder"] = os.path.abspath(os.path.expanduser(site))
        state["server_folder"] = os.path.abspath(os.path.expanduser(server))
        return state

    def _save_state(self, state, message):
        be.save_schedule(state)
        self._state = state
        self._refresh()
        if be.timer_installed() and state["enabled"] and be.schedule_jobs(state):
            self._reinstall_timer(state, message)
        else:
            self.set_status(message, "ok")

    def _reinstall_timer(self, state, message):
        self.run_job(lambda emit: be.install_timer(state, emit),
                     [self.save_btn, self.timer_btn],
                     "Updating the background timer…",
                     on_finish=lambda _result: self._timer_changed(message))

    def save(self):
        state = self._collect()
        if state is None:
            return
        if state["enabled"] and not be.schedule_jobs(state):
            self.set_status("Tick at least one job in “What it does”, or switch the schedule "
                            "off.", "warn")
            return
        self._save_state(state, "Saved. " + be.describe_next_run(state))

    def _enabled_toggled(self):
        if self._running:
            return
        state = be.read_schedule()
        state["enabled"] = self.enabled_var.get()
        if state["enabled"] and not be.schedule_jobs(state):
            self.enabled_var.set(False)
            state["enabled"] = False
            self.set_status("Tick at least one job in “What it does” first.", "warn")
            return
        self._save_state(state, ("Automatic care is on. " if state["enabled"]
                                 else "Automatic care is off. ")
                         + be.describe_next_run(state))

    # ------------------------------------------------------------ background

    def toggle_timer(self):
        if be.timer_installed():
            self.run_job(lambda emit: be.remove_timer(emit),
                         [self.save_btn, self.timer_btn],
                         "Turning the background timer off…",
                         on_finish=lambda _result: self._timer_changed(
                             "The jobs now run only while this window is open."))
            return
        state = self._collect()
        if state is None:
            return
        if not state["enabled"]:
            self.set_status("Switch “Run these jobs on their own” on and save first.", "warn")
            return
        if not be.schedule_jobs(state):
            self.set_status("Tick at least one job in “What it does” first.", "warn")
            return
        be.save_schedule(state)
        self._state = state
        self.run_job(lambda emit: be.install_timer(state, emit),
                     [self.save_btn, self.timer_btn],
                     "Setting up the background timer…",
                     on_finish=lambda _result: self._timer_changed(
                         "Done. The jobs also run while this window is closed, as long as you "
                         "are logged in."))

    def _timer_changed(self, message):
        self._update_timer_line()
        self.set_status(f"{message} {be.describe_next_run(self._state)}", "ok")

    def test_notification(self):
        """Show one test message so the user can see that desktop messages work."""
        try:
            name = be.send_test_notification()
        except Exception as exc:
            self.set_status(f"The test message could not be shown: {exc}", "bad")
            return
        self.set_status(f"A test message was sent through {name}. Messages about scheduled "
                        "jobs will look like that.", "ok")

    # ------------------------------------------------------------- the clock

    def tick(self):
        """Called every minute: announce a coming restart, and run what is due."""
        if self._running:
            return
        state = be.read_schedule()
        if be.schedule_skipped(state):
            results = be.skipped_run_results(state, "The schedule is switched off.")
            be.record_schedule_run(state, results)
            self._refresh()
            self.set_status(f"A run was skipped because the schedule is switched off. "
                            f"{be.describe_next_run(self._state)}", "info")
            return
        if not be.schedule_due(state):
            self._announce_restart(state)
            return
        folders = (state.get("site_folder") or be.default_site_folder(),
                   state.get("server_folder") or be.default_minecraft_folder())
        self._running = True
        jobs = be.schedule_jobs(state)
        self.run_job(lambda emit: be.run_scheduled_jobs(jobs, folders[0], folders[1], emit,
                                                         restart=self._restart_server),
                     list(self.job_run_buttons.values()),
                     "Running what the schedule says…",
                     on_finish=self._ran, on_error=self._run_failed)

    def _announce_restart(self, state):
        """Five minutes before a restart, tell everyone who is playing on the server."""
        if not be.schedule_announce_due(state):
            return
        moment = be.schedule_next_text(state)
        if not moment:
            return
        settings = be.read_announcer()
        level = settings["level"]
        message = be.restart_notice_text(level)
        page = self.app.pages.get("server")
        try:
            if page is not None and page.server.running:
                command = be.announce_command(level, message, settings["heading_color"],
                                               settings["text_color"])
                page.server.say(command)
                be.log_action("announce", be.announcement_summary(level, message))
                how = "the server console"
            elif be.server_service_state() == "running":
                folder = state.get("server_folder") or be.default_minecraft_folder()
                be.send_announcement(folder, level, message, settings["heading_color"],
                                     settings["text_color"], emit=self.log.append)
                how = "RCON"
            else:
                return  # nobody is playing, so there is nobody to tell
        except Exception as exc:
            self.log.append(f"The restart announcement could not be made: {exc}")
        else:
            self.log.append(f"Announced to everyone playing through {how}: {message}")
        be.mark_restart_announced(state, moment)

    def _restart_server(self, emit):
        """Restart the Minecraft server for the scheduled job, however it is running."""
        page = self.app.pages.get("server")
        if page is None:
            return be.restart_background_server(emit)
        return page.restart_for_schedule(emit)

    def _sync_server_page(self):
        """Show the Minecraft server page as it is after a scheduled restart."""
        page = self.app.pages.get("server")
        if page is None:
            return
        page.refresh_service()
        if page.server.running:
            page._show_address(page._server_folder())

    def _ran(self, results):
        self._running = False
        state = be.read_schedule()
        be.record_schedule_run(state, results or {})
        self._sync_server_page()
        self._refresh()
        if not results:
            return
        try:
            be.notify_schedule_run(results, self.log.append)
        except Exception as exc:  # a message that cannot be shown must not undo the run
            self.log.append(f"The desktop message could not be shown: {exc}")
        failed = [job for job, entry in results.items()
                  if not entry.get("ok") and not entry.get("skipped")]
        skipped = [job for job, entry in results.items() if entry.get("skipped")]
        if failed:
            names = ", ".join(be.SCHEDULE_JOB_NAMES[job].lower() for job in
                              be.SCHEDULE_JOB_ORDER if job in failed)
            self.set_status(f"The scheduled jobs ran, but these need a look: {names}. "
                            f"{be.describe_next_run(self._state)}", "warn")
            self.show_details(True)
        elif skipped:
            names = ", ".join(be.SCHEDULE_JOB_NAMES[job].lower() for job in
                              be.SCHEDULE_JOB_ORDER if job in skipped)
            self.set_status(f"The scheduled jobs ran, but the {names} was skipped. "
                            f"{be.describe_next_run(self._state)}", "info")
        else:
            self.set_status(f"The scheduled jobs ran and all went well. "
                            f"{be.describe_next_run(self._state)}", "ok")

    def _run_failed(self, exc):
        self._running = False
        self._refresh()
        self.set_status(f"The scheduled jobs could not run: {exc}", "bad")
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
            self.app.findings["virus_at"] = time.time()
            self.set_status("All done — no viruses were found. Your files are clean.", "ok")
        elif code == 1:
            self.app.findings["virus"] = "found"
            self.app.findings["virus_at"] = time.time()
            if quarantine:
                self.set_status(
                    "Viruses were found! They have been moved to a safe place. See details below.",
                    "warn")
            else:
                self.set_status("Viruses were found! See details below and ask for help.", "bad")
            self.show_details(True)
        else:
            self.app.findings["virus"] = None
            self.app.findings["virus_at"] = None
            self.set_status("The scan could not finish. See details below.", "bad")
            self.show_details(True)

    def update(self):
        self.run_job(be.update_signatures, self.buttons,
                     "Updating the virus list… Please enter your password if asked.",
                     on_finish=self._update_done)

    def _update_done(self, code):
        if code == 0:
            self.app.findings["virus_list"] = time.time()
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
            self.app.findings["spyware_at"] = time.time()
            self.set_status("All done — nothing suspicious was found.", "ok")
        else:
            self.app.findings["spyware"] = "warn"
            self.app.findings["spyware_at"] = time.time()
            self.set_status(
                "The check finished with some warnings. See details below, or ask for help.",
                "warn")
            self.show_details(True)


class WebsiteFileEditor(tk.Toplevel):
    """A small text window for one website file, with Save and Close without saving."""

    def __init__(self, master, folder, relative, on_saved=None):
        super().__init__(master)
        self.title(f"Edit {relative}")
        self.geometry("760x520")
        self.configure(bg=BG)
        self.folder = folder
        self.relative = relative
        self.on_saved = on_saved
        try:
            content = be.read_website_file(folder, relative)
        except Exception as exc:
            messagebox.showerror("Could not open the file", str(exc), parent=self)
            self.destroy()
            return
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)
        ttk.Label(self, text=relative, font=FONT_BOLD).grid(
            row=0, column=0, sticky="w", padx=12, pady=(10, 6))
        frame = ttk.Frame(self)
        frame.grid(row=1, column=0, sticky="nsew", padx=12)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        self.text = tk.Text(frame, wrap="none", undo=True,
                            font=tkfont.nametofont("TkFixedFont"),
                            bg="#ffffff", fg=TEXT, insertbackground=TEXT,
                            selectbackground=BLUE_SOFT, selectforeground=TEXT,
                            padx=10, pady=8, highlightthickness=1,
                            highlightbackground=BORDER, highlightcolor=BLUE)
        self.text.grid(row=0, column=0, sticky="nsew")
        yscroll = ttk.Scrollbar(frame, orient="vertical", command=self.text.yview)
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll = ttk.Scrollbar(frame, orient="horizontal", command=self.text.xview)
        xscroll.grid(row=1, column=0, sticky="ew")
        self.text.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        self.text.insert("1.0", content)
        buttons = ttk.Frame(self)
        buttons.grid(row=2, column=0, sticky="w", padx=12, pady=10)
        self.save_btn = ttk.Button(buttons, text="Save", style="Primary.TButton",
                                    command=self.save)
        self.save_btn.grid(row=0, column=0)
        ttk.Button(buttons, text="Close without saving", command=self.destroy).grid(
            row=0, column=1, padx=(10, 0))
        self.status_var = tk.StringVar(value="")
        ttk.Label(self, textvariable=self.status_var, style="Muted.TLabel",
                  wraplength=700, justify="left").grid(row=3, column=0, sticky="w",
                                                       padx=12, pady=(0, 10))
        self.text.focus_set()

    def save(self):
        content = self.text.get("1.0", "end-1c")
        try:
            be.save_website_file(self.folder, self.relative, content)
        except Exception as exc:
            self.status_var.set(f"The file could not be saved: {exc}")
            return
        if self.on_saved is not None:
            self.on_saved(self.relative)
        self.destroy()


class WebsiteFilesPanel(ttk.Frame):
    """The files and folders in the website folder: edit, create, rename and delete."""

    def __init__(self, master, folder_getter, on_status=None):
        super().__init__(master, style="Card.TFrame", padding=(18, 12))
        self.folder_getter = folder_getter
        self.on_status = on_status
        self._relative = ""
        self._rows = {}
        self.columnconfigure(0, weight=1)
        heading = ttk.Frame(self, style="CardInner.TFrame")
        heading.grid(row=0, column=0, sticky="ew")
        heading.columnconfigure(0, weight=1)
        ttk.Label(heading, text="Files in my website", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        self.path_var = tk.StringVar(value="Website folder")
        ttk.Label(heading, textvariable=self.path_var, style="CardMuted.TLabel").grid(
            row=1, column=0, sticky="w", pady=(2, 0))
        self.up_btn = ttk.Button(heading, text="Up one folder", command=self.go_up,
                                  state="disabled")
        self.up_btn.grid(row=0, column=1, rowspan=2, sticky="e", padx=(8, 0))
        self.refresh_btn = ttk.Button(heading, text="Refresh", command=self.refresh)
        self.refresh_btn.grid(row=0, column=2, rowspan=2, sticky="e", padx=(8, 0))

        self.tree = ttk.Treeview(self, columns=("name", "size"), show="headings", height=5,
                                 selectmode="browse")
        self.tree.heading("name", text="Name")
        self.tree.heading("size", text="Size")
        self.tree.column("name", width=420, anchor="w")
        self.tree.column("size", width=110, anchor="w")
        self.tree.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        self.tree.bind("<<TreeviewSelect>>", lambda _event: self._update_buttons())
        self.tree.bind("<Double-1>", lambda _event: self.open_selected())

        buttons = ttk.Frame(self, style="CardInner.TFrame")
        buttons.grid(row=2, column=0, sticky="w", pady=(8, 0))
        self.open_btn = ttk.Button(buttons, text="Open or edit", command=self.open_selected,
                                    state="disabled")
        self.open_btn.grid(row=0, column=0)
        self.new_file_btn = ttk.Button(buttons, text="New file", command=self.new_file)
        self.new_file_btn.grid(row=0, column=1, padx=(8, 0))
        self.new_folder_btn = ttk.Button(buttons, text="New folder", command=self.new_folder)
        self.new_folder_btn.grid(row=0, column=2, padx=(8, 0))
        self.rename_btn = ttk.Button(buttons, text="Rename", command=self.rename_selected,
                                      state="disabled")
        self.rename_btn.grid(row=0, column=3, padx=(8, 0))
        self.delete_btn = ttk.Button(buttons, text="Delete", command=self.delete_selected,
                                      state="disabled")
        self.delete_btn.grid(row=0, column=4, padx=(8, 0))

        self.note_var = tk.StringVar(
            value="Double-click a folder to open it. HTML, CSS, JavaScript, text and JSON "
                  "files can be edited here; images and other files are only listed.")
        ttk.Label(self, textvariable=self.note_var, style="CardMuted.TLabel", wraplength=780,
                  justify="left").grid(row=3, column=0, sticky="w", pady=(8, 0))
        self.refresh()

    def _say(self, message, kind="ok"):
        if self.on_status is not None:
            self.on_status(message, kind)
        else:
            self.note_var.set(message)

    def refresh(self):
        folder = self.folder_getter()
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._rows = {}
        self.path_var.set("Website folder" + (f" — {self._relative}/" if self._relative else ""))
        self.up_btn.state(["!disabled"] if self._relative else ["disabled"])
        if not os.path.isdir(folder):
            self.note_var.set(f"There is no folder at {folder} yet. Choose your website folder "
                              "or start the website once, then press Refresh.")
            self._update_buttons()
            return
        try:
            items = be.website_listing(folder, self._relative)
        except Exception as exc:
            self.note_var.set(f"The files could not be listed: {exc}")
            self._update_buttons()
            return
        for item in items:
            shown = item["name"] + "/" if item["is_dir"] else item["name"]
            size = "" if item["is_dir"] else item["size_text"]
            iid = self.tree.insert("", "end", values=(shown, size))
            self._rows[iid] = item
        if not items:
            self.note_var.set("This folder is empty. Use “New file” or “New folder” to add "
                              "something.")
        self._update_buttons()

    def _selected(self):
        selection = self.tree.selection()
        if not selection:
            return None
        return self._rows.get(selection[0])

    def _update_buttons(self):
        item = self._selected()
        can_open = bool(item and (item["is_dir"] or item.get("editable")))
        self.open_btn.state(["!disabled"] if can_open else ["disabled"])
        self.rename_btn.state(["!disabled"] if item else ["disabled"])
        self.delete_btn.state(["!disabled"] if item else ["disabled"])

    def go_up(self):
        if not self._relative:
            return
        parts = self._relative.split("/")
        self._relative = "/".join(parts[:-1])
        self.refresh()

    def open_selected(self):
        item = self._selected()
        if item is None:
            return
        if item["is_dir"]:
            self._relative = item["path"]
            self.refresh()
            return
        if not item.get("editable"):
            self.note_var.set(f"{item['name']} is an image or another file that is not a text "
                              "file, so it is listed here but has no editor.")
            return
        WebsiteFileEditor(self, self.folder_getter(), item["path"], on_saved=self._file_saved)

    def _file_saved(self, relative):
        self.refresh()
        self._say(f"Saved {relative}. The change shows on the next reload of the page.")

    def new_file(self):
        self._make_item(False)

    def new_folder(self):
        self._make_item(True)

    def _make_item(self, is_dir):
        what = "folder" if is_dir else "file"
        name = simpledialog.askstring(f"New {what}", f"Name for the new {what}:", parent=self)
        if name is None:
            return
        try:
            be.create_website_item(self.folder_getter(), self._relative, name, is_dir)
        except ValueError as exc:
            self.note_var.set(str(exc))
            return
        except Exception as exc:
            self.note_var.set(f"The new {what} could not be made: {exc}")
            return
        self.refresh()
        self._say(f"The new {what} “{name.strip()}” was made.")

    def rename_selected(self):
        item = self._selected()
        if item is None:
            return
        new_name = simpledialog.askstring("Rename", f"New name for {item['name']}:",
                                           initialvalue=item["name"], parent=self)
        if new_name is None or new_name.strip() == item["name"]:
            return
        try:
            be.rename_website_item(self.folder_getter(), item["path"], new_name)
        except ValueError as exc:
            self.note_var.set(str(exc))
            return
        except Exception as exc:
            self.note_var.set(f"It could not be renamed: {exc}")
            return
        self.refresh()
        self._say(f"“{item['name']}” was renamed to “{new_name.strip()}”.")

    def delete_selected(self):
        item = self._selected()
        if item is None:
            return
        if item["is_dir"]:
            detail = "The folder and everything in it will be deleted."
        else:
            detail = "The file will be deleted."
        if not messagebox.askyesno(
                "Delete this from your website?",
                f"{detail}\n\nDelete “{item['name']}”?\n\nThis cannot be undone."):
            return
        try:
            be.delete_website_item(self.folder_getter(), item["path"])
        except Exception as exc:
            self.note_var.set(f"It could not be deleted: {exc}")
            return
        self.refresh()
        self._say(f"“{item['name']}” was deleted.")


class WebsiteCheckPanel(ttk.Frame):
    """Checks the website's HTML pages for an index page and for links to missing files."""

    def __init__(self, master, folder_getter):
        super().__init__(master, style="Card.TFrame", padding=(18, 12))
        self.folder_getter = folder_getter
        self._job = None
        self.columnconfigure(0, weight=1)
        ttk.Label(self, text="Check my website", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        self.check_btn = ttk.Button(self, text="Check my website", command=self.check)
        self.check_btn.grid(row=0, column=1, sticky="e", padx=(10, 0))

        self.summary_var = tk.StringVar(
            value="Press “Check my website” to look through your pages for missing links and "
                  "pictures. Nothing in your folder is changed.")
        self.summary = tk.Label(self, textvariable=self.summary_var, font=FONT, bg=CARD_BG,
                                fg=TEXT, anchor="w", justify="left", wraplength=760,
                                highlightthickness=1, highlightbackground=CARD_BG)
        self.summary.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(8, 0))

        self.pages_title_var = tk.StringVar(value="")
        self.pages_title = ttk.Label(self, textvariable=self.pages_title_var,
                                     style="RowTitle.TLabel")
        self.pages_title.grid(row=2, column=0, columnspan=2, sticky="w", pady=(12, 0))
        self.pages_title.grid_remove()
        self.pages = ttk.Treeview(self, columns=("page",), show="headings", height=4,
                                  selectmode="none")
        self.pages.heading("page", text="Page")
        self.pages.column("page", width=460, anchor="w")
        self.pages.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        self.pages.grid_remove()

        self.missing_title_var = tk.StringVar(value="")
        self.missing_title = ttk.Label(self, textvariable=self.missing_title_var,
                                       style="RowTitle.TLabel")
        self.missing_title.grid(row=4, column=0, columnspan=2, sticky="w", pady=(12, 0))
        self.missing_title.grid_remove()
        self.missing = ttk.Treeview(self, columns=("page", "target"), show="headings",
                                    height=4, selectmode="none")
        for column, heading, width in (("page", "Page", 220),
                                        ("target", "Missing file", 360)):
            self.missing.heading(column, text=heading)
            self.missing.column(column, width=width, anchor="w")
        self.missing.grid(row=5, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        self.missing.grid_remove()

        self.missing_note_var = tk.StringVar(value="")
        self.missing_note = ttk.Label(self, textvariable=self.missing_note_var,
                                      style="CardMuted.TLabel", wraplength=780, justify="left")
        self.missing_note.grid(row=6, column=0, columnspan=2, sticky="w", pady=(8, 0))
        self.missing_note.grid_remove()

    def _set_summary(self, text, kind):
        bg, fg = STATUS_COLORS.get(kind, STATUS_COLORS["info"])
        if kind == "ok" or kind == "warn":
            self.summary.configure(bg=bg, fg=fg, padx=10, pady=8,
                                   highlightbackground=STATUS_BORDERS.get(kind, BORDER))
        else:
            self.summary.configure(bg=CARD_BG, fg=TEXT, padx=0, pady=0,
                                   highlightbackground=CARD_BG)
        self.summary_var.set(text)

    def check(self):
        """Look through the selected website's HTML pages without changing anything."""
        if self._job is not None:
            return
        folder = self.folder_getter()
        self._set_summary(f"Checking {folder}…", "info")
        job = Job(self, QuietLog(), [self.check_btn],
                  lambda emit: be.website_link_check(folder),
                  on_finish=self._show, on_error=self._failed)
        self._job = job
        job.start()

    def _show(self, report):
        self._job = None
        self.pages.delete(*self.pages.get_children())
        self.missing.delete(*self.missing.get_children())
        pages = report["pages"]
        missing = report["missing"]
        if report["has_index"] and not missing:
            kind = "ok"
        else:
            kind = "warn"
        self._set_summary(be.describe_website_check(report), kind)

        if pages:
            self.pages_title_var.set(f"Pages found ({len(pages)})")
            for page in pages:
                self.pages.insert("", "end", values=(page,))
            self.pages.configure(height=min(6, max(1, len(pages))))
            self.pages_title.grid()
            self.pages.grid()
        else:
            self.pages_title.grid_remove()
            self.pages.grid_remove()

        if missing:
            self.missing_title_var.set(
                "Links and pictures pointing to files that do not exist:")
            for item in missing:
                self.missing.insert("", "end", values=(item["page"], item["target"]))
            self.missing.configure(height=min(6, max(1, len(missing))))
            self.missing_title.grid()
            self.missing.grid()
            self.missing_note_var.set(
                "Visitors will see an error or a missing picture where these are on the page.")
            self.missing_note.grid()
        elif pages:
            self.missing_title.grid_remove()
            self.missing.grid_remove()
            self.missing_note_var.set("No missing links or pictures were found.")
            self.missing_note.grid()
        else:
            self.missing_title.grid_remove()
            self.missing.grid_remove()
            self.missing_note.grid_remove()

    def _failed(self, exc):
        self._job = None
        self.pages_title.grid_remove()
        self.pages.grid_remove()
        self.missing_title.grid_remove()
        self.missing.grid_remove()
        self.missing_note.grid_remove()
        self._set_summary(f"The website could not be checked: {exc}", "warn")

    def reset(self):
        """Clear the last result when another website is chosen."""
        self._job = None
        self.pages.delete(*self.pages.get_children())
        self.missing.delete(*self.missing.get_children())
        self.pages_title.grid_remove()
        self.pages.grid_remove()
        self.missing_title.grid_remove()
        self.missing.grid_remove()
        self.missing_note.grid_remove()
        self._set_summary(
            "Press “Check my website” to look through your pages for missing links and "
            "pictures. Nothing in your folder is changed.", "info")


class WebsiteEditDialog(tk.Toplevel):
    """A small window for adding a website or changing its name, folder and port."""

    def __init__(self, master, title, name="", folder="", port=8000, on_save=None):
        super().__init__(master)
        self.title(title)
        self.configure(bg=BG)
        self.resizable(False, False)
        self.on_save = on_save
        self.name_var = tk.StringVar(value=name)
        self.folder_var = tk.StringVar(value=folder)
        self.port_var = tk.StringVar(value=str(port))
        self.error_var = tk.StringVar(value="")
        body = ttk.Frame(self, padding=(18, 16))
        body.grid(row=0, column=0, sticky="nsew")
        body.columnconfigure(1, weight=1)
        ttk.Label(body, text="Website name:").grid(row=0, column=0, sticky="w", pady=(0, 8))
        self.name_entry = ttk.Entry(body, textvariable=self.name_var, width=36)
        self.name_entry.grid(row=0, column=1, columnspan=2, sticky="ew", padx=(10, 0), pady=(0, 8))
        ttk.Label(body, text="Folder with the web pages:").grid(row=1, column=0, sticky="w",
                                                                 pady=(0, 8))
        self.folder_entry = ttk.Entry(body, textvariable=self.folder_var, width=36)
        self.folder_entry.grid(row=1, column=1, sticky="ew", padx=(10, 8), pady=(0, 8))
        self.choose_btn = ttk.Button(body, text="Choose…", command=self.choose_folder)
        self.choose_btn.grid(row=1, column=2, sticky="e", pady=(0, 8))
        ttk.Label(body, text="Port number:").grid(row=2, column=0, sticky="w")
        self.port_entry = ttk.Entry(body, textvariable=self.port_var, width=8)
        self.port_entry.grid(row=2, column=1, sticky="w", padx=(10, 0))
        self.error_label = tk.Label(body, textvariable=self.error_var, font=FONT_SMALL, bg=BG,
                                    fg=RED, anchor="w", justify="left", wraplength=420)
        self.error_label.grid(row=3, column=0, columnspan=3, sticky="w", pady=(8, 0))
        buttons = ttk.Frame(body)
        buttons.grid(row=4, column=0, columnspan=3, sticky="e", pady=(12, 0))
        self.save_btn = ttk.Button(buttons, text="Save", style="Primary.TButton",
                                   command=self.save)
        self.save_btn.grid(row=0, column=0)
        self.cancel_btn = ttk.Button(buttons, text="Cancel", command=self.destroy)
        self.cancel_btn.grid(row=0, column=1, padx=(8, 0))
        for entry in (self.name_entry, self.folder_entry, self.port_entry):
            entry.bind("<Return>", lambda _event: self.save())
        self.bind("<Escape>", lambda _event: self.destroy())
        self.transient(master)
        self.grab_set()
        self.name_entry.focus_set()

    def choose_folder(self):
        current = os.path.expanduser(self.folder_var.get().strip() or "~")
        initial = current if os.path.isdir(current) else os.path.expanduser("~")
        chosen = filedialog.askdirectory(parent=self, initialdir=initial,
                                         title="Choose a folder with web pages")
        if chosen:
            self.folder_var.set(chosen)

    def save(self):
        if self.on_save is not None:
            error = self.on_save(self.name_var.get(), self.folder_var.get(), self.port_var.get())
            if error:
                self.error_var.set(str(error))
                return
        self.destroy()


class WebsitePage(BasePage):
    def __init__(self, master, app):
        super().__init__(master, app, "My website",
                         "Shows the web pages in your websites to other phones and computers "
                         "on your home network.")
        self._servers = {}
        self._active_settings = None
        self._active_settings_by_site = {}
        self._addresses = {}
        self._loading_site = False
        self.sites = be.website_sites()
        self._site_info = be.current_website()
        self._current_site_id = self._site_info["id"]
        self.server = self._server_for(self._current_site_id)
        self.tunnel = be.Tunnel()
        self.settings = be.website_settings(self._current_site_id)
        self._lines = queue.Queue()
        self._network_url = ""
        self._public_url = ""
        self._sharing = False
        self.port_var = tk.StringVar(value=str(self._site_info["port"]))

        sites_card = ttk.Frame(self.body, style="Card.TFrame", padding=(18, 14))
        sites_card.grid(row=0, column=0, sticky="ew")
        sites_card.columnconfigure(0, weight=1)
        ttk.Label(sites_card, text="Websites", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        ttk.Label(sites_card, text="Keep more than one website here, each with its own folder, "
                  "port and lock down options. Choose a website to manage it below.",
                  style="CardMuted.TLabel", wraplength=780, justify="left").grid(
            row=1, column=0, sticky="w", pady=(2, 8))
        self.sites_list = tk.Listbox(sites_card, height=4, font=FONT, activestyle="none",
                                      exportselection=False)
        self.sites_list.grid(row=2, column=0, sticky="ew")
        self.sites_list.bind("<<ListboxSelect>>", lambda _event: self._site_chosen())
        sites_buttons = ttk.Frame(sites_card, style="CardInner.TFrame")
        sites_buttons.grid(row=3, column=0, sticky="w", pady=(8, 0))
        self.add_site_btn = ttk.Button(sites_buttons, text="Add website…",
                                       command=self.add_site)
        self.add_site_btn.grid(row=0, column=0)
        self.edit_site_btn = ttk.Button(sites_buttons, text="Edit website…",
                                        command=self.edit_site)
        self.edit_site_btn.grid(row=0, column=1, padx=(8, 0))
        self.remove_site_btn = ttk.Button(sites_buttons, text="Remove website",
                                          command=self.remove_site)
        self.remove_site_btn.grid(row=0, column=2, padx=(8, 0))

        row1 = ttk.Frame(self.body)
        row1.grid(row=1, column=0, sticky="ew")
        ttk.Label(row1, text="Folder with my web pages:").grid(row=0, column=0)
        self.folder_var = self.app.site_folder
        self.folder_entry = ttk.Entry(row1, textvariable=self.folder_var)
        self.folder_entry.grid(row=0, column=1, sticky="ew", padx=(10, 10))
        self.browse_btn = ttk.Button(row1, text="Choose…", command=self.browse)
        self.browse_btn.grid(row=0, column=2)
        row1.columnconfigure(1, weight=1)

        row2 = ttk.Frame(self.body)
        row2.grid(row=2, column=0, sticky="w", pady=(14, 0))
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
        row3.grid(row=3, column=0, sticky="w", pady=(8, 0))
        ttk.Label(row3, text="Port number:").grid(row=0, column=0)
        self.port_entry = ttk.Entry(row3, textvariable=self.port_var, width=8)
        self.port_entry.grid(row=0, column=1, padx=(10, 0))

        self.address_var = tk.StringVar(value="")
        self.address_label = tk.Label(
            self.body, textvariable=self.address_var, font=("DejaVu Sans", 13, "bold"),
            bg="#ffffff", fg=TEXT, anchor="w", justify="left", padx=18, pady=14,
            wraplength=580, highlightthickness=1, highlightbackground=BORDER)
        self.address_label.grid(row=4, column=0, sticky="ew", pady=(16, 0))
        self.address_label.grid_remove()

        row4 = ttk.Frame(self.body)
        row4.grid(row=5, column=0, sticky="w", pady=(12, 0))
        self.share_btn = ttk.Button(row4, text="Share on the internet", style="Big.TButton",
                                    command=self.share, state="disabled")
        self.share_btn.grid(row=0, column=0)
        self.unshare_btn = ttk.Button(row4, text="Stop sharing", command=self.stop_sharing,
                                      state="disabled")
        self.unshare_btn.grid(row=0, column=1, padx=(10, 0))
        self.copy_link_btn = ttk.Button(row4, text="Copy public address",
                                        command=self.copy_link, state="disabled")
        self.copy_link_btn.grid(row=0, column=2, padx=(10, 0))
        ttk.Label(row4, text="(works anywhere, not only at home)",
                  style="Muted.TLabel").grid(row=0, column=3, padx=(10, 0))

        self.public_var = tk.StringVar(value="")
        self.public_label = tk.Label(
            self.body, textvariable=self.public_var, font=FONT_BOLD,
            bg=STATUS_COLORS["ok"][0], fg=GREEN, anchor="w", justify="left", padx=18, pady=14,
            wraplength=580, highlightthickness=1, highlightbackground=STATUS_BORDERS["ok"])
        self.public_label.grid(row=6, column=0, sticky="ew", pady=(10, 0))
        self.public_label.grid_remove()

        lock_card = ttk.Frame(self.body, style="Card.TFrame", padding=(18, 14))
        lock_card.grid(row=7, column=0, sticky="ew", pady=(16, 0))
        lock_card.columnconfigure(0, weight=1)
        ttk.Label(lock_card, text="Lock down", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        self.lock_var = tk.StringVar(value="")
        ttk.Label(lock_card, textvariable=self.lock_var, style="CardMuted.TLabel",
                  wraplength=780, justify="left").grid(row=1, column=0, sticky="w", pady=(2, 8))

        self.no_listings_var = tk.BooleanVar(value=self.settings["no_listings"])
        self.headers_var = tk.BooleanVar(value=self.settings["headers"])
        self.local_only_var = tk.BooleanVar(value=self.settings["local_only"])
        for offset, (var, text) in enumerate((
                (self.no_listings_var,
                 "Turn off directory listings — nobody can browse the list of files in a folder"),
                (self.headers_var, "Add browser security headers to every page"),
                (self.local_only_var,
                 "Only accept connections from my home network, not from the internet"))):
            ttk.Checkbutton(lock_card, text=text, variable=var, style="Card.TCheckbutton",
                            command=self._save_lock_options).grid(
                row=2 + offset, column=0, sticky="w")

        self._logins = []
        people = ttk.Frame(lock_card, style="CardInner.TFrame")
        people.grid(row=5, column=0, sticky="ew", pady=(12, 0))
        people.columnconfigure(0, weight=1)
        ttk.Label(people, text="People who may enter:", style="Card.TLabel").grid(
            row=0, column=0, sticky="w")
        self.people_list = tk.Listbox(people, height=3, width=30, font=FONT,
                                       activestyle="none", exportselection=False)
        self.people_list.grid(row=1, column=0, sticky="w", pady=(6, 0))
        self.people_list.bind("<<ListboxSelect>>",
                              lambda _event: self._update_people_buttons())
        self.people_note = tk.Label(people, text="", font=FONT_SMALL, bg=CARD_BG, fg=MUTED,
                                     anchor="w", justify="left", wraplength=760)
        self.people_note.grid(row=2, column=0, sticky="w", pady=(6, 0))

        add_row = ttk.Frame(people, style="CardInner.TFrame")
        add_row.grid(row=3, column=0, sticky="w", pady=(10, 0))
        ttk.Label(add_row, text="Name:", style="Card.TLabel").grid(row=0, column=0)
        self.user_var = tk.StringVar(value="")
        ttk.Entry(add_row, textvariable=self.user_var, width=16).grid(
            row=0, column=1, padx=(8, 14))
        ttk.Label(add_row, text="Password:", style="Card.TLabel").grid(row=0, column=2)
        self.password_var = tk.StringVar(value="")
        self.password_entry = ttk.Entry(add_row, textvariable=self.password_var, width=18,
                                        show="•")
        self.password_entry.grid(row=0, column=3, padx=(8, 14))
        self.password_entry.bind("<Return>", lambda _event: self.add_login())
        self.set_password_btn = ttk.Button(add_row, text="Add this person",
                                           command=self.add_login)
        self.set_password_btn.grid(row=0, column=4)
        self.remove_login_btn = ttk.Button(add_row, text="Remove chosen person",
                                           command=self.remove_login, state="disabled")
        self.remove_login_btn.grid(row=0, column=5, padx=(8, 0))

        ttk.Label(lock_card,
                  text="These options apply the next time you press “Start showing my website”. "
                       "A password is only private over a secure (https) link, so use “Share on "
                       "the internet” as well once the site leaves your home network.",
                  style="CardMuted.TLabel", wraplength=780, justify="left").grid(
            row=6, column=0, sticky="w", pady=(10, 0))

        redirect_card = ttk.Frame(self.body, style="Card.TFrame", padding=(18, 14))
        redirect_card.grid(row=8, column=0, sticky="ew", pady=(14, 0))
        for column in (1, 3):
            redirect_card.columnconfigure(column, weight=1)
        ttk.Label(redirect_card, text="Redirects", style="CardTitle.TLabel").grid(
            row=0, column=0, columnspan=5, sticky="w")
        ttk.Label(redirect_card, text="Send an old page address to its new location.",
                  style="CardMuted.TLabel").grid(row=1, column=0, columnspan=5,
                                                 sticky="w", pady=(2, 8))
        ttk.Label(redirect_card, text="Old path:", style="Card.TLabel").grid(
            row=2, column=0, sticky="w")
        self.redirect_old_var = tk.StringVar(value="")
        self.redirect_old_entry = ttk.Entry(redirect_card, textvariable=self.redirect_old_var)
        self.redirect_old_entry.grid(row=2, column=1, sticky="ew", padx=(8, 16))
        ttk.Label(redirect_card, text="Destination:", style="Card.TLabel").grid(
            row=2, column=2, sticky="w")
        self.redirect_new_var = tk.StringVar(value="")
        self.redirect_new_entry = ttk.Entry(redirect_card, textvariable=self.redirect_new_var)
        self.redirect_new_entry.grid(row=2, column=3, sticky="ew", padx=(8, 12))
        self.redirect_add_btn = ttk.Button(redirect_card, text="Add redirect",
                                           command=self.add_redirect)
        self.redirect_add_btn.grid(row=2, column=4)
        for entry in (self.redirect_old_entry, self.redirect_new_entry):
            entry.bind("<Return>", lambda _event: self.add_redirect())
        self.redirect_rows = ttk.Frame(redirect_card, style="CardInner.TFrame")
        self.redirect_rows.grid(row=3, column=0, columnspan=5, sticky="ew", pady=(10, 0))
        ttk.Label(redirect_card,
                  text="Paths must start with /. Changes apply the next time you start showing your website.",
                  style="CardMuted.TLabel", wraplength=780, justify="left").grid(
            row=4, column=0, columnspan=5, sticky="w", pady=(8, 0))
        self._render_redirects()

        files_card = ttk.Frame(self.body, style="Card.TFrame", padding=(18, 14))
        files_card.grid(row=9, column=0, sticky="ew", pady=(16, 0))
        files_card.columnconfigure(0, weight=1)
        ttk.Label(files_card, text="Files", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        ttk.Label(files_card, text="Add pages, pictures or a whole folder to the website folder "
                  "shown above. Existing files are replaced only after you confirm.",
                  style="CardMuted.TLabel", wraplength=780, justify="left").grid(
            row=1, column=0, sticky="w", pady=(4, 10))
        files_buttons = ttk.Frame(files_card, style="CardInner.TFrame")
        files_buttons.grid(row=2, column=0, sticky="w")
        self.add_files_btn = ttk.Button(files_buttons, text="Add files…", command=self.add_files)
        self.add_files_btn.grid(row=0, column=0)
        self.add_folder_btn = ttk.Button(files_buttons, text="Add a folder…",
                                         command=self.add_folder)
        self.add_folder_btn.grid(row=0, column=1, padx=(8, 0))

        backup_row = ttk.Frame(self.body)
        backup_row.grid(row=10, column=0, sticky="w", pady=(14, 0))
        ttk.Button(backup_row, text="Back up my website and server…",
                   command=self._open_backups).grid(row=0, column=0)
        ttk.Label(backup_row, text="(one file with the web pages and the Minecraft world)",
                  style="Muted.TLabel").grid(row=0, column=1, padx=(10, 0))

        self.storage = StoragePanel(self.body, self._site_folder, "Storage for my website")
        self.storage.grid(row=11, column=0, sticky="ew", pady=(16, 0))
        self.traffic = TrafficPanel(self.body)
        self.traffic.grid(row=12, column=0, sticky="ew", pady=(16, 0))
        self.visitors = RecentVisitorsPanel(self.body)
        self.visitors.grid(row=13, column=0, sticky="ew", pady=(16, 0))
        self.site_visits = WebsiteVisitsPanel(self.body)
        self.site_visits.grid(row=14, column=0, sticky="ew", pady=(16, 0))
        self.files = WebsiteFilesPanel(self.body, self._site_folder, self.set_status)
        self.files.grid(row=15, column=0, sticky="ew", pady=(16, 0))
        self.site_check = WebsiteCheckPanel(self.body, self._site_folder)
        self.site_check.grid(row=16, column=0, sticky="ew", pady=(16, 0))
        self.folder_var.trace_add("write", lambda *_args: self.files.refresh())
        self.folder_entry.bind("<FocusOut>", lambda _event: self._save_site_fields())
        self.port_entry.bind("<FocusOut>", lambda _event: self._save_site_fields())

        service_card = ttk.Frame(self.body, style="Card.TFrame", padding=(18, 16))
        service_card.grid(row=17, column=0, sticky="ew", pady=(14, 0))
        service_card.columnconfigure(0, weight=1)
        ttk.Label(service_card, text="Keep the website running on its own",
                  style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")
        self.service_var = tk.StringVar(value="")
        ttk.Label(service_card, textvariable=self.service_var, style="Card.TLabel",
                  wraplength=760, justify="left").grid(row=1, column=0, sticky="w", pady=(6, 0))
        service_buttons = ttk.Frame(service_card, style="CardInner.TFrame")
        service_buttons.grid(row=2, column=0, sticky="w", pady=(12, 0))
        self.service_install_btn = ttk.Button(service_buttons, text="Install the service",
                                              style="Big.TButton",
                                              command=self.install_service)
        self.service_install_btn.grid(row=0, column=0)
        self.service_remove_btn = ttk.Button(service_buttons, text="Remove the service",
                                             command=self.remove_service, state="disabled")
        self.service_remove_btn.grid(row=0, column=1, padx=(10, 0))
        self.service_refresh_btn = ttk.Button(service_buttons, text="Refresh",
                                              command=self.refresh_service)
        self.service_refresh_btn.grid(row=0, column=2, padx=(10, 0))
        ttk.Label(service_card,
                  text="The website has to be stopped from this page (press “Stop”) before the "
                       "service can be removed.",
                  style="CardMuted.TLabel", wraplength=760, justify="left").grid(
            row=3, column=0, sticky="w", pady=(10, 0))

        self._service_state = be.website_service_state()
        self._loading_site = True
        try:
            if self._site_info["folder"]:
                self.folder_var.set(self._site_info["folder"])
        finally:
            self._loading_site = False
        self._sync_settings_ui()
        self._refresh_lock_summary()
        self._show_stopped_status()
        self._render_sites()
        self._refresh_address()
        self.refresh_service()
        self.after(150, self._drain)

    # ------------------------------------------------------------ websites list

    def _server_for(self, site_id):
        server = self._servers.get(site_id)
        if server is None:
            server = be.WebsiteServer()
            self._servers[site_id] = server
        return server

    def _current_site(self):
        for site in self.sites:
            if site["id"] == self._current_site_id:
                return site
        return None

    def _replace_site(self, updated):
        for index, site in enumerate(self.sites):
            if site["id"] == updated["id"]:
                self.sites[index] = updated
                break
        self._render_sites()

    def _site_running(self, site_id):
        server = self._servers.get(site_id)
        return bool(server is not None and server.running)

    def _render_sites(self):
        self.sites_list.delete(0, "end")
        for site in self.sites:
            running = " — running" if self._site_running(site["id"]) else ""
            self.sites_list.insert(
                "end", f"{site['name']} — port {site['port']} — {site['folder']}{running}")
        for index, site in enumerate(self.sites):
            if site["id"] == self._current_site_id:
                self.sites_list.selection_set(index)
                self.sites_list.see(index)
                break

    def _site_chosen(self):
        selection = self.sites_list.curselection()
        if not selection or selection[0] >= len(self.sites):
            return
        site_id = self.sites[selection[0]]["id"]
        if site_id != self._current_site_id:
            self._select_site(site_id)

    def _select_site(self, site_id):
        if site_id == self._current_site_id:
            return
        self._save_site_fields()
        if self.tunnel.running:
            self.stop_sharing()
        try:
            site = be.select_website(site_id)
        except (ValueError, OSError) as exc:
            self.set_status(str(exc), "warn")
            self._render_sites()
            return
        self._current_site_id = site_id
        self._site_info = site
        self.server = self._server_for(site_id)
        self.settings = be.website_settings(site_id)
        self._active_settings = self._active_settings_by_site.get(site_id)
        self._loading_site = True
        try:
            self.folder_var.set(site["folder"])
            self.port_var.set(str(site["port"]))
        finally:
            self._loading_site = False
        self.files._relative = ""
        self.files.refresh()
        self.storage.refresh()
        self.site_check.reset()
        self._sync_settings_ui()
        self._refresh_lock_summary()
        self._render_redirects()
        self._refresh_address()
        self._set_running(self.server.running)
        if self.server.running:
            if be.website_is_protected(self.settings):
                self.set_status(f"Your website is running. {self._lock_summary()}", "ok", lock=True)
            else:
                self.set_status(
                    f"Your website is running! Showing the folder {site['folder']}", "ok")
        else:
            self._show_stopped_status()
        self.refresh_service()
        self._render_sites()

    def _sync_settings_ui(self):
        self.no_listings_var.set(bool(self.settings.get("no_listings")))
        self.headers_var.set(bool(self.settings.get("headers")))
        self.local_only_var.set(bool(self.settings.get("local_only")))

    def _save_site_fields(self):
        """Keep the folder and port typed in the boxes on the chosen website."""
        if self._loading_site:
            return
        site = self._current_site()
        if site is None:
            return
        folder = self._site_folder()
        try:
            port = int(self.port_var.get().strip())
        except ValueError:
            port = site["port"]
        if folder == site["folder"] and port == site["port"]:
            return
        try:
            updated = be.update_website(site["id"], folder=folder, port=port)
        except (ValueError, OSError):
            return
        self._replace_site(updated)

    def _next_site_values(self):
        used_ports = {site["port"] for site in self.sites}
        port = be.WEBSITE_DEFAULT_PORT
        while port in used_ports:
            port += 1
        base = os.path.join(os.path.expanduser("~"), "Sites")
        index = len(self.sites) + 1
        folder = os.path.join(base, f"website-{index}")
        while any(site["folder"] == folder for site in self.sites):
            index += 1
            folder = os.path.join(base, f"website-{index}")
        return folder, port

    def add_site(self):
        folder, port = self._next_site_values()
        WebsiteEditDialog(self, "Add a website", name=f"Website {len(self.sites) + 1}",
                          folder=folder, port=port, on_save=self._add_site_from_dialog)

    def _add_site_from_dialog(self, name, folder, port):
        try:
            site = be.add_website(name, folder, port)
        except (ValueError, OSError) as exc:
            return str(exc)
        self.sites = be.website_sites()
        self._select_site(site["id"])
        self.set_status(
            f"Added the website “{site['name']}” in {site['folder']} on port {site['port']}.",
            "ok")
        return None

    def edit_site(self):
        self._save_site_fields()
        site = self._current_site()
        if site is None:
            return
        if self.server.running or self._service_serves(site):
            self.set_status("Stop this website first (press “Stop”), then edit it.", "warn")
            return
        WebsiteEditDialog(self, "Edit website", name=site["name"], folder=site["folder"],
                          port=site["port"], on_save=self._edit_site_from_dialog)

    def _edit_site_from_dialog(self, name, folder, port):
        try:
            updated = be.update_website(self._current_site_id, name=name, folder=folder,
                                        port=port)
        except (ValueError, OSError) as exc:
            return str(exc)
        self._site_info = updated
        self._loading_site = True
        try:
            self.folder_var.set(updated["folder"])
            self.port_var.set(str(updated["port"]))
        finally:
            self._loading_site = False
        self._replace_site(updated)
        self.files.refresh()
        self.storage.refresh()
        self.set_status(f"Saved the website “{updated['name']}”.", "ok")
        return None

    def remove_site(self):
        site = self._current_site()
        if site is None:
            return
        if len(self.sites) <= 1:
            self.set_status(
                "Keep at least one website. You can change its name, folder and port instead.",
                "warn")
            return
        if self.server.running or self._service_serves(site):
            self.set_status("Stop this website first (press “Stop”), then remove it.", "warn")
            return
        if not messagebox.askyesno(
                "Remove this website?",
                f"Remove “{site['name']}” from the list of websites?\n\n"
                "Its web pages folder and the files in it are not deleted.", parent=self):
            return
        try:
            remaining = be.remove_website(site["id"])
        except (ValueError, OSError) as exc:
            self.set_status(str(exc), "warn")
            return
        self.sites = remaining
        self._current_site_id = ""
        current = be.current_website()
        self._select_site(current["id"])
        self.set_status(f"Removed the website “{site['name']}”. Its folder was left as it is.",
                        "ok")

    def _site_folder(self):
        return os.path.expanduser(self.folder_var.get().strip() or "~")

    def on_show(self):
        self.storage.refresh()
        self.traffic.refresh()
        self.visitors.refresh()
        self.site_visits.refresh()
        self.files.refresh()
        self.refresh_service()

    def _open_backups(self):
        self.app.show_page("backups")

    def browse(self):
        current = os.path.expanduser(self.folder_var.get().strip() or "~")
        initial = current if os.path.isdir(current) else os.path.expanduser("~")
        chosen = filedialog.askdirectory(initialdir=initial, title="Choose a folder with web pages")
        if chosen:
            self.folder_var.set(chosen)
            self._save_site_fields()

    def add_files(self):
        initial = self._site_folder()
        if not os.path.isdir(initial):
            initial = os.path.expanduser("~")
        chosen = filedialog.askopenfilenames(
            parent=self, initialdir=initial, title="Choose files to add to your website")
        if chosen:
            self._add_website_sources(chosen)

    def add_folder(self):
        initial = self._site_folder()
        if not os.path.isdir(initial):
            initial = os.path.expanduser("~")
        chosen = filedialog.askdirectory(
            parent=self, initialdir=initial, title="Choose a folder to add to your website")
        if chosen:
            self._add_website_sources((chosen,))

    def _website_upload_buttons(self):
        return [self.add_files_btn, self.add_folder_btn, self.folder_entry, self.browse_btn]

    def _add_website_sources(self, sources):
        sources = tuple(sources)
        website_folder = self._site_folder()
        self.set_status("Checking the selected files and folders…", "info")
        Job(
            self, QuietLog(), self._website_upload_buttons(),
            lambda _emit: be.website_file_copy_plan(sources, website_folder),
            on_finish=lambda plan: self._website_upload_plan_ready(
                plan, sources, website_folder),
            on_error=self._website_upload_plan_failed,
        ).start()

    def _website_upload_plan_ready(self, plan, sources, website_folder):
        conflicts = plan.get("conflicts", [])
        replace = False
        if conflicts:
            listed = "\n".join(f"• {name}" for name in conflicts)
            if not messagebox.askyesno(
                    "Replace existing website files?",
                    "These files are already in your website folder:\n\n"
                    f"{listed}\n\nReplace them with the selected files?", parent=self):
                self.set_status("Nothing was copied. Existing files were left unchanged.", "info")
                return
            replace = True

        self.log.clear()
        self.set_status(f"Copying the selected items into {website_folder}…", "info")
        Job(
            self, self.log, self._website_upload_buttons(),
            lambda emit: be.copy_website_files(
                sources, website_folder, replace=replace, emit=emit,
                confirmed_conflicts=conflicts),
            on_finish=lambda result: self._website_upload_done(result, website_folder),
            on_error=self._website_upload_failed,
        ).start()

    def _website_upload_done(self, result, website_folder):
        self.files.refresh()
        copied = result.get("files", [])
        replaced = result.get("replaced", [])
        if not copied:
            names = result.get("source_names", [])
            folders = ", ".join(f"“{name}”" for name in names)
            self.set_status(
                f"Added {folders or 'the selected folder'} to {website_folder}; it contains no files.",
                "ok")
            return

        file_word = "file" if len(copied) == 1 else "files"
        summary = f"Copied {len(copied)} {file_word} into {website_folder}"
        if replaced:
            replacement_word = "file" if len(replaced) == 1 else "files"
            summary += f" (replaced {len(replaced)} existing {replacement_word})"
        summary += ":\n" + "\n".join(f"• {path}" for path in copied)
        self.set_status(summary, "ok")

    def _website_upload_plan_failed(self, exc):
        self.files.refresh()
        self.set_status(f"The selected files were not copied: {exc}", "warn")

    def _website_upload_failed(self, exc):
        self.files.refresh()
        self.set_status(
            f"The copy did not finish: {exc}. Some files may already have been copied; "
            "the Files list has been refreshed.", "bad")

    def start(self):
        server = self._server_for(self._current_site_id)
        self.server = server
        if server.running:
            return
        site = self._current_site()
        if self._service_state == "running" and self._service_serves(site):
            self.set_status("Your website is already running by itself (the background service). "
                            "Press “Stop” to stop it.", "info")
            return
        self.log.clear()
        folder = self.folder_var.get().strip() or "~"
        try:
            port = int(self.port_var.get().strip())
        except ValueError:
            self.set_status("Please type a port number such as 8000.", "bad")
            return
        if site is not None:
            try:
                updated = be.update_website(site["id"], folder=folder, port=port)
            except (ValueError, OSError) as exc:
                self.set_status(str(exc), "warn")
                return
            self._replace_site(updated)
            self._site_info = updated
            folder = updated["folder"]
        self.settings = be.website_settings(self._current_site_id)
        try:
            folder = server.start(folder, port, self._lines.put, settings=self.settings)
        except Exception as exc:
            self.set_status(f"The website could not be started: {exc}", "bad")
            return
        self._set_running(True)
        self._active_settings = self.settings
        self._active_settings_by_site[self._current_site_id] = self.settings
        local = f"http://{self._site_host()}:{port}/"
        self._addresses[self._current_site_id] = {
            "local": local, "network": f"http://{be.lan_address()}:{port}/"}
        self._refresh_address()
        if be.website_is_protected(self.settings):
            self.set_status(f"Your website is running. {self._lock_summary()}", "ok", lock=True)
        else:
            self.set_status(f"Your website is running! Showing the folder {folder}", "ok")
        self.log.append(f"Serving {folder} on port {port}")
        self.log.append(f"Local address: {local}")
        self.log.append(f"Network address: {self._network_url}")
        for part in self._lock_doors() + self._lock_extras():
            self.log.append(f"Lock down: {part}")
        self._render_sites()
        self.app.findings["website"] = "on"

    def stop(self):
        site = self._current_site()
        if (self._service_state == "running" and not self.server.running
                and self._service_serves(site)):
            self._stop_service_site()
            return
        if self.tunnel.running:
            self.stop_sharing()
        if self.server.running:
            self.server.stop()
        self._active_settings = None
        self._active_settings_by_site.pop(self._current_site_id, None)
        self._addresses.pop(self._current_site_id, None)
        self._set_running(False)
        self._network_url = ""
        self.address_var.set("")
        self.address_label.grid_remove()
        self._show_stopped_status()
        self.log.append("Website stopped.")
        self._render_sites()
        self.refresh_service()

    def _refresh_address(self):
        """Show the address of the chosen website while it runs, or hide the address box."""
        info = self._addresses.get(self._current_site_id)
        if not (self.server.running and info):
            self._network_url = ""
            self.address_var.set("")
            self.address_label.grid_remove()
            return
        local, network = info["local"], info["network"]
        self._network_url = network
        settings = self._active_settings or self.settings
        if settings.get("local_only"):
            self.address_var.set(f"Open your website at:\n{network}\n\n"
                                 "It only answers on your home network.")
        else:
            self.address_var.set(f"On this computer, open:\n{local}\n\n"
                                 f"On other devices at home, open:\n{network}")
        self.address_label.grid()

    # ------------------------------------------- keep the website running on its own

    def _service_serves(self, site):
        """Whether the background service shows this website (its folder and port)."""
        if self._service_state == "not installed":
            return False
        info = be.website_service_info()
        if info is None or site is None:
            return True
        folder = os.path.abspath(os.path.expanduser(site["folder"]))
        return (os.path.abspath(os.path.expanduser(info["folder"])) == folder
                and int(info["port"]) == int(site["port"]))

    def _serving(self):
        """Whether the chosen website can be opened now: from this page or by the service."""
        return self.server.running or (self._service_state == "running"
                                       and self._service_serves(self._current_site()))

    def _any_serving(self):
        """Whether any website is running, from this page or by the background service."""
        return (any(server.running for server in self._servers.values())
                or self._service_state == "running")

    def refresh_service(self):
        """Read whether the background service is set up and running, and say so in plain words."""
        self._service_state = be.website_service_state()
        info = be.website_service_info() if self._service_state != "not installed" else None
        service_here = self._service_serves(self._current_site())
        port = f" for port {info['port']}" if info else ""
        if self._service_state == "not installed":
            self.service_var.set(
                "No background service is set up yet. Press “Install the service” to show this "
                "website by itself after the computer starts, and to start it again if it "
                "stops unexpectedly.")
        elif self._service_state == "running":
            if service_here:
                self.service_var.set(f"The background service is set up{port} and your website is "
                                     "running.")
            else:
                self.service_var.set(f"The background service is set up{port} for another "
                                     "website. This website is not running by itself.")
        elif service_here:
            self.service_var.set(f"The background service is set up{port}, but your website is "
                                 "stopped.")
        else:
            self.service_var.set(f"The background service is set up{port} for another website.")
        self._set_running(self.server.running)
        if self._service_state == "running" and service_here and not self.server.running:
            self.start_btn.state(["disabled"])
            self.stop_btn.state(["!disabled"])
        self.service_remove_btn.state(
            ["!disabled"] if self._service_state != "not installed" and not self._any_serving()
            else ["disabled"])
        self.app.findings["website"] = "on" if self._any_serving() else "off"
        self._render_sites()

    def install_service(self):
        if self._serving():
            self.set_status("Stop the website first (press “Stop”), then install the service.",
                            "warn")
            return
        folder = self._site_folder()
        port = self.port_var.get().strip()
        self.run_job(lambda emit: be.install_website_service(folder, port, emit), [],
                     "Setting up the background service… Please wait.",
                     on_finish=self._service_installed,
                     on_error=self._service_install_failed)

    def _service_installed(self, _result):
        self.refresh_service()
        self.set_status("The background service is set up and your website is running. It starts "
                        "again by itself when the computer starts.", "ok")
        self.after(3000, self.refresh_service)

    def remove_service(self):
        if self._any_serving():
            self.set_status("Stop the website first (press “Stop”), then remove the service.",
                            "warn")
            return
        if not messagebox.askyesno(
                "Remove the background service?",
                "Remove the background service?\n\n"
                "Your website then only runs when you press “Start showing my website” here. "
                "Your web pages folder and lock down settings stay as they are."):
            return
        self.set_status("Removing the background service… Please wait.", "info")
        Job(self, self.log, [], be.remove_website_service,
            on_finish=self._service_removed, on_error=self._service_remove_failed).start()

    def _service_removed(self, _result):
        self.refresh_service()
        self.set_status("The background service is removed. Your website now starts only from "
                        "this page.", "ok")

    def _stop_service_site(self):
        self.set_status("Stopping the website that runs by itself… Please wait.", "info")
        Job(self, self.log, [], be.stop_website_service,
            on_finish=self._service_site_stopped, on_error=self._service_stop_failed).start()

    def _service_site_stopped(self, _result):
        self.refresh_service()
        self.log.append("Website stopped.")
        self.set_status("Your website is stopped. Press “Start showing my website”, or install "
                        "the service again to show it by itself.", "info")

    def _service_install_failed(self, exc):
        self.refresh_service()
        self.set_status(f"The background service could not be set up: {exc}", "bad")

    def _service_remove_failed(self, exc):
        self.refresh_service()
        self.set_status(f"The background service could not be removed: {exc}", "bad")

    def _service_stop_failed(self, exc):
        self.refresh_service()
        self.set_status(f"The website could not be stopped: {exc}", "bad")

    def _site_host(self):
        """Where the site answers: the home-network address when it is locked to the network."""
        return self.server.host or "localhost"

    def _served_settings(self):
        """The options the running site was started with; the saved ones while it is stopped."""
        return self._active_settings if self.server.running else self.settings

    def _show_stopped_status(self):
        if be.website_is_protected(self.settings):
            self.set_status("Your website is stopped. Lock down is on, so it is locked when you "
                            "start it.", "info", lock=True)
        else:
            self.set_status("Your website is stopped.", "info")

    def _lock_doors(self):
        """What actually keeps people out: the people on the list, and the home-network option."""
        parts = []
        names = [entry["username"] for entry in self.settings.get("logins") or []]
        if len(names) == 1:
            parts.append(f"the name “{names[0]}” and its password are asked for")
        elif names:
            parts.append("the names " + ", ".join(f"“{name}”" for name in names)
                         + " and their passwords are asked for")
        if self.settings.get("local_only"):
            parts.append("only this home network can open it")
        return parts

    def _lock_extras(self):
        """The quieter options: they change how pages are served, they do not keep people out."""
        parts = []
        if self.settings.get("no_listings"):
            parts.append("file lists are hidden")
        if self.settings.get("headers"):
            parts.append("browser security headers are added")
        return parts

    def _lock_summary(self):
        doors = self._lock_doors()
        if doors:
            text = "Locked: " + "; ".join(doors) + "."
        else:
            text = ("Not locked: anyone who can reach this computer can open your website. "
                    "Add a name and password to the list, or tick the home-network box.")
        extras = self._lock_extras()
        if extras:
            text += " " + "; ".join(extras).capitalize() + "."
        return text

    def _refresh_lock_summary(self):
        self._logins = list(self.settings.get("logins") or [])
        self.lock_var.set(self._lock_summary())
        self._show_people()

    def _show_people(self):
        """Show the names of the people who may enter, never the passwords."""
        self.people_list.delete(0, "end")
        for entry in self._logins:
            self.people_list.insert("end", entry["username"])
        if self._logins:
            names = ", ".join(entry["username"] for entry in self._logins)
            self.people_note.configure(
                text=f"Can enter: {names}. Only the names are shown; the passwords are kept "
                     "scrambled in the app's config.")
        else:
            self.people_note.configure(
                text="Nobody is on the list yet: add a name and password to ask for them when "
                     "the website is locked.")
        self._update_people_buttons()

    def _chosen_login(self):
        selection = self.people_list.curselection()
        if not selection or selection[0] >= len(self._logins):
            return ""
        return self._logins[selection[0]]["username"]

    def _update_people_buttons(self):
        self.remove_login_btn.state(["!disabled"] if self._chosen_login() else ["disabled"])

    def _lock_changed_status(self, message):
        self.set_status(message, "info", lock=be.website_is_protected(self._served_settings()))

    def _save_lock_options(self):
        self.settings["no_listings"] = self.no_listings_var.get()
        self.settings["headers"] = self.headers_var.get()
        self.settings["local_only"] = self.local_only_var.get()
        self.settings = be.save_website_settings(self.settings, self._current_site_id)
        self._refresh_lock_summary()
        if self.server.running:
            self._lock_changed_status("Lock down is saved. It applies the next time you press "
                                      "“Start showing my website”.")
        else:
            self._lock_changed_status("Lock down is saved. Press “Start showing my website” to "
                                      "use it.")

    def _render_redirects(self):
        for child in self.redirect_rows.winfo_children():
            child.destroy()
        redirects = self.settings.get("redirects", [])
        if not redirects:
            ttk.Label(self.redirect_rows, text="No redirects saved yet.",
                      style="CardMuted.TLabel").grid(row=0, column=0, sticky="w")
            return
        self.redirect_rows.columnconfigure(0, weight=1)
        for index, redirect in enumerate(redirects):
            row = ttk.Frame(self.redirect_rows, style="CardInner.TFrame")
            row.grid(row=index, column=0, sticky="ew", pady=(0, 4))
            row.columnconfigure(0, weight=1)
            ttk.Label(row, text=f"{redirect['old']}  →  {redirect['new']}",
                      style="Card.TLabel", wraplength=680, justify="left").grid(
                row=0, column=0, sticky="w", padx=(0, 12))
            ttk.Button(row, text="Remove", command=lambda i=index: self.remove_redirect(i)).grid(
                row=0, column=1, sticky="e")

    def add_redirect(self):
        redirects = list(self.settings.get("redirects", []))
        redirects.append({"old": self.redirect_old_var.get().strip(),
                          "new": self.redirect_new_var.get().strip()})
        try:
            self.settings = be.save_website_settings({**self.settings, "redirects": redirects},
                                                     self._current_site_id)
        except (ValueError, OSError) as exc:
            self.set_status(str(exc), "warn")
            return
        self.redirect_old_var.set("")
        self.redirect_new_var.set("")
        self._render_redirects()
        self._lock_changed_status("Redirect saved. Changes apply the next time you press "
                                  "“Start showing my website”.")

    def remove_redirect(self, index):
        redirects = list(self.settings.get("redirects", []))
        if not 0 <= index < len(redirects):
            return
        redirects.pop(index)
        try:
            self.settings = be.save_website_settings({**self.settings, "redirects": redirects},
                                                     self._current_site_id)
        except (ValueError, OSError) as exc:
            self.set_status(str(exc), "warn")
            return
        self._render_redirects()
        self._lock_changed_status("Redirect removed. Changes apply the next time you press "
                                  "“Start showing my website”.")

    def add_login(self):
        try:
            self.settings = be.add_website_login(self.user_var.get(), self.password_var.get(),
                                                 self._current_site_id)
        except ValueError as exc:
            self.set_status(str(exc), "warn")
            return
        name = " ".join(self.user_var.get().split())
        self.password_var.set("")
        self.user_var.set("")
        self._refresh_lock_summary()
        self._lock_changed_status(f"Saved. “{name}” may enter with that password the next time "
                                  "you start the website.")

    def remove_login(self):
        name = self._chosen_login()
        if not name:
            self.set_status("Choose the person to remove from the list first.", "warn")
            return
        if not messagebox.askyesno(
                "Remove this person?",
                f"Remove “{name}” from the list of people who may enter?\n\n"
                "Their password stops working the next time you start the website."):
            return
        self.settings = be.remove_website_login(name, self._current_site_id)
        self.password_var.set("")
        self._refresh_lock_summary()
        self._lock_changed_status(f"“{name}” is removed. That login no longer works.")

    def open_browser(self):
        if not self.server.running:
            self.set_status("Start the website first.", "bad")
            return
        webbrowser.open(f"http://{self._site_host()}:{self.port_var.get().strip()}/")

    def copy_address(self):
        if not self._network_url:
            return
        self.clipboard_clear()
        self.clipboard_append(self._network_url)
        self.set_status("Address copied. You can now paste it into a message.", "ok")

    def share(self):
        if self._sharing or self.tunnel.running:
            return
        if not self.server.running:
            self.set_status("Start your website first, then share it.", "warn")
            return
        port = self.port_var.get().strip()
        local = f"http://{self._site_host()}:{port}/"
        self._sharing = True
        self.set_status("Opening a secure sharing link… This takes a few seconds.", "info")
        Job(self, self.log, [self.share_btn, self.unshare_btn, self.copy_link_btn,
                             self.details_btn],
            lambda emit: open_sharing_link(emit, self.tunnel, local, self._lines),
            on_finish=self._sharing_started, on_error=self._sharing_failed).start()

    def _sharing_started(self, address):
        self._sharing = False
        if not address:
            self._set_sharing(False)
            self.set_status("The sharing link could not be made. See details below.", "bad")
            return
        self._public_url = address
        self.clipboard_clear()
        self.clipboard_append(address)
        self.public_var.set(f"Anyone can open your website at:\n{address}")
        self.public_label.grid()
        self._set_sharing(True)
        self.set_status("Your website can be reached from anywhere now, and the address is "
                        "copied. Paste it into a message to share it.", "ok")
        self.log.append(f"Public address: {address}")

    def _sharing_failed(self, exc):
        self._sharing = False
        self.show_details(True)
        self._set_sharing(False)
        self.set_status(f"The sharing link could not be made: {exc}", "bad")

    def stop_sharing(self):
        self.tunnel.stop(self.log.append)
        self._set_sharing(False)
        self.set_status("Sharing is off. The address no longer works.", "info")

    def copy_link(self):
        if not self._public_url:
            return
        self.clipboard_clear()
        self.clipboard_append(self._public_url)
        self.set_status("Public address copied. You can now paste it into a message.", "ok")

    def _set_sharing(self, sharing):
        if not sharing:
            self._public_url = ""
            self.public_var.set("")
            self.public_label.grid_remove()
        self.share_btn.state(
            ["disabled"] if sharing or not self.server.running or self._sharing else ["!disabled"])
        self.unshare_btn.state(["!disabled"] if sharing else ["disabled"])
        self.copy_link_btn.state(["!disabled"] if sharing else ["disabled"])

    def close(self):
        if self.tunnel.running:
            self.tunnel.stop()
        for server in self._servers.values():
            if server.running:
                server.stop()
        self._active_settings = None
        self._addresses.clear()

    def _set_running(self, running):
        self.start_btn.state(["disabled"] if running else ["!disabled"])
        self.stop_btn.state(["!disabled"] if running else ["disabled"])
        self.open_btn.state(["!disabled"] if running else ["disabled"])
        self.copy_btn.state(["!disabled"] if running else ["disabled"])
        self.folder_entry.state(["disabled"] if running else ["!disabled"])
        self.port_entry.state(["disabled"] if running else ["!disabled"])
        self.browse_btn.state(["disabled"] if running else ["!disabled"])
        self.share_btn.state(
            ["!disabled"] if running and not self.tunnel.running and not self._sharing
            else ["disabled"])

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
                         "and switch them on or off.",
                         links=("minecraft", MINECRAFT_LINKS))
        self._browser_files = []  # the Modrinth search results shown in the list
        self._installed_rows = []
        self._changed = set()  # plugin filenames changed here that need a server restart
        self._updates = {}  # plugin filename -> the newer release found by the check

        row1 = ttk.Frame(self.body)
        row1.grid(row=0, column=0, sticky="ew")
        ttk.Label(row1, text="Server folder:").grid(row=0, column=0)
        self.folder_var = self.app.server_folder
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
        ttk.Label(row3, text="Search (leave it empty for popular plugins):").grid(row=0, column=0)
        self.query_var = tk.StringVar(value="")
        self.query_entry = ttk.Entry(row3, textvariable=self.query_var)
        self.query_entry.grid(row=0, column=1, sticky="ew", padx=(10, 10))
        self.query_entry.bind("<Return>", lambda _event: self.search())
        self.search_btn = ttk.Button(row3, text="Search", command=self.search)
        self.search_btn.grid(row=0, column=2)
        row3.columnconfigure(1, weight=1)

        results_frame = ttk.Frame(self.body)
        results_frame.grid(row=4, column=0, sticky="nsew", pady=(6, 0))
        self.results = tk.Listbox(results_frame, height=4, font=FONT_SMALL, activestyle="none",
                                  exportselection=False)
        results_scroll = ttk.Scrollbar(results_frame, orient="vertical",
                                       command=self.results.yview)
        self.results.configure(yscrollcommand=results_scroll.set)
        self.results.grid(row=0, column=0, sticky="nsew")
        results_scroll.grid(row=0, column=1, sticky="ns")
        results_frame.columnconfigure(0, weight=1)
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
        installed_frame = ttk.Frame(self.body)
        installed_frame.grid(row=8, column=0, sticky="nsew", pady=(0, 6))
        self.installed = tk.Listbox(installed_frame, height=4, font=FONT_SMALL,
                                    activestyle="none", exportselection=False)
        installed_scroll = ttk.Scrollbar(installed_frame, orient="vertical",
                                         command=self.installed.yview)
        self.installed.configure(yscrollcommand=installed_scroll.set)
        self.installed.grid(row=0, column=0, sticky="nsew")
        installed_scroll.grid(row=0, column=1, sticky="ns")
        installed_frame.columnconfigure(0, weight=1)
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

        row10 = ttk.Frame(self.body)
        row10.grid(row=10, column=0, sticky="w", pady=(8, 0))
        self.check_updates_btn = ttk.Button(row10, text="Check for updates",
                                            command=self.check_updates)
        self.check_updates_btn.grid(row=0, column=0)
        self.update_btn = ttk.Button(row10, text="Update selected plugin",
                                      command=self.update_selected, state="disabled")
        self.update_btn.grid(row=0, column=1, padx=(8, 0))
        self.update_all_btn = ttk.Button(row10, text="Update all plugins",
                                          command=self.update_all, state="disabled")
        self.update_all_btn.grid(row=0, column=2, padx=(8, 0))
        self._job_running = False

        self.set_status("Search for a plugin above, or look at the plugins already in your "
                        "server.", "info")
        self.refresh_installed()

    def on_show(self):
        if not self._version():
            found = be.detect_minecraft_version(self._server_folder())
            if found:
                self.version_var.set(found)
        self.refresh_installed()

    def _job_buttons(self):
        buttons = [self.find_btn, self.search_btn, self.install_btn, self.refresh_btn,
                   self.check_updates_btn]
        buttons += [b for b in (self.enable_btn, self.disable_btn, self.remove_btn,
                                self.update_btn, self.update_all_btn)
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
        self._updates.pop(filename, None)
        self._mark_changed(filename)
        self.refresh_installed()
        self.set_status(f"{title} was installed. {self._applied_hint()}", "ok")

    def check_updates(self):
        if self._job_running:
            return
        version = self._version()
        if not version:
            self.set_status("Type the Minecraft version of your server first, for example "
                            "1.21.1.", "warn")
            return
        folder = self._server_folder()
        self._start_network_job(
            lambda emit: be.check_plugin_updates(folder, version, emit),
            "Checking the installed plugins for updates… Please wait.",
            self._updates_checked, self._updates_check_failed)

    def _updates_checked(self, report):
        if report is None:
            self._update_installed_buttons()
            return
        self._updates = {item["filename"]: item for item in report.get("updates") or []}
        self.refresh_installed()
        updates = report.get("updates") or []
        failed = report.get("failed") or []
        if failed:
            self.set_status(f"Could not check: {', '.join(failed)}. Check your internet "
                            "connection, then try again.", "warn")
            return
        if updates:
            self.set_status(f"{len(updates)} plugin(s) have an update. Choose one and press "
                            "“Update selected plugin”, or press “Update all plugins”.",
                            "ok")
            return
        self.set_status("All the installed Modrinth plugins are up to date.", "ok")

    def _updates_check_failed(self, exc):
        self._update_installed_buttons()
        self.set_status(f"Checking the plugins for updates did not work: {exc}", "bad")

    def update_selected(self):
        item = self._selected_installed()
        if item is None:
            self.set_status("Choose a plugin from the list first.", "warn")
            return
        update = self._updates.get(item["filename"])
        if update is None:
            self.set_status(f"{item['name']} has no update to install.", "info")
            return
        version = self._version()
        if not version:
            self.set_status("Type the Minecraft version of your server first, for example "
                            "1.21.1.", "warn")
            return
        folder = self._server_folder()
        self._start_network_job(
            lambda emit: be.update_plugin(folder, version, update["project_id"],
                                          item["filename"], emit),
            f"Updating {item['name']} to {update['latest']}… Please wait.",
            lambda name: self._update_done(item, update, name), self._update_failed)

    def _update_done(self, item, update, filename):
        if not filename:
            self._update_installed_buttons()
            return
        self._updates.pop(item["filename"], None)
        self._updates.pop(filename, None)
        self._mark_changed(filename)
        self.refresh_installed()
        self.set_status(f"{item['name']} was updated to {update['latest']}. The old jar is "
                        f"kept as a copy ending in .old. {self._applied_hint()}", "ok")

    def _update_failed(self, exc):
        self._update_installed_buttons()
        self.set_status(f"The plugin could not be updated: {exc}", "bad")

    def update_all(self):
        pending = []
        for item in self._installed_rows:
            update = self._updates.get(item["filename"])
            if update is not None:
                pending.append(dict(update, filename=item["filename"]))
        if not pending:
            self.set_status("No plugin updates are waiting. Press “Check for updates” first.",
                            "info")
            return
        version = self._version()
        if not version:
            self.set_status("Type the Minecraft version of your server first, for example "
                            "1.21.1.", "warn")
            return
        folder = self._server_folder()
        self._start_network_job(
            lambda emit: be.update_all_plugins(folder, version, pending, emit),
            f"Updating {len(pending)} plugin(s)… Please wait.",
            self._update_all_done, self._update_all_failed)

    def _update_all_done(self, result):
        if result is None:
            self._update_installed_buttons()
            return
        updated = result.get("updated") or []
        failed = result.get("failed") or []
        for entry in updated:
            self._updates.pop(entry["filename"], None)
            self._updates.pop(entry["new_filename"], None)
            self._mark_changed(entry["new_filename"])
        self.refresh_installed()
        done = ", ".join(f"{entry['name']} to {entry['latest']}" for entry in updated)
        trouble = "; ".join(f"{entry['name']} ({entry['error']})" for entry in failed)
        if updated and failed:
            self.set_status(
                f"Updated {len(updated)} plugin(s): {done}. Could not update: {trouble}. "
                f"{self._applied_hint()}", "warn")
        elif updated:
            self.set_status(
                f"Updated {len(updated)} plugin(s): {done}. The old jars are kept as copies "
                f"ending in .old. {self._applied_hint()}", "ok")
        else:
            self.set_status(f"No plugin could be updated. Could not update: {trouble}.",
                            "bad")

    def _update_all_failed(self, exc):
        self._update_installed_buttons()
        self.set_status(f"The plugins could not be updated: {exc}", "bad")

    def _server_running(self):
        page = self.app.pages.get("server")
        return bool(page is not None and page.server.running)

    def _mark_changed(self, filename):
        """Only a jar changed while the server runs needs a restart; a stopped server reads
        the plugins folder the next time it starts."""
        if self._server_running():
            self._changed.add(filename)
        else:
            self._changed.discard(filename)

    def _applied_hint(self):
        if self._server_running():
            return "Restart the Minecraft server to apply it."
        return "It will be used the next time the server starts."

    def refresh_installed(self):
        self.installed.delete(0, "end")
        self._installed_rows = be.list_installed_plugins(self._server_folder())
        present = {item["filename"] for item in self._installed_rows}
        self._updates = {name: info for name, info in self._updates.items()
                         if name in present}
        for item in self._installed_rows:
            mark = "on" if item["enabled"] else "off"
            line = f"[{mark}] {item['name']}"
            update = self._updates.get(item["filename"])
            if update:
                line += f"  — update {update['latest']} available"
            if item["filename"] in self._changed:
                line += "  — restart the server to apply"
            self.installed.insert("end", line)
        self._update_installed_buttons()

    def clear_restart_flags(self):
        """The server has started or stopped, so every jar in the plugins folder was read."""
        if not self._changed:
            return
        self._changed.clear()
        if self.winfo_ismapped():
            self.refresh_installed()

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
        has_update = not busy and item["filename"] in self._updates
        self.update_btn.state(["!disabled"] if has_update else ["disabled"])
        self.update_all_btn.state(["!disabled"] if not self._job_running and self._updates
                                   else ["disabled"])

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
        self._mark_changed(new_name)
        if item["filename"] in self._updates:
            self._updates[new_name] = self._updates.pop(item["filename"])
        self.refresh_installed()
        word = "switched on" if enabled else "switched off"
        self.set_status(f"{item['name']} was {word}. {self._applied_hint()}", "ok")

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
        self.set_status(f"{item['name']} was removed. {self._applied_hint()}", "ok")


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
                         "change a player. Changes go to the running server over RCON.",
                         links=("players", MINECRAFT_LINKS))
        self._refreshing = False
        self._busy = False
        self._buttons = []
        self._history_refreshing = False

        row1 = ttk.Frame(self.body)
        row1.grid(row=0, column=0, sticky="ew")
        ttk.Label(row1, text="Server folder:").grid(row=0, column=0)
        self.folder_var = self.app.server_folder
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

        history_card = ttk.Frame(self.body, style="Card.TFrame", padding=(14, 9))
        history_card.grid(row=7, column=0, sticky="ew", pady=(12, 0))
        history_card.columnconfigure(0, weight=1)
        ttk.Label(history_card, text="Who played today", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        self.history_refresh_btn = ttk.Button(
            history_card, text="Refresh", command=self._refresh_history)
        self.history_refresh_btn.grid(row=0, column=1, sticky="e")
        self.played_today = ttk.Treeview(
            history_card, columns=("name", "first", "left", "duration"),
            show="headings", height=3, selectmode="none")
        for column, heading, width in (("name", "Player", 150),
                                       ("first", "First joined today", 190),
                                       ("left", "Last left", 140),
                                       ("duration", "Time on", 110)):
            self.played_today.heading(column, text=heading)
            self.played_today.column(column, width=width, anchor="w")
        self.played_today.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(7, 0))
        self.history_note_var = tk.StringVar(value="Reading today's server logs…")
        ttk.Label(history_card, textvariable=self.history_note_var, style="CardMuted.TLabel",
                  wraplength=700, justify="left").grid(
            row=2, column=0, columnspan=2, sticky="w", pady=(5, 0))

        ttk.Label(self.body, text="Change a player", font=SECTION_FONT).grid(
            row=8, column=0, sticky="w", pady=(14, 4))
        row8 = ttk.Frame(self.body)
        row8.grid(row=9, column=0, sticky="w")
        ttk.Label(row8, text="Player name:").grid(row=0, column=0)
        self.name_var = tk.StringVar(value="")
        ttk.Entry(row8, textvariable=self.name_var, width=20).grid(row=0, column=1, padx=(10, 0))
        ttk.Label(row8, text="(double-click someone online to fill this in)",
                  style="Muted.TLabel").grid(row=0, column=2, padx=(10, 0))

        row9 = ttk.Frame(self.body)
        row9.grid(row=10, column=0, sticky="w", pady=(10, 0))
        row10 = ttk.Frame(self.body)
        row10.grid(row=11, column=0, sticky="w", pady=(8, 0))
        for index, (action, label, _done) in enumerate(self.ACTIONS):
            target = row9 if index < 4 else row10
            column = index if index < 4 else index - 4
            button = ttk.Button(target, text=label,
                                command=lambda a=action: self.apply(a))
            button.grid(row=0, column=column, padx=(0 if column == 0 else 8, 0))
            self._buttons.append(button)

        self.set_status("Type a player name, or double-click someone in the list above.", "info")
        self._refresh_lists()
        self._refresh_history()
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
            self._refresh_history()

    def on_show(self):
        self.refresh()
        self._refresh_history()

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

    def _refresh_history(self):
        if self._history_refreshing:
            return
        self._history_refreshing = True
        folder = self._server_folder()
        job = Job(self, QuietLog(), [self.history_refresh_btn],
                  lambda _emit: be.server_players_today(folder),
                  on_finish=self._show_played_today, on_error=self._played_today_failed)
        job.start()

    def _show_played_today(self, report):
        self._history_refreshing = False
        self.played_today.delete(*self.played_today.get_children())
        if not report["available"]:
            self.history_note_var.set(report["error"] or "The server logs cannot be read.")
            return
        players = report["players"]
        for player in players:
            self.played_today.insert("", "end", values=(
                player["name"], player["first_joined"], player["last_left"],
                player["duration"]))
        self.history_note_var.set(
            "Nobody has played on this server today." if not players else
            "Times are calculated from the server's join and leave log lines.")

    def _played_today_failed(self, exc):
        self._history_refreshing = False
        self.played_today.delete(*self.played_today.get_children())
        self.history_note_var.set(f"The server logs could not be read: {exc}")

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

    SHORTCUT_COMMANDS = (
        ("Make it day", "time set day"),
        ("Make it night", "time set night"),
        ("Clear the weather", "weather clear"),
        ("Make it rain", "weather rain"),
        ("Save the world", "save-all"),
        ("Turn the whitelist on", "whitelist on"),
        ("Turn the whitelist off", "whitelist off"),
        ("Keep players' items after they die", "gamerule keepInventory true"),
    )
    SOFTWARE_HINT = ("(gets the newest build of the same Minecraft version for the jar in use; "
                     "the old jar is kept as server.jar.previous)")

    def __init__(self, master, app):
        super().__init__(master, app, "Minecraft server",
                         "Install and run a Paper Minecraft server. Friends on the same "
                         "network can join with the address shown below.",
                         links=("server", MINECRAFT_LINKS))
        self.server = be.MinecraftServer()
        self.playit = be.PlayitAgent()
        self._lines = queue.Queue()
        self._running_ui = False
        self._transitioning = False
        self._address = ""
        self._public_url = ""
        self._sharing = False
        self._playit_active = False
        self._playit_claim_url = ""
        self._versions = []
        self._versions_loaded = False
        self._service_state = None
        self._usage_busy = False

        row1 = ttk.Frame(self.body)
        row1.grid(row=0, column=0, sticky="ew")
        ttk.Label(row1, text="Server folder:").grid(row=0, column=0)
        self.folder_var = self.app.server_folder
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
        self.version_box = ttk.Combobox(row2, textvariable=self.version_var, width=12,
                                        values=self._versions)
        self.version_box.grid(row=0, column=1, padx=(10, 14))
        self.install_btn = ttk.Button(row2, text="Install the server", style="Big.TButton",
                                       command=self.install)
        self.install_btn.grid(row=0, column=2)
        ttk.Label(row2, text="(choose one, or type it)",
                  style="Muted.TLabel").grid(row=0, column=3, padx=(10, 0))
        self.versions_note = tk.StringVar(value="")
        ttk.Label(row2, textvariable=self.versions_note, style="Muted.TLabel").grid(
            row=0, column=4, padx=(10, 0))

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

        usage_card = ttk.Frame(self.body, style="Card.TFrame", padding=(16, 10))
        usage_card.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        usage_card.columnconfigure(0, weight=1)
        usage_head = ttk.Frame(usage_card, style="CardInner.TFrame")
        usage_head.grid(row=0, column=0, sticky="ew")
        usage_head.columnconfigure(0, weight=1)
        ttk.Label(usage_head, text="Server use", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        self.usage_badge = make_badge(usage_head)
        self.usage_badge.grid(row=0, column=1, sticky="e")
        self.usage_refresh_btn = ttk.Button(usage_head, text="Refresh",
                                             command=self.refresh_usage)
        self.usage_refresh_btn.grid(row=0, column=2, padx=(10, 0))
        self.usage_var = tk.StringVar(value="")
        ttk.Label(usage_card, textvariable=self.usage_var, style="Card.TLabel",
                  wraplength=760, justify="left").grid(row=1, column=0, sticky="w",
                                                        pady=(6, 0))
        self.speed_var = tk.StringVar(value="")
        ttk.Label(usage_card, textvariable=self.speed_var, style="Card.TLabel",
                  wraplength=760, justify="left").grid(row=2, column=0, sticky="w",
                                                        pady=(4, 0))

        memory_row = ttk.Frame(usage_card, style="CardInner.TFrame")
        memory_row.grid(row=3, column=0, sticky="ew", pady=(8, 0))
        ttk.Label(memory_row, text="Memory the server may use:", style="Card.TLabel").grid(
            row=0, column=0, sticky="w")
        self.memory_var = tk.StringVar(
            value=be.memory_choice_label(be.server_memory()))
        self.memory_box = ttk.Combobox(
            memory_row, textvariable=self.memory_var, width=10, state="readonly",
            values=[be.memory_choice_label(size) for size in be.SERVER_MEMORY_CHOICES])
        self.memory_box.grid(row=0, column=1, padx=(10, 14))
        self.memory_box.bind("<<ComboboxSelected>>", lambda _event: self.save_memory())
        self.memory_note = tk.StringVar(value="")
        ttk.Label(memory_row, textvariable=self.memory_note, style="CardMuted.TLabel").grid(
            row=0, column=2, sticky="w")
        self.memory_warning_var = tk.StringVar(value="")
        self.memory_warning = tk.Label(
            usage_card, textvariable=self.memory_warning_var, font=FONT_SMALL,
            bg=STATUS_COLORS["warn"][0], fg=AMBER, anchor="w", justify="left",
            padx=12, pady=6, wraplength=740)
        self.memory_warning.grid(row=4, column=0, sticky="ew", pady=(8, 0))
        self.memory_warning.grid_remove()
        self._refresh_memory()

        self._address_row = ttk.Frame(self.body)
        self._address_row.grid(row=5, column=0, sticky="ew", pady=(14, 0))
        self.address_var = tk.StringVar(value="")
        self.address_label = tk.Label(self._address_row, textvariable=self.address_var,
                                      font=FONT_BOLD, bg="#ffffff", fg=TEXT, anchor="w",
                                      justify="left", padx=14, pady=10,
                                      highlightthickness=1, highlightbackground=BORDER)
        self.address_label.grid(row=0, column=0, sticky="ew")
        self.copy_btn = ttk.Button(self._address_row, text="Copy address",
                                    command=self.copy_address, state="disabled")
        self.copy_btn.grid(row=0, column=1, padx=(10, 0))
        self._address_row.columnconfigure(0, weight=1)
        self._address_row.grid_remove()

        harden_row = ttk.Frame(self.body)
        harden_row.grid(row=4, column=0, sticky="w", pady=(12, 0))
        self.harden_btn = ttk.Button(harden_row, text="Harden server", style="Big.TButton",
                                      command=self.harden)
        self.harden_btn.grid(row=0, column=0)
        ttk.Label(harden_row, text="(safer settings: online mode, whitelist, RCON off)",
                  style="Muted.TLabel").grid(row=0, column=1, padx=(10, 0))

        self._share_row = ttk.Frame(self.body)
        self._share_row.grid(row=6, column=0, sticky="w", pady=(12, 0))
        self.share_btn = ttk.Button(self._share_row, text="Start Playit",
                                    style="Big.TButton", command=self.share, state="disabled")
        self.share_btn.grid(row=0, column=0)
        self.unshare_btn = ttk.Button(self._share_row, text="Stop Playit",
                                      command=self.stop_sharing, state="disabled")
        self.unshare_btn.grid(row=0, column=1, padx=(10, 0))
        self.copy_link_btn = ttk.Button(self._share_row, text="Copy public address",
                                        command=self.copy_link, state="disabled")
        self.copy_link_btn.grid(row=0, column=2, padx=(10, 0))
        ttk.Button(self._share_row, text="Open Playit website",
                   command=self.open_playit_website).grid(row=0, column=3, padx=(10, 0))
        ttk.Label(self._share_row, text="(no port forwarding needed)",
                  style="Muted.TLabel").grid(row=0, column=4, padx=(10, 0))

        self.public_var = tk.StringVar(value="")
        self.public_label = tk.Label(
            self.body, textvariable=self.public_var, font=FONT_BOLD,
            bg=STATUS_COLORS["ok"][0], fg=GREEN,
            anchor="w", justify="left", padx=16, pady=12, wraplength=620,
            highlightthickness=1, highlightbackground=STATUS_BORDERS["ok"])
        self.public_label.grid(row=7, column=0, sticky="ew", pady=(10, 0))
        self.public_label.grid_remove()
        self.public_note = ttk.Label(
            self.body, style="Muted.TLabel", wraplength=760, justify="left",
            text="")
        self.public_note.grid(row=8, column=0, sticky="w", pady=(4, 0))
        self.public_note.grid_remove()
        self.playit_address_row = ttk.Frame(self.body)
        self.playit_address_row.grid(row=9, column=0, sticky="ew", pady=(8, 0))
        ttk.Label(self.playit_address_row, text="Playit address:").grid(row=0, column=0)
        self.playit_address_var = tk.StringVar(value="")
        self.playit_address_entry = ttk.Entry(
            self.playit_address_row, textvariable=self.playit_address_var, state="disabled")
        self.playit_address_entry.grid(row=0, column=1, sticky="ew", padx=(10, 10))
        self.playit_address_entry.bind("<Return>", lambda _event: self.use_playit_address())
        self.use_playit_address_btn = ttk.Button(
            self.playit_address_row, text="Use this address", command=self.use_playit_address,
            state="disabled")
        self.use_playit_address_btn.grid(row=0, column=2)
        self.playit_address_row.columnconfigure(1, weight=1)
        self.playit_address_row.grid_remove()

        command_row = ttk.Frame(self.body)
        command_row.grid(row=10, column=0, sticky="ew", pady=(12, 0))
        ttk.Label(command_row, text="Command:").grid(row=0, column=0)
        self.command_var = tk.StringVar(value="")
        self.command_entry = ttk.Entry(command_row, textvariable=self.command_var,
                                       state="disabled")
        self.command_entry.grid(row=0, column=1, sticky="ew", padx=(10, 10))
        self.command_entry.bind("<Return>", lambda _event: self.send_command())
        self.send_btn = ttk.Button(command_row, text="Send", command=self.send_command,
                                    state="disabled")
        self.send_btn.grid(row=0, column=2)
        command_row.columnconfigure(1, weight=1)

        shortcuts = ttk.Frame(self.body)
        shortcuts.grid(row=11, column=0, sticky="ew", pady=(8, 0))
        self.shortcut_buttons = {}
        for column in range(4):
            shortcuts.columnconfigure(column, weight=1, uniform="shortcut")
        for index, (label, command) in enumerate(self.SHORTCUT_COMMANDS):
            row, column = divmod(index, 4)
            button_label = label.replace(" after they die", "\nafter they die")
            button = ttk.Button(
                shortcuts, text=button_label, state="disabled",
                command=lambda name=label: self.send_shortcut(name))
            button.grid(row=row, column=column, sticky="ew",
                        padx=(0 if column == 0 else 6, 0), pady=(0, 6))
            self.shortcut_buttons[label] = button

        backup_row = ttk.Frame(self.body)
        backup_row.grid(row=12, column=0, sticky="w", pady=(12, 0))
        ttk.Button(backup_row, text="Back up the Minecraft world…",
                   command=lambda: self.app.show_page("backups")).grid(row=0, column=0)
        ttk.Label(backup_row, text="(one file with the world and the website)",
                  style="Muted.TLabel").grid(row=0, column=1, padx=(10, 0))

        self.storage = StoragePanel(self.body, self._server_folder,
                                    "Storage for the Minecraft server")
        self.storage.grid(row=13, column=0, sticky="ew", pady=(14, 0))

        service_card = ttk.Frame(self.body, style="Card.TFrame", padding=(18, 16))
        service_card.grid(row=14, column=0, sticky="ew", pady=(14, 0))
        service_card.columnconfigure(0, weight=1)
        ttk.Label(service_card, text="Keep the server running on its own",
                  style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")
        self.service_var = tk.StringVar(value="")
        ttk.Label(service_card, textvariable=self.service_var, style="Card.TLabel",
                  wraplength=760, justify="left").grid(row=1, column=0, sticky="w", pady=(6, 0))
        service_buttons = ttk.Frame(service_card, style="CardInner.TFrame")
        service_buttons.grid(row=2, column=0, sticky="w", pady=(12, 0))
        self.service_install_btn = ttk.Button(service_buttons, text="Install the service",
                                              style="Big.TButton",
                                              command=self.install_service)
        self.service_install_btn.grid(row=0, column=0)
        self.service_remove_btn = ttk.Button(service_buttons, text="Remove the service",
                                             command=self.remove_service, state="disabled")
        self.service_remove_btn.grid(row=0, column=1, padx=(10, 0))
        self.service_refresh_btn = ttk.Button(service_buttons, text="Refresh",
                                              command=self.refresh_service)
        self.service_refresh_btn.grid(row=0, column=2, padx=(10, 0))
        ttk.Label(service_card,
                  text="The server has to be stopped from this page (press “Stop the server”) "
                       "before the service can be removed.",
                  style="CardMuted.TLabel", wraplength=760, justify="left").grid(
            row=3, column=0, sticky="w", pady=(10, 0))

        settings_card = ttk.Frame(self.body, style="Card.TFrame", padding=(18, 16))
        settings_card.grid(row=15, column=0, sticky="ew", pady=(14, 0))
        settings_card.columnconfigure(1, weight=1)
        ttk.Label(settings_card, text="Server settings",
                  style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(settings_card, text="(read from server.properties)",
                  style="CardMuted.TLabel").grid(row=0, column=1, sticky="w", padx=(10, 0))
        self.settings_vars = {}
        for settings_row, field in enumerate(be.SERVER_SETTINGS_FIELDS, start=1):
            ttk.Label(settings_card, text=field["label"],
                      style="Card.TLabel").grid(row=settings_row, column=0, sticky="w",
                                                pady=(10, 0), padx=(0, 12))
            var = tk.StringVar(value=str(field["default"]))
            self.settings_vars[field["key"]] = var
            if field["kind"] == "choice":
                ttk.Combobox(settings_card, textvariable=var, width=14,
                             values=list(field["choices"]), state="readonly").grid(
                    row=settings_row, column=1, sticky="w", pady=(10, 0))
            else:
                wide = field["kind"] == "text"
                ttk.Entry(settings_card, textvariable=var,
                          width=46 if wide else 8).grid(
                    row=settings_row, column=1, sticky="we" if wide else "w", pady=(10, 0))
        ttk.Button(settings_card, text="Save settings", style="Big.TButton",
                   command=self.save_settings).grid(
            row=len(be.SERVER_SETTINGS_FIELDS) + 1, column=0, columnspan=2, sticky="w",
            pady=(14, 0))
        ttk.Label(settings_card,
                  text="The server has to be restarted for the changes to apply.",
                  style="CardMuted.TLabel", wraplength=760, justify="left").grid(
            row=len(be.SERVER_SETTINGS_FIELDS) + 2, column=0, columnspan=2, sticky="w",
            pady=(10, 0))

        update_row = ttk.Frame(self.body)
        update_row.grid(row=16, column=0, sticky="w", pady=(12, 0))
        self.software_btn = ttk.Button(update_row, text="Update the server software",
                                        style="Big.TButton", command=self.check_software)
        self.software_btn.grid(row=0, column=0)
        self.software_var = tk.StringVar(value=self.SOFTWARE_HINT)
        ttk.Label(update_row, textvariable=self.software_var, style="Muted.TLabel",
                  wraplength=640, justify="left").grid(row=0, column=1, padx=(10, 0))

        self._trouble_busy = False
        self._trouble_lines_shown = False
        self.trouble_card = ttk.Frame(self, style="Card.TFrame", padding=(18, 16))
        self.trouble_card.grid(row=6, column=0, sticky="ew", pady=(12, 0))
        self.trouble_card.columnconfigure(0, weight=1)
        trouble_head = ttk.Frame(self.trouble_card, style="CardInner.TFrame")
        trouble_head.grid(row=0, column=0, sticky="ew")
        trouble_head.columnconfigure(0, weight=1)
        ttk.Label(trouble_head, text="If the server stops",
                  style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")
        self.trouble_btn = ttk.Button(trouble_head, text="What went wrong?",
                                       command=self.check_trouble)
        self.trouble_btn.grid(row=0, column=1, sticky="e")
        self.trouble_var = tk.StringVar(
            value="If the server stops with an error, press “What went wrong?” to read the "
                  "newest log file.")
        ttk.Label(self.trouble_card, textvariable=self.trouble_var, style="Card.TLabel",
                  wraplength=780, justify="left").grid(row=1, column=0, sticky="w",
                                                        pady=(10, 0))
        self.trouble_lines_btn = ttk.Button(self.trouble_card, text="Show the log lines",
                                             command=self.toggle_trouble_lines,
                                             state="disabled")
        self.trouble_lines_btn.grid(row=2, column=0, sticky="w", pady=(10, 0))
        self._trouble_lines_frame = ttk.Frame(self.trouble_card, style="CardInner.TFrame")
        self._trouble_lines_frame.grid(row=3, column=0, sticky="ew", pady=(8, 0))
        self._trouble_lines_frame.columnconfigure(0, weight=1)
        self.trouble_lines_text = tk.Text(
            self._trouble_lines_frame, wrap="word", state="disabled", relief="flat",
            padx=10, pady=8, bg="#0b1220", fg="#cbd5e1", insertbackground="#cbd5e1",
            selectbackground=BLUE, selectforeground="#ffffff",
            highlightthickness=1, highlightbackground="#1e293b",
            font=tkfont.nametofont("TkFixedFont"), height=8)
        self.trouble_lines_text.grid(row=0, column=0, sticky="nsew")
        trouble_scroll = ttk.Scrollbar(self._trouble_lines_frame, orient="vertical",
                                        command=self.trouble_lines_text.yview,
                                        style="Dark.Vertical.TScrollbar")
        self.trouble_lines_text.configure(yscrollcommand=trouble_scroll.set)
        trouble_scroll.grid(row=0, column=1, sticky="ns")
        self._trouble_lines_frame.grid_remove()

        self.set_status("Press “Install the server” to download Paper and Java.", "info")
        self.refresh_service()
        self.folder_var.trace_add("write", self._settings_folder_changed)
        self.after(150, self._drain)
        self.after(15000, self._usage_tick)

    def _server_folder(self):
        return os.path.expanduser(self.folder_var.get().strip() or "~")

    def _refresh_memory(self):
        """Show the chosen amount, how much this computer has, and warn when it is a lot."""
        gigabytes = be.server_memory()
        label = be.memory_choice_label(gigabytes)
        self.memory_var.set(label)
        total = be.total_memory_mb()
        if total:
            self.memory_note.set(f"This computer has {be.format_size(total * 1024 * 1024)} "
                                 "of memory.")
        else:
            self.memory_note.set("How much memory this computer has could not be read.")
        used_mb = float(gigabytes) * 1024
        if total and used_mb > total:
            self.memory_warning_var.set(
                f"{label} is more than this computer has. The server may fail to start or "
                "the computer may slow down or close programs; choose a smaller amount.")
            self.memory_warning.grid()
        elif total and used_mb * 2 > total:
            self.memory_warning_var.set(
                f"{label} is more than half of this computer's memory. The computer and "
                "the server may slow down while it runs; choose a smaller amount if that "
                "happens.")
            self.memory_warning.grid()
        else:
            self.memory_warning_var.set("")
            self.memory_warning.grid_remove()

    def save_memory(self):
        try:
            gigabytes = be.save_server_memory(self.memory_var.get())
        except ValueError as exc:
            self.set_status(str(exc), "bad")
            self._refresh_memory()
            return
        self._refresh_memory()
        label = be.memory_choice_label(gigabytes)
        if self._server_running():
            self.set_status(f"Saved. The server may use {label} of memory from the next "
                            "start, so restart it to apply this.", "info")
        else:
            self.set_status(f"Saved. The server may use {label} of memory when it starts.",
                            "ok")

    def _version(self):
        return self.version_var.get().strip()

    def on_show(self):
        self.storage.refresh()
        self.refresh_service()
        self.refresh_settings()
        self.refresh_usage()
        self._refresh_memory()
        if not self._versions_loaded:
            self._versions_loaded = True
            threading.Thread(target=self._load_versions, daemon=True).start()

    def _load_versions(self):
        try:
            versions = be.paper_versions(lambda _line: None)
        except Exception:
            self._lines.put(("versions_failed", None))
            return
        self._lines.put(("versions", versions))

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
        if self._transitioning or self.server.running:
            return
        folder = self._server_folder()
        version = self._version()
        self._transitioning = True
        self._set_running(False)

        def work(emit):
            chosen = version
            if not chosen:
                emit("Looking up the newest Minecraft version Paper has…")
                chosen = be.paper_latest_version(emit)
            be.install_paper_server(folder, chosen, emit)
            return be.detect_minecraft_version(folder) or chosen

        self.run_job(work, [],
                     "Installing the Minecraft server… Please wait.",
                     on_finish=self._installed, on_error=self._install_failed)

    def _installed(self, version):
        self._transitioning = False
        if version:
            self.version_var.set(version)
        self._set_running(self.server.running)
        self.set_status("The Minecraft server is installed. Press “Start the server” when you "
                        "are ready.", "ok")

    def _install_failed(self, exc):
        self._transitioning = False
        self._set_running(self.server.running)
        self.set_status(f"The Minecraft server could not be installed: {exc}", "bad")

    def start(self):
        if self.server.running or self._transitioning:
            return
        if self._service_running():
            self.set_status("The Minecraft server is already running as the background service. "
                            "Press “Stop the server” if you want to stop it.", "info")
            return
        folder = self._server_folder()
        try:
            self.server.start(folder, self._version(), self._lines.put,
                              on_exit=self._server_exited, memory_gb=be.server_memory())
        except Exception as exc:
            self._set_running(False)
            self.set_status(f"The Minecraft server could not start: {exc}", "bad")
            return
        self._set_running(True)
        self._show_address(folder)
        self._plugins_loaded()
        self.set_status("The Minecraft server is starting. Friends can join in a few seconds.",
                        "ok")

    def stop(self):
        if self._transitioning:
            return
        if self.playit.running:
            self.stop_sharing()
        if not self.server.running:
            if self._service_running():
                self._transitioning = True
                self._set_running(True)
                self.set_status("Stopping the Minecraft server… Please wait.", "info")
                Job(self, self.log, [], be.stop_server_service,
                    on_finish=self._service_stopped, on_error=self._stop_failed).start()
                return
            self._set_running(False)
            return
        self._transitioning = True
        self._set_running(True)
        self.set_status("Stopping the Minecraft server… Please wait.", "info")
        Job(self, self.log, [], self.server.stop, on_finish=self._stopped,
            on_error=self._stop_failed).start()

    def _stopped(self, _result):
        self._transitioning = False
        self._set_running(False)
        self._plugins_loaded()
        self.set_status("The Minecraft server is stopped. Press “Start the server” to run it "
                        "again.", "info")

    def _service_stopped(self, _result):
        self._transitioning = False
        self._plugins_loaded()
        self.refresh_service()
        self.set_status("The Minecraft server is stopped. Press “Start the server” to run it "
                        "again.", "info")

    def _plugins_loaded(self):
        """Tell the plugins page that the jar files in the plugins folder are no longer pending."""
        page = self.app.pages.get("minecraft")
        if page is not None:
            page.clear_restart_flags()

    def _stop_failed(self, exc):
        self._transitioning = False
        self.refresh_service()
        self.set_status(f"The Minecraft server could not stop: {exc}", "bad")

    def restart(self):
        if self._transitioning:
            return
        if not self.server.running:
            if self._service_running():
                self._transitioning = True
                self._set_running(True)
                self.set_status("Restarting the Minecraft server… Please wait.", "info")
                Job(self, self.log, [], be.restart_server_service,
                    on_finish=self._service_restarted, on_error=self._restart_failed).start()
                return
            self.start()
            return
        folder = self._server_folder()
        version = self._version()
        self._transitioning = True
        self._set_running(True)
        self.set_status("Restarting the Minecraft server… Please wait.", "info")

        def work(emit):
            self.server.stop(emit)
            self.server.start(folder, version, self._lines.put,
                              on_exit=self._server_exited, memory_gb=be.server_memory())

        Job(self, self.log, [], work, on_finish=self._restarted,
            on_error=self._restart_failed).start()

    def _restarted(self, _result):
        self._transitioning = False
        running = self.server.running
        self._set_running(running)
        if running:
            self._show_address(self._server_folder())
            self._plugins_loaded()
            self.set_status("The Minecraft server was restarted and is running.", "ok")
        else:
            self.set_status("The Minecraft server stopped and could not start again.", "bad")

    def _service_restarted(self, _result):
        self._transitioning = False
        self.refresh_service()
        if self._service_running():
            self.set_status("The Minecraft server was restarted and is running.", "ok")
        else:
            self.set_status("The Minecraft server stopped and could not start again.", "bad")

    def _restart_failed(self, exc):
        self._transitioning = False
        self.refresh_service()
        self.set_status(f"The Minecraft server could not restart: {exc}", "bad")

    def restart_for_schedule(self, emit=None):
        """Restart the server for the scheduled job. Returns (worked, sentence, skipped).

        Runs on the worker thread, so it only touches the server process and systemd;
        the page is brought up to date again by the caller when this returns.
        """
        say = emit if emit is not None else (lambda _line: None)
        if self._transitioning:
            return False, "The Minecraft server was already starting or stopping.", False
        if self.server.running:
            self._transitioning = True
            try:
                folder = self._server_folder()
                version = self._version()
                self.server.stop(say)
                self.server.start(folder, version, self._lines.put,
                                  on_exit=self._server_exited, memory_gb=be.server_memory())
            finally:
                self._transitioning = False
            if self.server.running:
                return True, "The Minecraft server was restarted.", False
            return False, "The Minecraft server stopped and could not start again.", False
        if self._service_running():
            self._transitioning = True
            try:
                be.restart_server_service(say)
            finally:
                self._transitioning = False
            if self._service_running():
                return True, "The Minecraft server was restarted.", False
            return False, "The Minecraft server stopped and could not start again.", False
        return True, "The Minecraft server is not running.", True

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

    def send_shortcut(self, label):
        """Send a common server command only while the server is ready for commands."""
        command = dict(self.SHORTCUT_COMMANDS)[label]
        if self._transitioning:
            self.set_status("Wait until the server has finished starting or stopping before using a shortcut.",
                            "warn")
            return
        if not self.server.running:
            self.set_status("Start the Minecraft server first to use a shortcut.", "warn")
            return
        try:
            self.server.say(command)
        except Exception as exc:
            self.set_status(f"The command could not be sent: {exc}", "bad")
            return
        self.log.append(f"> {command}")
        self.set_status(f"{label} command sent.", "ok")

    def harden(self):
        if self.server.running or self._transitioning:
            self.set_status("Stop the Minecraft server first, then press “Harden server”.", "warn")
            return
        folder = self._server_folder()
        try:
            plan = be.harden_plan(folder)
        except FileNotFoundError as exc:
            self.set_status(str(exc), "warn")
            return
        if not plan["changes"]:
            self.set_status("Nothing to change — the server settings are already safe.", "ok")
            return
        if not messagebox.askyesno("Make the server safer?", self._harden_preview(plan)):
            self.set_status("Nothing was changed.", "info")
            return
        self.run_job(lambda emit: be.apply_server_hardening(folder, plan, emit),
                     [self.harden_btn, self.install_btn, self.start_btn],
                     "Making the server safer… Please wait.",
                     on_finish=self._hardened)

    def _harden_preview(self, plan):
        lines = ["These settings in server.properties will change:", ""]
        for change in plan["changes"]:
            now = change["now"] or "(not set)"
            new = change["new"]
            if change["key"] == "rcon.password":
                new = "a new long random password"
            lines.append(f"  {change['key']}: {now} → {new}")
        lines += ["",
                  "A copy of the old file is kept next to it.",
                  "The server has to be restarted for the new settings to apply.",
                  "",
                  "Do it now?"]
        return "\n".join(lines)

    def _hardened(self, backup):
        self._set_running(self._server_running())
        self.set_status("The server is safer now. Restart the server for the new settings to "
                        "apply.", "ok")

    # ------------------------------------------------------ server settings

    def refresh_settings(self):
        """Read the editable settings from server.properties into the card."""
        values = be.read_server_settings(self._server_folder())
        for field in be.SERVER_SETTINGS_FIELDS:
            self.settings_vars[field["key"]].set(str(values.get(field["key"],
                                                             field["default"])))

    def _settings_folder_changed(self, *_args):
        self.refresh_settings()

    def save_settings(self):
        values = {field["key"]: self.settings_vars[field["key"]].get()
                  for field in be.SERVER_SETTINGS_FIELDS}
        problems = be.validate_server_settings(values)
        if problems:
            self.set_status("The settings were not saved: " + " ".join(problems), "warn")
            return
        folder = self._server_folder()
        self.run_job(lambda emit: be.save_server_settings(folder, values, emit),
                     [],
                     "Saving the server settings… Please wait.",
                     on_finish=self._settings_saved, on_error=self._settings_failed)

    def _settings_saved(self, changed):
        if changed:
            self.set_status("The server settings are saved. Restart the server for the "
                            "changes to apply.", "ok")
        else:
            self.set_status("Nothing to change — the server settings are already saved like "
                            "this.", "ok")

    def _settings_failed(self, exc):
        self.set_status(f"The server settings could not be saved: {exc}", "bad")

    # ----------------------------------------------------- background service

    def _service_running(self):
        return self._service_state == "running"

    def _server_running(self):
        """Whether the server runs, started from this page or by the background service."""
        return self.server.running or self._service_running()

    def refresh_service(self):
        """Read whether the background service is set up and running, and say so in plain words."""
        self._service_state = be.server_service_state()
        if self._service_state == "not installed":
            self.service_var.set(
                "No background service is set up yet. Press “Install the service” to start the "
                "server by itself after the computer boots, and to start it again if it stops "
                "unexpectedly.")
        elif self._service_state == "running":
            self.service_var.set("The background service is set up and the Minecraft server is "
                                 "running.")
        else:
            self.service_var.set("The background service is set up, but the Minecraft server is "
                                 "stopped.")
        if self._service_running() and not self.server.running and not self._address:
            self._show_address(self._server_folder())
        self._set_running(self._server_running())

    def install_service(self):
        if self._transitioning:
            return
        if self._server_running():
            self.set_status("Stop the Minecraft server first (press “Stop the server”), then "
                            "install the service.", "warn")
            return
        folder = self._server_folder()
        version = self._version()
        self._transitioning = True
        self._set_running(False)
        self.run_job(lambda emit: be.install_server_service(folder, version, emit,
                                                            memory_gb=be.server_memory()),
                     [],
                     "Setting up the background service… Please wait.",
                     on_finish=self._service_installed,
                     on_error=self._service_install_failed)

    def _service_installed(self, _result):
        self._transitioning = False
        self.refresh_service()
        if self._service_running():
            self.set_status("The background service is set up and the Minecraft server is running.",
                            "ok")
        else:
            self.set_status("The background service is set up. The Minecraft server starts by "
                            "itself after the computer boots.", "ok")
        self.after(3000, self.refresh_service)

    def _service_install_failed(self, exc):
        self._transitioning = False
        self.refresh_service()
        self.set_status(f"The background service could not be set up: {exc}", "bad")

    def remove_service(self):
        if self._transitioning:
            return
        if self._server_running():
            self.set_status("Stop the Minecraft server first (press “Stop the server”), then "
                            "remove the service.", "warn")
            return
        if not messagebox.askyesno(
                "Remove the background service?",
                "Remove the background service?\n\n"
                "The Minecraft server then only runs when you press “Start the server” here. "
                "Your server folder and settings stay as they are."):
            return
        self._transitioning = True
        self._set_running(False)
        self.set_status("Removing the background service… Please wait.", "info")
        Job(self, self.log, [], be.remove_server_service,
            on_finish=self._service_removed, on_error=self._service_remove_failed).start()

    def _service_removed(self, _result):
        self._transitioning = False
        self.refresh_service()
        self.set_status("The background service is removed. The server now starts only from this "
                        "page.", "ok")

    def _service_remove_failed(self, exc):
        self._transitioning = False
        self.refresh_service()
        self.set_status(f"The background service could not be removed: {exc}", "bad")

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

    def share(self):
        if self._sharing or self.playit.running:
            return
        if not self._server_running():
            self.set_status("Start the Minecraft server first, then start Playit.", "warn")
            return
        self._sharing = True
        self._playit_claim_url = ""
        self.set_status("Starting Playit… The first time, a password window may open to install it.",
                        "info")
        self._set_playit_controls()
        Job(self, self.log, [self.share_btn, self.unshare_btn, self.copy_link_btn,
                             self.use_playit_address_btn, self.details_btn],
            lambda emit: open_playit_agent(emit, self.playit, self._lines),
            on_finish=self._playit_started, on_error=self._sharing_failed).start()

    def _playit_started(self, _result):
        self._sharing = False
        self._playit_active = self.playit.running
        port = be.server_port(self._server_folder())
        self.public_note.configure(
            text=("If this is the first time, approve the Playit page that opens to connect this "
                  "computer to your account. Then create a Minecraft Java tunnel in Playit's "
                  "Tunnels page for server port " + str(port) + ". Copy the public address into "
                  "the box below. Keep Playit and the Minecraft server running while friends play."))
        self.public_note.grid()
        self.playit_address_row.grid()
        self._set_playit_controls()
        self.set_status("Playit is running. Connect this computer, create a Minecraft tunnel, "
                        "then paste its address below.", "info")

    def _sharing_failed(self, exc):
        self._sharing = False
        self.show_details(True)
        self._set_playit_controls()
        self.set_status(f"Playit could not be started: {exc}", "bad")

    def open_playit_website(self):
        webbrowser.open("https://playit.gg/account/tunnels")

    def use_playit_address(self):
        try:
            address = be.check_playit_address(self.playit_address_var.get())
        except ValueError as exc:
            self.set_status(str(exc), "warn")
            return
        if not self.playit.running:
            self.set_status("Start Playit first, then use the address from its Tunnels page.", "warn")
            return
        self._public_url = address
        self.clipboard_clear()
        self.clipboard_append(address)
        self.public_var.set(f"Minecraft players join at:\n{address}")
        self.public_label.grid()
        self._set_playit_controls()
        self.set_status("Address copied. Send it to your players, and keep Playit and the server "
                        "running.", "ok")
        self.log.append(f"Playit address to share: {address}")

    def stop_sharing(self):
        self._playit_active = False
        self.playit.stop(self.log.append)
        self._public_url = ""
        self.playit_address_var.set("")
        self._set_playit_controls()
        self.set_status("Playit is stopped. Your Minecraft tunnel is offline.", "info")

    def copy_link(self):
        if not self._public_url:
            return
        self.clipboard_clear()
        self.clipboard_append(self._public_url)
        self.set_status("Public address copied. You can now paste it into a message.", "ok")

    def _set_playit_controls(self):
        running = self.playit.running
        if not running and not self._sharing:
            self._public_url = ""
            self.public_var.set("")
            self.public_label.grid_remove()
            self.public_note.grid_remove()
            self.playit_address_row.grid_remove()
        active = self._server_running() and not self._transitioning
        self.share_btn.state(
            ["!disabled"] if active and not running and not self._sharing else ["disabled"])
        self.unshare_btn.state(["!disabled"] if running else ["disabled"])
        self.copy_link_btn.state(["!disabled"] if self._public_url and running else ["disabled"])
        self.playit_address_entry.state(["!disabled"] if running else ["disabled"])
        self.use_playit_address_btn.state(["!disabled"] if running else ["disabled"])

    def close(self):
        self._playit_active = False
        self.playit.stop(wait=True)
        if self.server.running:
            self.server.stop()

    def _set_running(self, running):
        service = self._service_running()
        running = bool(running) or service
        self._running_ui = self.server.running
        busy = self._transitioning
        active = running and not busy
        own = active and self.server.running
        self.start_btn.state(["disabled"] if running or busy else ["!disabled"])
        for button in (self.stop_btn, self.restart_btn, self.copy_btn):
            button.state(["!disabled"] if active else ["disabled"])
        self.send_btn.state(["!disabled"] if own else ["disabled"])
        self.command_entry.state(["!disabled"] if own else ["disabled"])
        for button in self.shortcut_buttons.values():
            button.state(["!disabled"] if own else ["disabled"])
        for widget in (self.folder_entry, self.browse_btn, self.version_box):
            widget.state(["disabled"] if running or busy else ["!disabled"])
        self.install_btn.state(["disabled"] if running or busy else ["!disabled"])
        self.harden_btn.state(["disabled"] if running or busy else ["!disabled"])
        self.software_btn.state(["disabled"] if running or busy else ["!disabled"])
        if running or busy:
            self.software_var.set("Stop the Minecraft server first — its software can only be "
                                  "updated while it is stopped.")
        else:
            self.software_var.set(self.SOFTWARE_HINT)
        self.service_install_btn.state(
            ["!disabled"] if self._service_state == "not installed" and not running and not busy
            else ["disabled"])
        self.service_remove_btn.state(
            ["!disabled"] if self._service_state in ("running", "stopped") and not busy
            else ["disabled"])
        self._set_playit_controls()
        if active:
            self._address_row.grid()
        else:
            self._address_row.grid_remove()
        if not busy and not self._usage_busy:
            self.refresh_usage()
        home = getattr(self.app, "pages", {}).get("home")
        if home is not None and hasattr(home, "refresh_minecraft"):
            home.refresh_minecraft()

    def refresh_usage(self):
        """Read the server's memory, CPU use and speed now, without freezing the window."""
        if self._usage_busy:
            return
        self._usage_busy = True
        self.usage_refresh_btn.state(["disabled"])
        self._set_usage_badge("Checking…", "info")
        folder = self._server_folder()

        def work(_emit):
            if self.server.running:
                pid = self.server.pid
            elif self._service_running():
                pid = be.server_service_pid()
            else:
                return None
            report = {"metrics": None, "speed": be.server_tick_speed(folder)}
            if pid is None:
                report["metrics"] = RuntimeError("the Minecraft server process could not be found")
                return report
            try:
                report["metrics"] = be.process_metrics(pid)
            except RuntimeError as exc:
                report["metrics"] = exc
            return report

        Job(self, QuietLog(), [self.usage_refresh_btn], work,
            on_finish=self._show_usage, on_error=self._usage_failed).start()

    def _set_usage_badge(self, text, kind):
        paint_badge(self.usage_badge, text, kind)

    def _show_usage(self, report):
        self._usage_busy = False
        self.usage_refresh_btn.state(["!disabled"])
        if report is None:
            self._set_usage_badge("Stopped", "info")
            self.usage_var.set("The Minecraft server is stopped, so there is no memory or "
                               "CPU use to show.")
            self.speed_var.set("The Minecraft server is stopped, so its speed cannot be shown.")
            return
        result = report["metrics"]
        if isinstance(result, Exception):
            self._set_usage_badge("Not available", "warn")
            self.usage_var.set(f"Memory and CPU use are not available: {result}.")
        else:
            self._set_usage_badge("Running", "ok")
            cpu = ("—" if result["cpu_percent"] is None else f"{result['cpu_percent']:.0f}%")
            self.usage_var.set(f"Memory: {be.format_size(result['memory'])}, CPU: {cpu}.")
        self._show_speed(report["speed"])

    def _show_speed(self, speed):
        """Say how fast the server runs; the minute averages go under the details."""
        self.speed_var.set(speed["text"])
        if speed["available"]:
            self.log.append(be.describe_tick_averages(speed["averages"]))
        elif speed.get("reason"):
            self.log.append(f"Tick speed: {speed['reason']}")

    def _usage_failed(self, exc):
        self._usage_busy = False
        self.usage_refresh_btn.state(["!disabled"])
        self._set_usage_badge("Not available", "warn")
        self.usage_var.set(f"Memory and CPU use are not available: {exc}.")
        self.speed_var.set("How fast the server runs is not available.")

    def _usage_tick(self):
        """Every 15 seconds, while this page is open, read the server's use again."""
        if self.winfo_ismapped():
            self.refresh_usage()
        self.after(15000, self._usage_tick)

    def check_software(self):
        """Ask Paper for the newest build of this server's own Minecraft version."""
        if self._transitioning or self._server_running():
            self.set_status("Stop the Minecraft server first — its software can only be updated "
                            "while it is stopped.", "warn")
            return
        folder = self._server_folder()
        version = self._version() or None
        self.run_job(lambda emit: be.server_software_state(folder, version, emit),
                     [self.software_btn],
                     "Asking Paper for the newest build of this Minecraft version…",
                     on_finish=lambda state: self._software_checked(state, folder),
                     on_error=lambda exc: self.set_status(
                         f"The server software could not be checked: {exc}", "bad"))

    def _software_checked(self, state, folder):
        if not state["installed"]:
            self.set_status("That folder has no server.jar yet. Press “Install the server” first.",
                            "warn")
            return
        version, newest = state["version"], state["newest_build"]
        current = state["current_build"]
        if not state["newer"]:
            self.set_status(f"The server software is already the newest build: build {newest} of "
                            f"Minecraft {version}.", "ok")
            return
        if current is not None:
            this = f"build {current} of Minecraft {version}"
        else:
            this = f"a jar Paper does not list for Minecraft {version}"
        name = state["name"] or f"Paper build {newest}"
        if not messagebox.askyesno(
                "Update the server software?",
                f"Your server.jar is {this}. The newest build on Paper is build {newest} of "
                f"Minecraft {version}.\n\nDownload build {newest} ({name}) and put it in "
                "place? The old jar is kept as server.jar.previous, and the server has to be "
                "restarted to use the new build."):
            return
        self.run_job(lambda emit: be.update_server_software(folder, version, emit),
                     [self.software_btn],
                     f"Downloading Paper build {newest} of Minecraft {version}… Please wait.",
                     on_finish=self._software_updated,
                     on_error=lambda exc: self.set_status(
                         f"The server software could not be updated: {exc}", "bad"))

    def _software_updated(self, result):
        if not result.get("updated"):
            self.set_status(f"The server software is already the newest build: build "
                            f"{result['build']} of Minecraft {result['version']}.", "ok")
            return
        self.set_status(
            f"The server software is now build {result['build']} of Minecraft "
            f"{result['version']}. The old jar is kept as {os.path.basename(result['previous'])}; "
            "restart the Minecraft server to use the new build.", "ok")

    def check_trouble(self):
        """Read the newest log file and show in plain words what went wrong."""
        if self._trouble_busy:
            return
        self._trouble_busy = True
        self.trouble_btn.state(["disabled"])
        self.trouble_lines_btn.state(["disabled"])
        self.trouble_var.set("Reading the newest log file…")
        folder = self._server_folder()
        Job(self, QuietLog(), [self.trouble_btn],
            lambda emit: be.server_log_trouble(folder, emit),
            on_finish=self._show_trouble, on_error=self._trouble_failed).start()

    def _show_trouble(self, report):
        self._trouble_busy = False
        self.trouble_btn.state(["!disabled"])
        if not report:
            return
        self.trouble_var.set(report["message"])
        lines = report.get("lines") or []
        self.trouble_lines_text.configure(state="normal")
        self.trouble_lines_text.delete("1.0", "end")
        if lines:
            self.trouble_lines_text.insert("end", "\n".join(lines) + "\n")
        self.trouble_lines_text.configure(state="disabled")
        self.trouble_lines_btn.state(["!disabled"] if lines else ["disabled"])
        if not lines:
            self._show_trouble_lines(False)

    def _trouble_failed(self, exc):
        self._trouble_busy = False
        self.trouble_btn.state(["!disabled"])
        self.trouble_lines_btn.state(["disabled"])
        self._show_trouble_lines(False)
        self.trouble_var.set(f"The newest log file could not be read: {exc}")

    def toggle_trouble_lines(self):
        self._show_trouble_lines(not self._trouble_lines_shown)

    def _show_trouble_lines(self, show):
        if show:
            self._trouble_lines_frame.grid()
            self.trouble_lines_btn.configure(text="Hide the log lines")
        else:
            self._trouble_lines_frame.grid_remove()
            self.trouble_lines_btn.configure(text="Show the log lines")
        self._trouble_lines_shown = bool(show)

    def _server_exited(self, code):
        """Called from the server's output thread when the process has ended."""
        self._lines.put(("exited", code))

    def _server_exit_seen(self, code):
        """When the server ended with an error, say what went wrong in the card below."""
        if self._transitioning or self.server.running:
            return
        if code:
            self.check_trouble()

    def _handle_versions(self, event):
        kind, payload = event
        if kind == "versions":
            self._versions = payload
            self.version_box.configure(values=self._versions)
            if self._versions and not self.version_var.get().strip():
                self.version_var.set(self._versions[0])
            self.versions_note.set(f"{len(self._versions)} Minecraft versions available")
        elif kind == "versions_failed":
            self.versions_note.set("Could not load the version list — type the version yourself.")

    def _drain(self):
        try:
            while True:
                item = self._lines.get_nowait()
                if isinstance(item, tuple):
                    if item[0] == "exited":
                        self._server_exit_seen(item[1])
                    else:
                        self._handle_versions(item)
                else:
                    text = str(item)
                    self.log.append(text)
                    match = be.PLAYIT_CLAIM_RE.search(text)
                    if match and match.group(0) != self._playit_claim_url:
                        self._playit_claim_url = match.group(0)
                        self.log.append(f"Opening Playit setup page: {self._playit_claim_url}")
                        try:
                            webbrowser.open(self._playit_claim_url)
                        except Exception as exc:
                            self.log.append(f"Could not open the Playit setup page: {exc}")
        except queue.Empty:
            pass
        if self._playit_active and not self.playit.running:
            self._playit_active = False
            self._public_url = ""
            self.playit_address_var.set("")
            self._set_playit_controls()
            self.set_status("Playit stopped. Your Minecraft tunnel is offline.", "warn")
        if self._running_ui and not self._transitioning and not self.server.running:
            if self.playit.running:
                self.stop_sharing()
            self._set_running(False)
            self.set_status("The Minecraft server stopped.", "info")
        self.after(150, self._drain)


class ModerationPage(BasePage):
    """Bans, mutes, kicks, announcements and the log of what was done from this app."""

    PERIODS = {
        "Until removed": None,
        "1 hour": 1,
        "1 day": 24,
        "7 days": 24 * 7,
        "30 days": 24 * 30,
    }

    def __init__(self, master, app):
        super().__init__(master, app, "Moderation",
                         "See who is banned or muted, kick, ban or mute a player, announce "
                         "something to everyone playing, read what was done from this app, or "
                         "moderate in your own StaffPanel web panel.",
                         links=("moderation", MINECRAFT_LINKS))
        self._rows = []
        self._busy = False
        self._staffpanel = None
        self.rowconfigure(5, weight=0)
        self.rowconfigure(2, weight=1)
        self.body.grid_configure(sticky="nsew")
        self.body.rowconfigure(0, weight=1)
        self.scroll = ScrollArea(self.body)
        self.scroll.grid(row=0, column=0, sticky="nsew")
        page = self.scroll.inner
        page.columnconfigure(0, weight=1)

        row0 = ttk.Frame(page)
        row0.grid(row=0, column=0, sticky="ew")
        ttk.Label(row0, text="Server folder:").grid(row=0, column=0)
        self.folder_var = self.app.server_folder
        self.folder_entry = ttk.Entry(row0, textvariable=self.folder_var)
        self.folder_entry.grid(row=0, column=1, sticky="ew", padx=(10, 10))
        self.browse_btn = ttk.Button(row0, text="Choose…", command=self.browse)
        self.browse_btn.grid(row=0, column=2)
        row0.columnconfigure(1, weight=1)

        panel_card = ttk.Frame(page, style="Card.TFrame", padding=(14, 12))
        panel_card.grid(row=1, column=0, sticky="ew", pady=(12, 0))
        panel_card.columnconfigure(0, weight=1)
        ttk.Label(panel_card, text="StaffPanel — moderation in your browser",
                  style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")
        self.staffpanel_badge = make_badge(panel_card)
        self.staffpanel_badge.grid(row=0, column=1, sticky="e")
        self.staffpanel_var = tk.StringVar(value="Checking whether StaffPanel is installed…")
        ttk.Label(panel_card, textvariable=self.staffpanel_var, style="CardMuted.TLabel",
                  wraplength=760, justify="left").grid(row=1, column=0, columnspan=2, sticky="w",
                                                       pady=(8, 0))
        self.staffpanel_address_var = tk.StringVar(value="")
        ttk.Label(panel_card, textvariable=self.staffpanel_address_var, style="Card.TLabel",
                  wraplength=760, justify="left").grid(row=2, column=0, columnspan=2, sticky="w",
                                                       pady=(6, 0))
        panel_buttons = ttk.Frame(panel_card, style="CardInner.TFrame")
        panel_buttons.grid(row=3, column=0, columnspan=2, sticky="w", pady=(12, 0))
        self.panel_install_btn = ttk.Button(panel_buttons, text="Install StaffPanel",
                                             command=self.install_staffpanel)
        self.panel_install_btn.grid(row=0, column=0)
        self.panel_file_btn = ttk.Button(panel_buttons, text="Install from file…",
                                          command=self.install_staffpanel_from_file)
        self.panel_file_btn.grid(row=0, column=1, padx=(8, 0))
        self.panel_open_btn = ttk.Button(panel_buttons, text="Open StaffPanel",
                                          style="Big.TButton", command=self.open_staffpanel)
        self.panel_open_btn.grid(row=0, column=2, padx=(8, 0))
        self.panel_copy_btn = ttk.Button(panel_buttons, text="Copy address",
                                          command=self.copy_staffpanel_address)
        self.panel_copy_btn.grid(row=0, column=3, padx=(8, 0))

        ttk.Label(page, text="Bans and mutes", font=FONT_BOLD).grid(
            row=2, column=0, sticky="w", pady=(12, 4))
        list_frame = ttk.Frame(page)
        list_frame.grid(row=3, column=0, sticky="ew")
        self.listbox = tk.Listbox(list_frame, height=4, font=FONT_SMALL, activestyle="none",
                                   exportselection=False)
        list_scroll = ttk.Scrollbar(list_frame, orient="vertical", command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=list_scroll.set)
        self.listbox.grid(row=0, column=0, sticky="nsew")
        list_scroll.grid(row=0, column=1, sticky="ns")
        list_frame.columnconfigure(0, weight=1)
        self.listbox.bind("<<ListboxSelect>>", lambda _event: self._update_buttons())

        row3 = ttk.Frame(page)
        row3.grid(row=4, column=0, sticky="w", pady=(6, 0))
        self.refresh_btn = ttk.Button(row3, text="Refresh", command=self.refresh)
        self.refresh_btn.grid(row=0, column=0)
        self.lift_btn = ttk.Button(row3, text="Unban or unmute selected",
                                    command=self.lift_selected, state="disabled")
        self.lift_btn.grid(row=0, column=1, padx=(8, 0))

        card = ttk.Frame(page, style="Card.TFrame", padding=(14, 12))
        card.grid(row=5, column=0, sticky="ew", pady=(12, 0))
        ttk.Label(card, text="Player:", style="Card.TLabel").grid(row=0, column=0, sticky="w")
        self.player_var = tk.StringVar(value="")
        self.player_entry = ttk.Entry(card, textvariable=self.player_var, width=16)
        self.player_entry.grid(row=0, column=1, sticky="w", padx=(8, 14))
        ttk.Label(card, text="Reason:", style="Card.TLabel").grid(row=0, column=2, sticky="w")
        self.reason_var = tk.StringVar(value="")
        self.reason_entry = ttk.Entry(card, textvariable=self.reason_var)
        self.reason_entry.grid(row=0, column=3, sticky="ew", padx=(8, 0))
        card.columnconfigure(3, weight=1)

        ttk.Label(card, text="For:", style="Card.TLabel").grid(row=1, column=0, sticky="w",
                                                                 pady=(10, 0))
        self.period_var = tk.StringVar(value="Until removed")
        self.period_box = ttk.Combobox(card, textvariable=self.period_var, state="readonly",
                                        width=14, values=tuple(self.PERIODS))
        self.period_box.grid(row=1, column=1, sticky="w", padx=(8, 14), pady=(10, 0))
        ttk.Label(card, text="(bans and mutes last until you lift them)",
                  style="CardMuted.TLabel").grid(row=1, column=2, columnspan=2, sticky="w",
                                                  pady=(10, 0))

        buttons = ttk.Frame(card, style="CardInner.TFrame")
        buttons.grid(row=2, column=0, columnspan=4, sticky="w", pady=(12, 0))
        self.kick_btn = ttk.Button(buttons, text="Kick", command=self.kick)
        self.kick_btn.grid(row=0, column=0)
        self.ban_btn = ttk.Button(buttons, text="Ban", command=self.ban)
        self.ban_btn.grid(row=0, column=1, padx=(8, 0))
        self.mute_btn = ttk.Button(buttons, text="Mute", command=self.mute)
        self.mute_btn.grid(row=0, column=2, padx=(8, 0))
        self.unmute_btn = ttk.Button(buttons, text="Unmute", command=self.unmute)
        self.unmute_btn.grid(row=0, column=3, padx=(8, 0))

        saved_announcer = be.read_announcer()
        self.announcer_card = ttk.Frame(page, style="Card.TFrame", padding=(14, 12))
        self.announcer_card.grid(row=6, column=0, sticky="ew", pady=(12, 0))
        self.announcer_card.columnconfigure(1, weight=1)
        ttk.Label(self.announcer_card, text="Announcer — tell everyone playing",
                  style="CardTitle.TLabel").grid(row=0, column=0, columnspan=7, sticky="w")

        ttk.Label(self.announcer_card, text="Restart type:", style="Card.TLabel").grid(
            row=1, column=0, sticky="w", pady=(10, 0))
        self.level_var = tk.StringVar(
            value=be.ANNOUNCE_LEVEL_LABELS[saved_announcer["level"]])
        self.level_box = ttk.Combobox(
            self.announcer_card, textvariable=self.level_var, width=15, state="readonly",
            values=[be.ANNOUNCE_LEVEL_LABELS[key] for key in be.ANNOUNCE_LEVELS])
        self.level_box.grid(row=1, column=1, sticky="w", padx=(8, 16), pady=(10, 0))
        self.level_box.bind("<<ComboboxSelected>>",
                            lambda _event: self._update_announcer_preview())

        ttk.Label(self.announcer_card, text="Heading colour:", style="Card.TLabel").grid(
            row=1, column=2, sticky="w", pady=(10, 0))
        self.heading_color_var = tk.StringVar(
            value=be.announce_color_label(saved_announcer["heading_color"]))
        self.heading_color_box = ttk.Combobox(
            self.announcer_card, textvariable=self.heading_color_var, width=12,
            state="readonly", values=[label for label, _code in be.ANNOUNCE_COLORS])
        self.heading_color_box.grid(row=1, column=3, sticky="w", padx=(8, 16), pady=(10, 0))
        self.heading_color_box.bind("<<ComboboxSelected>>",
                                    lambda _event: self._update_announcer_preview())

        ttk.Label(self.announcer_card, text="Text colour:", style="Card.TLabel").grid(
            row=1, column=4, sticky="w", pady=(10, 0))
        self.text_color_var = tk.StringVar(
            value=be.announce_color_label(saved_announcer["text_color"]))
        self.text_color_box = ttk.Combobox(
            self.announcer_card, textvariable=self.text_color_var, width=12,
            state="readonly", values=[label for label, _code in be.ANNOUNCE_COLORS])
        self.text_color_box.grid(row=1, column=5, sticky="w", padx=(8, 0), pady=(10, 0))
        self.text_color_box.bind("<<ComboboxSelected>>",
                                 lambda _event: self._update_announcer_preview())

        ttk.Label(self.announcer_card, text="Message:", style="Card.TLabel").grid(
            row=2, column=0, sticky="w", pady=(10, 0))
        self.message_var = tk.StringVar(value="")
        self.message_entry = ttk.Entry(self.announcer_card, textvariable=self.message_var)
        self.message_entry.grid(row=2, column=1, columnspan=5, sticky="ew", padx=(8, 10),
                                pady=(10, 0))
        self.message_entry.bind("<Return>", lambda _event: self.broadcast())
        self.message_var.trace_add("write", lambda *_args: self._update_announcer_preview())
        self.announce_btn = ttk.Button(self.announcer_card, text="Send announcement",
                                        style="Big.TButton", command=self.broadcast)
        self.announce_btn.grid(row=2, column=6, sticky="e", pady=(10, 0))

        preview_row = ttk.Frame(self.announcer_card, style="CardInner.TFrame")
        preview_row.grid(row=3, column=0, columnspan=7, sticky="w", pady=(10, 0))
        ttk.Label(preview_row, text="Preview:", style="CardMuted.TLabel").pack(side="left")
        self.announcer_preview_head = tk.Label(
            preview_row, text="", font=FONT_BOLD, bg=CARD_BG, fg=TEXT, anchor="w")
        self.announcer_preview_head.pack(side="left", padx=(8, 8))
        self.announcer_preview_text = tk.Label(
            preview_row, text="", font=FONT_SMALL, bg=CARD_BG, fg=TEXT, anchor="w")
        self.announcer_preview_text.pack(side="left")
        ttk.Label(self.announcer_card,
                  text="Shown in chat to everyone playing. Leave the message empty to use "
                       "the words built into the chosen restart type.",
                  style="CardMuted.TLabel", wraplength=760, justify="left").grid(
            row=4, column=0, columnspan=7, sticky="w", pady=(6, 0))
        self._update_announcer_preview()

        ttk.Label(page, text="Action log", font=FONT_BOLD).grid(
            row=7, column=0, sticky="w", pady=(12, 4))
        log_frame = ttk.Frame(page)
        log_frame.grid(row=8, column=0, sticky="ew")
        self.action_log = tk.Listbox(log_frame, height=5, font=FONT_SMALL, activestyle="none",
                                      exportselection=False)
        log_scroll = ttk.Scrollbar(log_frame, orient="vertical", command=self.action_log.yview)
        self.action_log.configure(yscrollcommand=log_scroll.set)
        self.action_log.grid(row=0, column=0, sticky="nsew")
        log_scroll.grid(row=0, column=1, sticky="ns")
        log_frame.columnconfigure(0, weight=1)

        self.scroll.bind_wheel()
        self.set_status("Open this page to see who is banned or muted.", "info")
        self.refresh()
        self.after(10000, self._poll)

    def _action_buttons(self):
        return [self.refresh_btn, self.kick_btn, self.ban_btn, self.mute_btn,
                self.unmute_btn, self.announce_btn, self.panel_install_btn,
                self.panel_file_btn, self.panel_open_btn, self.panel_copy_btn]

    def _server_running(self):
        page = getattr(self.app, "pages", {}).get("server")
        return bool(page is not None and (page.server.running or page._service_running()))

    def _set_panel_badge(self, text, kind):
        paint_badge(self.staffpanel_badge, text, kind)

    def _update_panel_buttons(self):
        state = self._staffpanel or {}
        ready = bool(state.get("enabled")) and bool(state.get("panel_enabled"))
        busy = self._busy
        self.panel_install_btn.state(["!disabled"] if not busy else ["disabled"])
        self.panel_file_btn.state(["!disabled"] if not busy else ["disabled"])
        can_open = ready and not busy and (state.get("remote") or self._server_running())
        self.panel_open_btn.state(["!disabled"] if can_open else ["disabled"])
        self.panel_copy_btn.state(["!disabled"] if ready and not busy else ["disabled"])

    def refresh_staffpanel(self):
        """Say whether StaffPanel is installed and where its web panel is, and set the buttons."""
        state = be.staffpanel_state(self._server_folder())
        self._staffpanel = state
        running = self._server_running()
        if not state["installed"]:
            self._set_panel_badge("Not installed", "info")
            self.staffpanel_var.set(
                "Use your own StaffPanel plugin for moderation: bans, mutes, kicks, warnings, "
                "appeals and player history in a web panel that runs on this server. Press "
                "“Install StaffPanel” to put it in the plugins folder.")
            self.staffpanel_address_var.set("")
        elif not state["enabled"]:
            self._set_panel_badge("Switched off", "warn")
            self.staffpanel_var.set(
                "StaffPanel is in the plugins folder but switched off. Switch it on under "
                "Minecraft plugins, then restart the server.")
            self.staffpanel_address_var.set("")
        elif not state["panel_enabled"]:
            self._set_panel_badge("Panel is off", "warn")
            self.staffpanel_var.set(
                "StaffPanel is installed, but its web panel is switched off in "
                "plugins/StaffPanel/config.yml (panel.enabled: false).")
            self.staffpanel_address_var.set("")
        else:
            label = f"StaffPanel {state['version']}" if state["version"] else "StaffPanel"
            self._set_panel_badge("Installed", "ok")
            text = (f"{label} is installed. Kick, ban, mute and unmute on this page go through "
                    "StaffPanel, so every punishment shows up in your panel.")
            if not state["started"]:
                text += (" The first time you sign in, use admin and changeme, and change the "
                         "password at once.")
            self.staffpanel_var.set(text)
            if state["remote"]:
                self.staffpanel_address_var.set(
                    f"Your panel: {state['site_url']}  (on this computer: {state['local_url']})")
            elif running:
                self.staffpanel_address_var.set(
                    f"Open your panel at {state['local_url']}  ·  from another device at home: "
                    f"{state['network_url']}")
            else:
                self.staffpanel_address_var.set(
                    f"Start the Minecraft server to use your panel — it will be at "
                    f"{state['local_url']}.")
        self._update_panel_buttons()

    def _install_panel_note(self):
        if self._server_running():
            return "Restart the Minecraft server to load it."
        return "It will be loaded the next time the server starts."

    def _flag_plugin_page(self, result):
        """The jar in the plugins folder changed, so the plugins page flags a restart."""
        page = getattr(self.app, "pages", {}).get("minecraft")
        if page is None or not result.get("filename"):
            return
        if hasattr(page, "_mark_changed"):
            page._mark_changed(result["filename"])
            if page.winfo_ismapped():
                page.refresh_installed()

    def install_staffpanel(self):
        if self._busy:
            return
        folder = self._server_folder()
        restart = self._install_panel_note()

        def done(result):
            self._flag_plugin_page(result)
            label = f"StaffPanel {result['version']}" if result.get("version") else "StaffPanel"
            return f"{label} was installed into the plugins folder. {restart}"

        self._run(lambda emit: be.install_staffpanel(folder, emit),
                  "Downloading StaffPanel from GitHub… Please wait.", done)

    def install_staffpanel_from_file(self):
        if self._busy:
            return
        chosen = filedialog.askopenfilename(
            title="Choose the StaffPanel plugin jar",
            filetypes=[("StaffPanel jar", "*.jar"), ("All files", "*.*")])
        if not chosen:
            return
        folder = self._server_folder()
        restart = self._install_panel_note()

        def done(result):
            self._flag_plugin_page(result)
            label = f"StaffPanel {result['version']}" if result.get("version") else "StaffPanel"
            return f"{label} was installed into the plugins folder. {restart}"

        self._run(lambda emit: be.install_staffpanel_from_file(folder, chosen, emit),
                  "Installing the StaffPanel jar you chose…", done)

    def open_staffpanel(self):
        state = self._staffpanel or {}
        if not state.get("enabled") or not state.get("panel_enabled"):
            self.set_status("Install StaffPanel first.", "warn")
            return
        if not state.get("remote") and not self._server_running():
            self.set_status("Start the Minecraft server first, then open StaffPanel.", "warn")
            return
        url = state["open_url"]
        try:
            webbrowser.open(url)
        except Exception as exc:
            self.set_status(f"The browser could not be opened: {exc}", "bad")
            return
        self.set_status(f"StaffPanel is opening in your browser at {url}", "ok")

    def copy_staffpanel_address(self):
        state = self._staffpanel or {}
        if not state.get("enabled") or not state.get("panel_enabled"):
            self.set_status("Install StaffPanel first.", "warn")
            return
        address = state["share_url"]
        self.clipboard_clear()
        self.clipboard_append(address)
        self.set_status(f"Panel address copied: {address}", "ok")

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

    def _poll(self):
        if self.winfo_ismapped() and not self._busy:
            if be.overdue_moderation():
                self.refresh()
            else:
                self.refresh_staffpanel()
        self.after(10000, self._poll)

    def refresh(self):
        if self._busy:
            return
        if be.overdue_moderation():
            folder = self._server_folder()
            self._busy = True
            self.run_job(lambda emit: be.expire_moderation(folder, emit=emit),
                         self._action_buttons() + [self.lift_btn],
                         "A temporary ban or mute is over. Lifting it on the server…",
                         on_finish=self._lifted, on_error=self._failed)
            return
        self._show_lists()
        if self._rows:
            self.set_status(f"{len(self._rows)} player(s) are banned or muted.", "info")
        else:
            self.set_status("Nobody is banned or muted.", "ok")

    def _lifted(self, lifted):
        self._busy = False
        self._show_lists()
        if lifted:
            self.set_status("Time ran out: " + ", ".join(lifted) + ".", "ok")
        else:
            self.set_status("A temporary ban or mute has run out, but the Minecraft server "
                            "is not answering, so it is still on the list.", "warn")

    def _show_lists(self):
        self._rows = be.read_moderation_list(self._server_folder())
        self.listbox.delete(0, "end")
        for item in self._rows:
            word = "Banned" if item["kind"] == "ban" else "Muted"
            ends = (f"until {be.format_time(item['until'])}" if item["until"]
                    else "until removed")
            line = f"{word} {item['name']} — {item['reason']} — {ends}"
            if item["by"]:
                line += f" — by {item['by']}"
            self.listbox.insert("end", line)
        self.action_log.delete(0, "end")
        for entry in be.read_action_log():
            self.action_log.insert("end", be.log_line(entry))
        self._update_buttons()
        self.refresh_staffpanel()

    def _selected_row(self):
        selection = self.listbox.curselection()
        if not selection or selection[0] >= len(self._rows):
            return None
        return self._rows[selection[0]]

    def _update_buttons(self):
        item = self._selected_row()
        self.lift_btn.state(["disabled"] if item is None else ["!disabled"])
        if item is None:
            self.lift_btn.configure(text="Unban or unmute selected")
        elif item["kind"] == "ban":
            self.lift_btn.configure(text="Unban selected")
        else:
            self.lift_btn.configure(text="Unmute selected")

    def _run(self, work, busy_text, done):
        if self._busy:
            return
        self._busy = True
        self.run_job(work, self._action_buttons(), busy_text,
                     on_finish=lambda result: self._finished(done(result)),
                     on_error=self._failed)

    def _finished(self, message):
        self._busy = False
        self._show_lists()
        self.set_status(message, "ok")

    def _failed(self, exc):
        self._busy = False
        self._show_lists()
        self.set_status(f"That did not work: {exc}", "bad")

    def _player(self):
        try:
            return be.check_player_name(self.player_var.get())
        except ValueError as exc:
            self.set_status(str(exc), "warn")
            return None

    def kick(self):
        player = self._player()
        if not player:
            return
        folder, reason = self._server_folder(), self.reason_var.get().strip()
        self._run(lambda emit: be.kick_player(folder, player, reason, emit=emit),
                  f"Kicking {player}…",
                  lambda _reply: f"{player} was kicked.")

    def ban(self):
        player = self._player()
        if not player:
            return
        folder, reason = self._server_folder(), self.reason_var.get().strip()
        hours = self.PERIODS.get(self.period_var.get())
        busy = f"Banning {player}…"
        if hours:
            busy = f"Banning {player} for {self.period_var.get().lower()}…"

        def done(until):
            if until:
                return f"{player} is banned until {be.format_time(until)}."
            return f"{player} is banned until you unban them."

        self._run(lambda emit: be.ban_player(folder, player, reason, hours, emit=emit),
                  busy, done)

    def mute(self):
        player = self._player()
        if not player:
            return
        folder, reason = self._server_folder(), self.reason_var.get().strip()
        hours = self.PERIODS.get(self.period_var.get())
        busy = f"Muting {player}…"
        if hours:
            busy = f"Muting {player} for {self.period_var.get().lower()}…"

        def done(until):
            if until:
                return f"{player} is muted until {be.format_time(until)}."
            return f"{player} is muted until you unmute them."

        self._run(lambda emit: be.mute_player(folder, player, reason, hours, emit=emit),
                  busy, done)

    def unmute(self):
        player = self._player()
        if not player:
            return
        folder = self._server_folder()
        self._run(lambda emit: be.unmute_player(folder, player, emit=emit),
                  f"Unmuting {player}…",
                  lambda _reply: f"{player} is no longer muted.")

    def lift_selected(self):
        item = self._selected_row()
        if item is None:
            return
        folder, name = self._server_folder(), item["name"]
        if item["kind"] == "ban":
            self._run(lambda emit: be.pardon_player(folder, name, emit=emit),
                      f"Unbanning {name}…",
                      lambda _reply: f"{name} was unbanned.")
        else:
            self._run(lambda emit: be.unmute_player(folder, name, emit=emit),
                      f"Unmuting {name}…",
                      lambda _reply: f"{name} is no longer muted.")

    def _announcer_level(self):
        chosen = self.level_var.get().strip().lower()
        for key, label in be.ANNOUNCE_LEVEL_LABELS.items():
            if chosen in (key, label.lower()):
                return key
        return be.ANNOUNCE_DEFAULT_LEVEL

    def _update_announcer_preview(self):
        """Paint the chat preview in the colours that will appear in the game."""
        if not hasattr(self, "announcer_preview_head"):
            return
        level = self._announcer_level()
        heading = be.check_announce_color(self.heading_color_var.get(),
                                          be.ANNOUNCE_DEFAULT_HEADING_COLOR)
        color = be.check_announce_color(self.text_color_var.get(),
                                        be.ANNOUNCE_DEFAULT_TEXT_COLOR)
        self.announcer_preview_head.configure(
            text=be.announcement_heading(level),
            fg=be.ANNOUNCE_PREVIEW_COLORS.get(heading, "#FFAA00"))
        self.announcer_preview_text.configure(
            text=be.announcement_text(level, self.message_var.get().strip()),
            fg=be.ANNOUNCE_PREVIEW_COLORS.get(color, "#FFFFFF"))

    def broadcast(self):
        level = self._announcer_level()
        heading = be.check_announce_color(self.heading_color_var.get(),
                                          be.ANNOUNCE_DEFAULT_HEADING_COLOR)
        color = be.check_announce_color(self.text_color_var.get(),
                                        be.ANNOUNCE_DEFAULT_TEXT_COLOR)
        message = self.message_var.get().strip()
        try:
            be.save_announcer(level, heading, color)
            command = be.announce_command(level, message, heading, color)
        except ValueError as exc:
            self.set_status(str(exc), "warn")
            return
        page = getattr(self.app, "pages", {}).get("server")
        if page is not None and page.server.running:
            try:
                page.server.say(command)
            except Exception as exc:
                self.set_status(f"The announcement could not be sent: {exc}", "bad")
                return
            be.log_action("announce", be.announcement_summary(level, message))
            self._show_lists()
            self.set_status(
                f"The {be.ANNOUNCE_LEVEL_LABELS[level].lower()} announcement was shown to "
                "everyone playing.", "ok")
            return
        folder = self._server_folder()
        label = be.ANNOUNCE_LEVEL_LABELS[level].lower()
        self._run(
            lambda emit: be.send_announcement(folder, level, message, heading, color,
                                              emit=emit),
            "Announcing the message…",
            lambda _reply: f"The {label} announcement was shown to everyone playing.")


class QuarantinePage(BasePage):
    """The files the virus scan moved to the quarantine folder, with restore and delete."""

    def __init__(self, master, app):
        super().__init__(master, app, "Quarantine",
                         "Files here were moved because the virus scan found them harmful. "
                         "You can put one back where it came from, or delete it for good.")
        self._rows = []
        self._busy = False

        card = ttk.Frame(self.body, style="Card.TFrame", padding=(14, 12))
        card.grid(row=0, column=0, sticky="ew")
        card.columnconfigure(0, weight=1)
        ttk.Label(card, text=f"Quarantine folder: {be.QUARANTINE_DIR}",
                  style="CardMuted.TLabel", wraplength=780, justify="left").grid(
            row=0, column=0, sticky="w", pady=(0, 8))
        self.files = ttk.Treeview(card, columns=("file", "moved", "size"), show="headings",
                                   height=7, selectmode="browse")
        for column, heading, width in (("file", "File", 380), ("moved", "Moved on", 190),
                                       ("size", "Size", 110)):
            self.files.heading(column, text=heading)
            self.files.column(column, width=width)
        self.files.grid(row=1, column=0, sticky="nsew")
        self.files.bind("<<TreeviewSelect>>", lambda _event: self._update_buttons())

        self.empty_var = tk.StringVar(value="")
        ttk.Label(self.body, textvariable=self.empty_var, style="Muted.TLabel",
                  wraplength=780, justify="left").grid(row=1, column=0, sticky="w",
                                                        pady=(8, 0))

        row2 = ttk.Frame(self.body)
        row2.grid(row=2, column=0, sticky="w", pady=(8, 0))
        self.restore_btn = ttk.Button(row2, text="Restore selected", style="Big.TButton",
                                       command=self.restore_selected, state="disabled")
        self.restore_btn.grid(row=0, column=0)
        self.delete_btn = ttk.Button(row2, text="Delete selected",
                                      command=self.delete_selected, state="disabled")
        self.delete_btn.grid(row=0, column=1, padx=(8, 0))
        self.refresh_btn = ttk.Button(row2, text="Refresh", command=self.refresh)
        self.refresh_btn.grid(row=0, column=2, padx=(8, 0))

        self.refresh()

    def on_show(self):
        self.refresh()

    def refresh(self):
        self.files.delete(*self.files.get_children())
        self._rows = []
        try:
            self._rows = be.list_quarantined()
        except PermissionError as exc:
            self.empty_var.set(str(exc))
            self.set_status("The quarantine folder could not be read yet.", "warn")
            self._update_buttons()
            return
        except OSError as exc:
            self.empty_var.set(f"The quarantine folder could not be read: {exc}")
            self.set_status("The quarantine folder could not be read.", "bad")
            self._update_buttons()
            return
        for item in self._rows:
            self.files.insert("", "end", values=(item["name"], item["moved"],
                                                   item["size_text"]))
        if not self._rows:
            self.empty_var.set("There are no files in quarantine right now.")
            self.set_status("No files are in quarantine.", "ok")
        elif len(self._rows) == 1:
            self.empty_var.set("")
            self.set_status("1 file is in quarantine.", "info")
        else:
            self.empty_var.set("")
            self.set_status(f"{len(self._rows)} files are in quarantine.", "info")
        self._update_buttons()

    def _selected(self):
        selection = self.files.selection()
        if not selection:
            return None
        index = self.files.index(selection[0])
        if index >= len(self._rows):
            return None
        return self._rows[index]

    def _update_buttons(self):
        ready = self._selected() is not None and not self._busy
        self.restore_btn.state(["!disabled"] if ready else ["disabled"])
        self.delete_btn.state(["!disabled"] if ready else ["disabled"])

    def _run(self, work, busy_text, done, failed):
        if self._busy:
            return
        self._busy = True
        self.run_job(work, [self.restore_btn, self.delete_btn, self.refresh_btn], busy_text,
                     on_finish=lambda result: self._finished(result, done),
                     on_error=lambda exc: self._failed(exc, failed))

    def _finished(self, result, done):
        self._busy = False
        self.refresh()
        done(result)

    def _failed(self, exc, failed):
        self._busy = False
        self.refresh()
        failed(exc)

    def restore_selected(self):
        item = self._selected()
        if item is None:
            return
        origin = item["from"] or "the folder the scan wrote down"
        if not messagebox.askyesno(
                "Put this file back?",
                f"Put {item['name']} back where it came from?\n\n{origin}"):
            return
        self._run(lambda emit: be.restore_quarantined(item["name"], emit),
                  f"Putting {item['name']} back…",
                  lambda origin: self.set_status(
                      f"{item['name']} was put back at {origin}.", "ok"),
                  lambda exc: self.set_status(
                      f"{item['name']} was not put back: {exc}", "bad"))

    def delete_selected(self):
        item = self._selected()
        if item is None:
            return
        if not messagebox.askyesno(
                "Delete this file for good?",
                f"Delete {item['name']} for good?\n\n"
                "It is removed from the quarantine folder and cannot be put back after that."):
            return
        self._run(lambda emit: be.delete_quarantined(item["name"], emit),
                  f"Deleting {item['name']}…",
                  lambda _name: self.set_status(
                      f"{item['name']} was deleted for good.", "ok"),
                  lambda exc: self.set_status(
                      f"{item['name']} was not deleted: {exc}", "bad"))


class NavItem(tk.Frame):
    """One row of the sidebar: a marker bar and a label that answers the mouse."""

    def __init__(self, master, text, command, images=None):
        super().__init__(master, bg=SIDEBAR_BG, cursor="hand2")
        self.command = command
        self.active = False
        self.images = images or {}
        self.mark = tk.Frame(self, bg=SIDEBAR_BG, width=4)
        self.mark.pack(side="left", fill="y")
        self.icon = None
        if self.images.get("idle") is not None:
            self.icon = tk.Label(self, image=self.images["idle"], bg=SIDEBAR_BG, bd=0)
            self.icon.pack(side="left", padx=(16, 0))
        self.label = tk.Label(self, text=text, font=FONT, bg=SIDEBAR_BG, fg=SIDEBAR_TEXT,
                              anchor="w", padx=16 if self.icon is None else 8, pady=8)
        self.label.pack(side="left", fill="x", expand=True)
        widgets = [self, self.mark, self.label]
        if self.icon is not None:
            widgets.append(self.icon)
        for widget in widgets:
            widget.bind("<Button-1>", self._clicked)
            widget.bind("<Enter>", self._entered)
            widget.bind("<Leave>", self._left)

    def _clicked(self, _event):
        self.command()

    def _entered(self, _event):
        if not self.active:
            self._paint(SIDEBAR_HOVER, "#ffffff")

    def _left(self, _event):
        if not self.active:
            self._paint(SIDEBAR_BG, SIDEBAR_TEXT)

    def _paint(self, bg, fg):
        self.configure(bg=bg)
        self.mark.configure(bg=bg)
        self.label.configure(bg=bg, fg=fg)
        if self.icon is not None:
            self.icon.configure(bg=bg)

    def set_active(self, active):
        self.active = bool(active)
        if self.active:
            self._paint(SIDEBAR_ACTIVE, "#ffffff")
            self.mark.configure(bg=SIDEBAR_MARK)
            self.label.configure(font=FONT_BOLD)
            if self.icon is not None:
                self.icon.configure(bg=SIDEBAR_ACTIVE,
                                     image=self.images.get("active") or self.images["idle"])
        else:
            self._paint(SIDEBAR_BG, SIDEBAR_TEXT)
            self.label.configure(font=FONT)
            if self.icon is not None:
                self.icon.configure(bg=SIDEBAR_BG, image=self.images["idle"])


class BackupsPage(BasePage):
    """One button to save the website and the Minecraft world, and to put one back."""

    BACKUPS_NOTE = ("Putting a backup back overwrites your website folder and your Minecraft "
                    "server folder with the files in it. The Minecraft server is stopped "
                    "first if it is running.")
    CONTENTS_NOTE = ("Only what you choose is copied back, into its place in the website or "
                     "Minecraft folder. Files of the same name there are replaced; other files "
                     "stay as they are.")

    def __init__(self, master, app):
        super().__init__(master, app, "Backups",
                         "Save your website and your Minecraft world in one file, and put one "
                         "back if something goes wrong.")
        self._rows = []
        self._busy = False
        self._stopped_server = False
        self._browse_item = None
        self._contents_busy = False
        self._content_paths = []
        self._folder_paths = set()
        self._folder_sizes = {}
        self._file_sizes = {}
        self._size_texts = {}
        self._node_paths = {}
        self._comparing = False

        card = ttk.Frame(self.body, style="Card.TFrame", padding=(18, 14))
        card.grid(row=0, column=0, sticky="ew")
        card.columnconfigure(0, weight=1)
        ttk.Label(card, text="Make a backup", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        self.folders_var = tk.StringVar(value="")
        ttk.Label(card, textvariable=self.folders_var, style="CardMuted.TLabel",
                  wraplength=780, justify="left").grid(row=1, column=0, sticky="w", pady=(2, 10))
        back_row = ttk.Frame(card, style="CardInner.TFrame")
        back_row.grid(row=2, column=0, sticky="w")
        self.backup_btn = ttk.Button(back_row, text="Back up now", style="Primary.TButton",
                                     command=self.make_backup)
        self.backup_btn.grid(row=0, column=0)
        ttk.Label(back_row, text="(kept in ~/Backups)",
                  style="CardMuted.TLabel").grid(row=0, column=1, padx=(12, 0))

        list_heading = ttk.Frame(self.body)
        list_heading.grid(row=1, column=0, sticky="ew", pady=(16, 4))
        list_heading.columnconfigure(0, weight=1)
        self.title_var = tk.StringVar(value="Saved backups")
        ttk.Label(list_heading, textvariable=self.title_var, font=FONT_BOLD).grid(
            row=0, column=0, sticky="w")
        ttk.Label(list_heading, text="Keep", style="Muted.TLabel").grid(
            row=0, column=1, padx=(12, 5))
        self.keep_var = tk.StringVar(value=str(be.read_backup_keep()))
        self.keep_combo = ttk.Combobox(
            list_heading, textvariable=self.keep_var,
            values=tuple(str(count) for count in be.BACKUP_KEEP_CHOICES),
            state="readonly", width=4)
        self.keep_combo.grid(row=0, column=2)
        self.keep_combo.bind("<<ComboboxSelected>>", self._backup_keep_changed)
        ttk.Label(list_heading, text="newest backups", style="Muted.TLabel").grid(
            row=0, column=3, padx=(5, 0))
        self.backups = ttk.Treeview(self.body, columns=("date", "size", "file"),
                                    show="headings", height=6, selectmode="extended")
        for column, heading, width in (("date", "When", 190), ("size", "Size", 110),
                                       ("file", "File", 360)):
            self.backups.heading(column, text=heading)
            self.backups.column(column, width=width)
        self.backups.grid(row=2, column=0, sticky="nsew")
        self.backups.bind("<<TreeviewSelect>>", lambda _event: self._update_buttons())
        self.body.rowconfigure(2, weight=1)

        self.contents = ttk.Treeview(self.body, show="tree headings", columns=("size",),
                                     height=6, selectmode="browse")
        self.contents.heading("#0", text="File")
        self.contents.column("#0", width=460, anchor="w")
        self.contents.heading("size", text="Size")
        self.contents.column("size", width=110, anchor="w")
        self.contents.grid(row=2, column=0, sticky="nsew")
        self.contents.grid_remove()
        self.contents.bind("<<TreeviewSelect>>",
                            lambda _event: self._update_contents_buttons())
        self.contents.bind("<<TreeviewOpen>>", self._contents_opened)

        self.empty_var = tk.StringVar(value="")
        ttk.Label(self.body, textvariable=self.empty_var, style="Muted.TLabel").grid(
            row=3, column=0, sticky="w", pady=(6, 0))

        self._buttons_row = ttk.Frame(self.body)
        self._buttons_row.grid(row=4, column=0, sticky="w", pady=(8, 0))
        self.restore_btn = ttk.Button(self._buttons_row, text="Put this backup back",
                                       style="Big.TButton",
                                       command=self.restore_selected, state="disabled")
        self.restore_btn.grid(row=0, column=0)
        self.browse_btn = ttk.Button(self._buttons_row, text="Browse contents",
                                      command=self.open_contents, state="disabled")
        self.browse_btn.grid(row=0, column=1, padx=(8, 0))
        self.verify_btn = ttk.Button(self._buttons_row, text="Verify selected",
                                     command=self.verify_selected, state="disabled")
        self.verify_btn.grid(row=0, column=2, padx=(8, 0))
        self.refresh_btn = ttk.Button(self._buttons_row, text="Refresh list",
                                       command=self.refresh)
        self.refresh_btn.grid(row=0, column=3, padx=(8, 0))

        self._contents_row = ttk.Frame(self.body)
        self._contents_row.grid(row=4, column=0, sticky="w", pady=(8, 0))
        self._contents_row.grid_remove()
        self.put_back_btn = ttk.Button(self._contents_row, text="Restore this file",
                                        style="Big.TButton",
                                        command=self.put_selected_back, state="disabled")
        self.put_back_btn.grid(row=0, column=0)
        self.close_contents_btn = ttk.Button(self._contents_row, text="Back to the backups",
                                              command=self.show_backups)
        self.close_contents_btn.grid(row=0, column=1, padx=(8, 0))

        self._compare_row = ttk.Frame(self.body)
        self._compare_row.grid(row=5, column=0, sticky="w", pady=(8, 0))
        self.compare_btn = ttk.Button(self._compare_row, text="Compare two backups",
                                       command=self.compare_selected, state="disabled")
        self.compare_btn.grid(row=0, column=0)
        ttk.Label(self._compare_row, text="(click one, then Ctrl+click the other)",
                  style="Muted.TLabel").grid(row=0, column=1, padx=(10, 0))

        self.note_var = tk.StringVar(value=self.BACKUPS_NOTE)
        ttk.Label(self.body, textvariable=self.note_var, style="Muted.TLabel",
                  wraplength=780, justify="left").grid(
            row=6, column=0, sticky="w", pady=(10, 0))

        self.set_status("Press “Back up now” to save your website and your Minecraft world.", "info")
        self.refresh()

    def _backup_keep_changed(self, _event=None):
        """Save the retention choice; prune only after the next successful backup."""
        try:
            count = be.save_backup_keep(self.keep_var.get())
        except (OSError, ValueError) as exc:
            self.keep_var.set(str(be.read_backup_keep()))
            self.set_status(f"The backup retention choice could not be saved: {exc}", "bad")
            return
        self.keep_var.set(str(count))
        self.set_status(f"Keep the {count} newest backups after the next backup is saved.", "ok")

    def _page(self, key):
        # Pages are still being constructed when this page first refreshes in App.__init__.
        return getattr(self.app, "pages", {}).get(key)

    def _site_folder(self):
        page = self._page("website")
        if page is not None:
            return os.path.expanduser(page.folder_var.get().strip() or "~")
        variable = getattr(self.app, "site_folder", None)
        return os.path.expanduser(variable.get().strip() or "~") if variable else be.default_site_folder()

    def _server_folder(self):
        page = self._page("server")
        if page is not None:
            return os.path.expanduser(page.folder_var.get().strip() or "~")
        variable = getattr(self.app, "server_folder", None)
        return (os.path.expanduser(variable.get().strip() or "~") if variable
                else be.default_minecraft_folder())

    def on_show(self):
        self._show_folders()
        self.refresh()
        if self._server_running():
            self.set_status("The Minecraft server is running. It is stopped while a backup is "
                            "put back, and left stopped afterwards.", "warn")

    def _server_running(self):
        page = self._page("server")
        return bool(page is not None and page.server.running)

    def _show_folders(self):
        self.folders_var.set(f"Your website folder: {self._site_folder()}\n"
                             f"Your Minecraft folder: {self._server_folder()}\n"
                             f"Backups are kept in: {be.backup_folder()}")

    def _action_buttons(self):
        return [self.backup_btn, self.refresh_btn, self.browse_btn, self.verify_btn,
                self.compare_btn]

    def refresh(self):
        self._show_folders()
        self.show_backups()

    def show_backups(self):
        """Show the list of saved backups again."""
        self._browse_item = None
        self._comparing = False
        self._content_paths = []
        self._folder_paths = set()
        self._folder_sizes = {}
        self._file_sizes = {}
        self._size_texts = {}
        self._node_paths = {}
        self.contents.delete(*self.contents.get_children())
        self.contents.grid_remove()
        self._contents_row.grid_remove()
        self.backups.grid()
        self._buttons_row.grid()
        self._compare_row.grid()
        self.title_var.set("Saved backups")
        self.note_var.set(self.BACKUPS_NOTE)
        self.backups.delete(*self.backups.get_children())
        self._rows = be.list_backups()
        for item in self._rows:
            self.backups.insert("", "end", values=(item["created"], item["size_text"],
                                                   item["name"]))
        self.empty_var.set("" if self._rows else "There are no backups yet.")
        self._update_buttons()

    def _selected_items(self):
        items = []
        for iid in self.backups.selection():
            index = self.backups.index(iid)
            if index < len(self._rows):
                items.append(self._rows[index])
        return items

    def _selected(self):
        items = self._selected_items()
        return items[0] if len(items) == 1 else None

    def _update_buttons(self):
        chosen = self._selected_items()
        ready = len(chosen) == 1 and not self._busy
        self.restore_btn.state(["!disabled"] if ready else ["disabled"])
        inside = ready and not self._contents_busy
        self.browse_btn.state(["!disabled"] if inside else ["disabled"])
        self.verify_btn.state(["!disabled"] if inside else ["disabled"])
        pair = len(chosen) == 2 and not self._busy and not self._contents_busy
        self.compare_btn.state(["!disabled"] if pair else ["disabled"])

    def verify_selected(self):
        """Read the selected backup to the end and report whether it is intact."""
        item = self._selected()
        if item is None or self._busy or self._contents_busy:
            return
        self._run(lambda emit: be.verify_backup(item["path"], emit),
                  "Verifying the selected backup… Reading the whole archive.",
                  self._verify_done, self._verify_failed)

    def _verify_done(self, result):
        self.show_details(True)
        if result["intact"]:
            self.set_status(f"Backup intact: {result['message']}", "ok")
        else:
            self.set_status(f"Problem found in the backup: {result['message']}", "bad")

    def _verify_failed(self, exc):
        self.show_details(True)
        self.set_status(f"The backup could not be verified: {exc}", "bad")

    def compare_selected(self):
        """Compare the contents of the two chosen backups without unpacking them."""
        items = self._selected_items()
        if len(items) != 2 or self._busy or self._contents_busy:
            return
        first, second = items
        self._run(lambda emit: be.compare_backups(first["path"], second["path"], emit),
                  "Comparing the two backups… Please wait.",
                  self._compare_done, self._compare_failed)

    def _compare_done(self, result):
        if not result:
            return
        self._browse_item = None
        self._comparing = True
        self._content_paths = []
        self._folder_paths = set()
        self._folder_sizes = {}
        self._file_sizes = {}
        self._size_texts = {}
        self._node_paths = {}
        self.contents.delete(*self.contents.get_children())
        self.backups.grid_remove()
        self._buttons_row.grid_remove()
        self._compare_row.grid_remove()
        self.contents.grid()
        self._contents_row.grid()
        self.put_back_btn.grid_remove()
        self.contents.heading("#0", text="Path")
        self.contents.column("#0", width=360)
        self.contents.heading("size", text="What is different")
        self.contents.column("size", width=260)
        newer_name = os.path.basename(result["newer"])
        older_name = os.path.basename(result["older"])
        self.title_var.set(f"Comparing the newer {newer_name} with the older {older_name}")
        self.note_var.set("Only the files in the two backups are compared. Nothing is "
                          "unpacked or changed.")
        entries = result["entries"]
        for entry in entries:
            if entry["change"] == "only_newer":
                what = ("Only in the newer backup "
                        f"({be._backup_size_text(entry['newer_size'])})")
            elif entry["change"] == "only_older":
                what = ("Only in the older backup "
                        f"({be._backup_size_text(entry['older_size'])})")
            else:
                what = (f"Different size ({be._backup_size_text(entry['older_size'])} was, "
                        f"{be._backup_size_text(entry['newer_size'])} is)")
            self.contents.insert("", "end", text=entry["path"], values=(what,))
        self._update_contents_buttons()
        if not entries:
            self.empty_var.set("The two backups contain the same files.")
            self.set_status("The two backups contain the same files.", "ok")
            return
        self.empty_var.set("")
        newer_only = sum(1 for entry in entries if entry["change"] == "only_newer")
        older_only = sum(1 for entry in entries if entry["change"] == "only_older")
        different = sum(1 for entry in entries if entry["change"] == "different")
        parts = []
        if newer_only:
            parts.append(f"{newer_only} only in the newer backup")
        if older_only:
            parts.append(f"{older_only} only in the older backup")
        if different:
            parts.append(f"{different} with a different size")
        self.set_status(f"{len(entries)} difference(s): " + ", ".join(parts) + ".", "warn")

    def _compare_failed(self, exc):
        self.set_status(f"The two backups could not be compared: {exc}", "bad")

    def open_contents(self):
        """Open the selected backup and list what is inside it."""
        item = self._selected()
        if item is None or self._contents_busy:
            return
        path = item["path"]
        self._contents_busy = True
        self._update_buttons()
        self.run_job(lambda emit: be.backup_index(path),
                     [self.backup_btn, self.restore_btn, self.refresh_btn],
                     "Opening the backup… Please wait.",
                     on_finish=lambda items: self._show_contents(item, items),
                     on_error=self._contents_failed)

    def _contents_failed(self, exc):
        self._contents_busy = False
        self._update_buttons()
        self.set_status(f"The backup could not be opened: {exc}", "bad")

    def _show_contents(self, item, items):
        self._contents_busy = False
        self._comparing = False
        self._browse_item = item
        self.put_back_btn.grid()
        self.contents.heading("#0", text="File")
        self.contents.column("#0", width=460)
        self.contents.heading("size", text="Size")
        self.contents.column("size", width=110)
        self._content_paths = [entry["path"] for entry in items]
        self._size_texts = {entry["path"]: entry["size_text"] for entry in items}
        self._file_sizes = {}
        self._folder_paths = set()
        self._folder_sizes = {}
        for entry in items:
            parts = entry["path"].split("/")
            if entry["is_dir"]:
                self._folder_paths.add(entry["path"])
            else:
                self._file_sizes[entry["path"]] = entry["size"]
            for count in range(1, len(parts)):
                self._folder_paths.add("/".join(parts[:count]))
        for path in self._folder_paths:
            self._folder_sizes.setdefault(path, 0)
        for path, size in self._file_sizes.items():
            parts = path.split("/")
            for count in range(1, len(parts)):
                parent = "/".join(parts[:count])
                self._folder_sizes[parent] = self._folder_sizes.get(parent, 0) + size
        self._node_paths = {}
        self.contents.delete(*self.contents.get_children())
        self.backups.grid_remove()
        self._buttons_row.grid_remove()
        self._compare_row.grid_remove()
        self.contents.grid()
        self._contents_row.grid()
        self.title_var.set(f"Inside the backup from {item['created']}")
        self.note_var.set(self.CONTENTS_NOTE)
        self._contents_fill("", "")
        self.empty_var.set("" if self._content_paths else "This backup has no files in it.")
        self._update_contents_buttons()
        if self._content_paths:
            self.set_status("Choose a file or folder in the backup, then use the button below.",
                            "info")
        else:
            self.set_status("This backup has no files in it.", "info")

    def _contents_children(self, prefix):
        """The files and folders directly inside one folder of the open backup."""
        children = set()
        for path in self._content_paths:
            if not prefix:
                head = path.split("/", 1)[0]
            elif path.startswith(prefix + "/"):
                head = prefix + "/" + path[len(prefix) + 1:].split("/", 1)[0]
            else:
                continue
            children.add(head)
        return sorted(children, key=lambda p: (p not in self._folder_paths, p.lower()))

    def _contents_fill(self, parent, prefix):
        for child in self._contents_children(prefix):
            is_dir = child in self._folder_paths
            if is_dir:
                size_text = be._backup_size_text(self._folder_sizes.get(child, 0))
            else:
                size_text = self._size_texts.get(child, "")
            iid = self.contents.insert(parent, "end", text=child.rsplit("/", 1)[-1],
                                        values=(size_text,))
            self._node_paths[iid] = child
            if is_dir and self._contents_children(child):
                self.contents.insert(iid, "end", text="…")

    def _contents_opened(self, _event):
        iid = self.contents.focus()
        path = self._node_paths.get(iid)
        if path is None or path not in self._folder_paths:
            return
        children = self.contents.get_children(iid)
        if children and self._node_paths.get(children[0]) is not None:
            return
        for child in children:
            self.contents.delete(child)
        self._contents_fill(iid, path)

    def _selected_content(self):
        selection = self.contents.selection()
        if not selection:
            return None
        return self._node_paths.get(selection[0])

    def _update_contents_buttons(self):
        member = self._selected_content()
        is_folder = member is not None and member in self._folder_paths
        self.put_back_btn.configure(
            text="Put this folder back" if is_folder else "Restore this file")
        ready = (member is not None and not self._contents_busy and not self._busy)
        self.put_back_btn.state(["!disabled"] if ready else ["disabled"])

    def put_selected_back(self):
        """Put only the file or folder chosen inside the backup back into its place."""
        member = self._selected_content()
        item = self._browse_item
        if member is None or item is None or self._contents_busy or self._busy:
            return
        is_folder = member in self._folder_paths
        top = member.split("/", 1)[0]
        where = "website folder" if top == "website" else "Minecraft folder"
        title = "Put this folder back?" if is_folder else "Restore this file?"
        if not messagebox.askyesno(
                title,
                f"Create a dated safety backup of the current {where} content affected by "
                f"{member}, then restore it?\n\n"
                "The restore will not proceed unless the safety backup is saved successfully. "
                "Choose No to cancel the restore."):
            return
        path = item["path"]
        self._contents_busy = True
        self._update_contents_buttons()

        def finish(result):
            self._contents_busy = False
            self._sync_server_page()
            self._update_buttons()
            self._update_contents_buttons()
            message = (f"Safety copy saved to {result['safety_backup']}. "
                       f"Restored {member} to {result['destination']}.")
            if self._stopped_server:
                message += " The Minecraft server was stopped for this — start it again " \
                           "when ready."
            self._stopped_server = False
            self.set_status(message, "ok")

        def failed(exc):
            self._contents_busy = False
            self._sync_server_page()
            self._update_buttons()
            self._update_contents_buttons()
            message = f"That could not be restored: {exc}"
            if self._stopped_server:
                message += " The Minecraft server is stopped; start it again when ready."
            self._stopped_server = False
            self.set_status(message, "bad")

        self.run_job(lambda emit: self._put_back(path, member, emit),
                     [self.put_back_btn, self.close_contents_btn],
                     "Saving a safety copy, then restoring… Please wait.",
                     on_finish=finish, on_error=failed)

    def _put_back(self, backup_path, member, emit):
        """Refuse file restores while Minecraft runs; stop it for folder restores."""
        page = self._page("server")
        minecraft = member.split("/", 1)[0] == "minecraft"
        is_folder = member in self._folder_paths
        if minecraft and not is_folder:
            running = page is not None and page.server.running
            if not running:
                running = be.server_service_state() == "running"
            if running:
                raise RuntimeError("The Minecraft server is running. Stop it before restoring "
                                   "this file.")
        self._stopped_server = bool(minecraft and is_folder and page is not None
                                    and page.server.running)
        if self._stopped_server:
            emit("Stopping the Minecraft server first, so its files are not in use…")
            page.server.stop(emit)
            emit("The Minecraft server is stopped. Start it again when this is done.")
        return be.restore_backup_file_with_safety(backup_path, member, emit=emit)

    def _run(self, work, busy_text, done, failed):
        if self._busy:
            return
        self._busy = True
        self._update_buttons()

        def finish(result):
            self._busy = False
            self._sync_server_page()
            self.refresh()
            done(result)

        def error(exc):
            self._busy = False
            self._sync_server_page()
            self.refresh()
            failed(exc)

        self.run_job(work, self._action_buttons() + [self.restore_btn], busy_text,
                     on_finish=finish, on_error=error)

    def _sync_server_page(self):
        """The Minecraft page shows a server as running until it is told otherwise."""
        page = self._page("server")
        if page is not None:
            page._set_running(page.server.running)

    def make_backup(self):
        site, server = self._site_folder(), self._server_folder()
        running = self._server_running()

        def work(emit):
            if running:
                emit("The Minecraft server is still running, so its world can change while it is "
                     "copied. Stop the server first for a completely still copy.")
            return be.create_backup(site, server, emit)

        self._run(work, "Saving your website and your Minecraft world… Please wait.",
                  self._backup_done, self._backup_failed)

    def _backup_done(self, path):
        if not path:
            self.set_status("The backup could not be made. See the technical details.", "bad")
            return
        item = next((row for row in self._rows if row["path"] == path), None)
        size = item["size_text"] if item else ""
        self.set_status(f"Backup saved in {os.path.dirname(path)}" +
                        (f" ({size})." if size else "."), "ok")

    def _backup_failed(self, exc):
        self.set_status(f"The backup could not be made: {exc}", "bad")

    def restore_selected(self):
        item = self._selected()
        if item is None:
            return
        if not messagebox.askyesno(
                "Put this backup back?",
                f"Create a dated safety backup of the current website and Minecraft content "
                f"this backup will affect, then restore the backup from {item['created']}?\n\n"
                "The restore will not proceed unless the safety backup is saved successfully. "
                "Choose No to cancel the restore."):
            return
        path = item["path"]
        site, server = self._site_folder(), self._server_folder()
        self._run(lambda emit: self._restore(path, site, server, emit),
                  "Saving a safety copy, then putting the backup back… Please wait.",
                  self._restore_done, self._restore_failed)

    def _restore_failed(self, exc):
        message = f"That backup could not be put back: {exc}"
        if self._stopped_server:
            message += " The Minecraft server is stopped; start it again when ready."
        self._stopped_server = False
        self.set_status(message, "bad")

    def _restore(self, path, site, server, emit):
        """Stop the Minecraft server, save the affected content, then restore the backup."""
        page = self._page("server")
        self._stopped_server = bool(page is not None and page.server.running)
        if self._stopped_server:
            emit("Stopping the Minecraft server first, so its files are not in use…")
            page.server.stop(emit)
            emit("The Minecraft server is stopped. Start it again when the restore is done.")
        return be.restore_backup_with_safety(path, site, server, emit)

    def _restore_done(self, result):
        counts = result["restored"]
        message = f"Safety copy saved to {result['safety_backup']}. "
        if not counts:
            message += "The backup was put back, but it held no files for these folders."
            self.set_status(message, "warn")
            return
        parts = ", ".join(f"{count} file(s) in the {name} folder"
                          for name, count in counts.items())
        message += f"Backup put back: {parts}."
        if self._stopped_server:
            message += " The Minecraft server was stopped for this — start it again when ready."
        self._stopped_server = False
        self.set_status(message, "ok")


HELP_TOPICS = (
    {
        "question": "Why does a password window open?",
        "answer": ("Some jobs need the computer's administrator rights, for example switching "
                   "the firewall on. m73mz then shows your desktop's own password window, so "
                   "the app never runs as administrator itself. Type your usual login password "
                   "and press Enter; if you press Cancel, that one job stops and nothing is "
                   "changed."),
        "page": ("firewall", "Open the Firewall page"),
    },
    {
        "question": "My friend cannot join my server",
        "answer": ("Press “Start the server” on the Minecraft server page. For a friend outside "
                   "your home, press “Start Playit”. The first time, m73mz installs Playit (a "
                   "password window may open); approve the Playit page that opens, then make a "
                   "Minecraft Java tunnel in Playit's Tunnels page for the "
                   "server port shown in m73mz. Copy Playit's address into the box on the server "
                   "page and send it to your friend. Keep Playit and the Minecraft server running "
                   "while they play; no router changes or extra program on your friend's computer "
                   "are needed. If the whitelist is on, add your friend on the Players page first."),
        "page": ("server", "Open the Minecraft server page"),
    },
    {
        "question": "The server says it is out of memory",
        "answer": ("The Minecraft server asked for more memory than this computer could give "
                   "it. On the Minecraft server page choose a smaller “Memory the server may "
                   "use” (2 GB or 1 GB), then start the server again. Close other big programs "
                   "first, and restart the computer if it keeps stopping. The lines under “Show "
                   "technical details” at the bottom of the page show the message the server "
                   "printed."),
        "page": ("server", "Open the Minecraft server page"),
    },
    {
        "question": "My website is not reachable from another device",
        "answer": ("Press “Start showing my website” and check that the other device is at home "
                   "on the same network as this computer; the page shows the address to type "
                   "there. If it still does not open, allow the website port in the firewall: "
                   "use the Hosting firewall preset on the Security checkup page. If Lock down "
                   "is set to accept connections from the home network only, a device from "
                   "elsewhere needs “Share on the internet” instead."),
        "page": ("website", "Open the My website page"),
    },
    {
        "question": "I forgot the website password",
        "answer": ("On the My website page, under Lock down, type the name and a new password, "
                   "then press “Add this person”; the new password is asked for the next time you "
                   "press “Start showing my website”. If you cannot open the site at all, choose "
                   "the person on the list and press “Remove chosen person” to let them in "
                   "without a password. Only a scrambled copy of each password is kept in the "
                   "app's config, so nobody can read it back."),
        "page": ("website", "Open the My website page"),
    },
    {
        "question": "A plugin broke the server",
        "answer": ("On the Plugins page choose the plugin and press “Switch off”, then restart "
                   "the server on the Minecraft server page, because a plugin switched on or off "
                   "takes effect only after a restart. If the server still will not run, choose "
                   "the plugin and press “Remove” and press Yes when asked. Switch plugins off "
                   "one at a time until the server starts again, then switch the rest back on."),
        "page": ("minecraft", "Open the Plugins page"),
    },
    {
        "question": "Where are my files and backups?",
        "answer": ("Your web pages stay in the folder shown at the top of the My website page, "
                   "usually ~/Sites or ~/Public. The Minecraft server keeps its world and files "
                   "in the folder shown on the Minecraft server page, usually ~/minecraft. Backups "
                   "are saved in ~/Backups as one dated file holding both folders, and the app's "
                   "own settings are kept in ~/.config/m73mz."),
        "page": ("backups", "Open the Backups page"),
    },
)


class HelpPage(BasePage):
    """Plain answers to the questions beginners ask, each folded out by a click."""

    def __init__(self, master, app):
        super().__init__(master, app, "Help",
                         "Plain answers to the questions beginners ask. Click a question to open "
                         "its answer, or type in the search box to find one.")
        self.rowconfigure(5, weight=0)
        self.rowconfigure(2, weight=1)
        self.body.rowconfigure(1, weight=1)

        search_row = ttk.Frame(self.body)
        search_row.grid(row=0, column=0, sticky="ew")
        search_row.columnconfigure(1, weight=1)
        ttk.Label(search_row, text="Search:").grid(row=0, column=0, sticky="w")
        self.search_var = tk.StringVar(value="")
        self.search_entry = ttk.Entry(search_row, textvariable=self.search_var)
        self.search_entry.grid(row=0, column=1, sticky="ew", padx=(10, 0))
        self.search_var.trace_add("write", lambda *_args: self.filter_entries())

        self.scroll = ScrollArea(self.body)
        self.scroll.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        page = self.scroll.inner
        page.columnconfigure(0, weight=1)

        self.entries = []
        for index, topic in enumerate(HELP_TOPICS):
            card = ttk.Frame(page, style="Card.TFrame", padding=(18, 12))
            card.grid(row=index, column=0, sticky="ew", pady=(0, 10))
            card.columnconfigure(0, weight=1)
            header = tk.Button(card, text=f"▸  {topic['question']}", font=FONT_BOLD,
                               bg=CARD_BG, fg=TEXT, activebackground="#eef4ff",
                               activeforeground=TEXT, relief="flat", bd=0, anchor="w",
                               padx=4, pady=3, highlightthickness=0, cursor="hand2",
                               command=lambda i=index: self.toggle(i))
            header.grid(row=0, column=0, sticky="ew")
            answer_box = ttk.Frame(card, style="CardInner.TFrame")
            answer_box.grid(row=1, column=0, sticky="ew", pady=(10, 0))
            answer_box.columnconfigure(0, weight=1)
            ttk.Label(answer_box, text=topic["answer"], style="Card.TLabel", wraplength=780,
                      justify="left").grid(row=0, column=0, sticky="w")
            ttk.Button(answer_box, text=topic["page"][1],
                       command=lambda key=topic["page"][0]: self.app.show_page(key)).grid(
                row=1, column=0, sticky="w", pady=(10, 0))
            answer_box.grid_remove()
            self.entries.append({"card": card, "header": header, "answer": answer_box,
                                 "topic": topic, "open": False})

        self.no_match_var = tk.StringVar(value="")
        ttk.Label(page, textvariable=self.no_match_var, style="Muted.TLabel", wraplength=780,
                  justify="left").grid(row=len(HELP_TOPICS), column=0, sticky="w", pady=(8, 0))
        self.scroll.bind_wheel()
        self.filter_entries()

    def toggle(self, index):
        """Fold one question's answer out, or fold it away again."""
        entry = self.entries[index]
        entry["open"] = not entry["open"]
        self._show_answer(entry)

    def _show_answer(self, entry):
        if entry["open"]:
            entry["answer"].grid()
            entry["header"].configure(text=f"▾  {entry['topic']['question']}")
        else:
            entry["answer"].grid_remove()
            entry["header"].configure(text=f"▸  {entry['topic']['question']}")

    def filter_entries(self):
        """Show only the questions and answers that contain what was typed in the search box."""
        query = self.search_var.get().strip().lower()
        shown = 0
        for entry in self.entries:
            topic = entry["topic"]
            text = " ".join((topic["question"], topic["answer"], topic["page"][1])).lower()
            if query and query not in text:
                entry["card"].grid_remove()
                continue
            shown += 1
            entry["card"].grid()
            self._show_answer(entry)
        if query and not shown:
            typed = self.search_var.get().strip()
            self.no_match_var.set(f"No question matches “{typed}”. Try a shorter word, such as "
                                  "“password”, “server” or “backup”.")
        else:
            self.no_match_var.set("")


class App(tk.Tk):
    NAV_GROUPS = (
        (None, [("home", "Home"), ("security", "Security checkup"), ("schedule", "Schedule"),
                ("help", "Help")]),
        ("Protection", [("firewall", "Firewall"), ("antivirus", "Virus scan"),
                        ("quarantine", "Quarantine"), ("antimalware", "Spyware check")]),
        ("Hosting", [("website", "My website"), ("server", "Minecraft server"),
                     ("backups", "Backups")]),
        ("Minecraft", [("minecraft", "Plugins"), ("players", "Players"),
                       ("moderation", "Moderation")]),
    )

    def __init__(self, start_pages=()):
        super().__init__()
        self.title("m73mz - Easy Computer Care")
        screen_w, screen_h = self.winfo_screenwidth(), self.winfo_screenheight()
        window = be.start_window(screen_w, screen_h)
        width, height = window["width"], window["height"]
        self.geometry(f"{width}x{height}+{window['x']}+{window['y']}")
        self.minsize(min(1000, width), min(700, height))
        self.configure(bg=BG)
        make_styles(self)
        self.findings = {"virus": None, "virus_at": None, "virus_list": None,
                         "spyware": None, "spyware_at": None, "website": "off"}

        self._folder_save = None
        saved = be.saved_folders()
        self.site_folder = tk.StringVar(value=saved.get("website") or be.default_site_folder())
        self.server_folder = tk.StringVar(
            value=saved.get("minecraft") or be.default_minecraft_folder())
        for variable in (self.site_folder, self.server_folder):
            variable.trace_add("write", lambda *_args: self._folders_changed())

        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)

        sidebar = tk.Frame(self, bg=SIDEBAR_BG, width=240)
        sidebar.grid(row=0, column=0, sticky="ns")
        sidebar.grid_propagate(False)

        brand = tk.Frame(sidebar, bg=SIDEBAR_BG)
        brand.pack(fill="x", padx=22, pady=(16, 12))
        brand_row = tk.Frame(brand, bg=SIDEBAR_BG)
        brand_row.pack(fill="x")
        tk.Frame(brand_row, bg=SIDEBAR_MARK, width=5, height=44).pack(
            side="left", padx=(0, 12), fill="y")
        brand_text = tk.Frame(brand_row, bg=SIDEBAR_BG)
        brand_text.pack(side="left")
        tk.Label(brand_text, text="m73mz", font=BRAND_FONT, bg=SIDEBAR_BG,
                 fg="#ffffff").pack(anchor="w")
        tk.Label(brand_text, text="Easy computer care", font=FONT_SMALL, bg=SIDEBAR_BG,
                 fg=SIDEBAR_TEXT).pack(anchor="w", pady=(1, 0))
        tk.Frame(sidebar, bg="#1a2942", height=1).pack(fill="x", padx=22, pady=(0, 8))

        self.nav_items = {}
        tube_images = {"idle": test_tube_image(SIDEBAR_BG, SIDEBAR_TEXT),
                       "active": test_tube_image(SIDEBAR_ACTIVE, "#ffffff")}
        for heading, entries in self.NAV_GROUPS:
            if heading is None:
                tk.Frame(sidebar, bg=SIDEBAR_BG, height=2).pack(fill="x")
            else:
                tk.Label(sidebar, text=heading.upper(), font=FONT_TINY, bg=SIDEBAR_BG,
                         fg=SIDEBAR_HEADING, anchor="w", padx=22).pack(fill="x", pady=(10, 3))
            for key, label in entries:
                images = tube_images if key == "quarantine" else None
                item = NavItem(sidebar, label, lambda k=key: self.show_page(k), images=images)
                item.pack(fill="x")
                self.nav_items[key] = item

        footer = tk.Frame(sidebar, bg=SIDEBAR_BG)
        footer.pack(side="bottom", fill="x")
        tk.Frame(footer, bg="#1a2942", height=1).pack(fill="x", padx=22, pady=(0, 8))
        tk.Label(footer, text="A password window may open.\nThat is normal.", font=FONT_SMALL,
                 bg=SIDEBAR_BG, fg=SIDEBAR_HEADING, justify="left", anchor="w").pack(
            fill="x", padx=22, pady=(0, 10))

        self.content = ttk.Frame(self)
        self.content.grid(row=0, column=1, sticky="nsew")
        self.content.columnconfigure(0, weight=1)
        self.content.rowconfigure(0, weight=1)

        self.pages = {
            "home": HomePage(self.content, self),
            "security": SecurityPage(self.content, self),
            "schedule": SchedulePage(self.content, self),
            "firewall": FirewallPage(self.content, self),
            "antivirus": AntivirusPage(self.content, self),
            "quarantine": QuarantinePage(self.content, self),
            "antimalware": AntimalwarePage(self.content, self),
            "website": WebsitePage(self.content, self),
            "server": MinecraftServerPage(self.content, self),
            "minecraft": MinecraftPage(self.content, self),
            "players": PlayersPage(self.content, self),
            "moderation": ModerationPage(self.content, self),
            "backups": BackupsPage(self.content, self),
            "help": HelpPage(self.content, self),
        }
        for page in self.pages.values():
            page.grid(row=0, column=0, sticky="nsew")
        self.show_page("home")
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(20000, self._schedule_tick)
        self.after(30000, self._attention_tick)
        self.after(be.AUTO_UPDATE_MINUTES * 60 * 1000, self._auto_update_tick)
        if start_pages:
            self.after(700, lambda: self._start_pages(start_pages))

    def _start_pages(self, keys):
        """Start the website or the Minecraft server straight away, as the login entry asked."""
        for key in keys:
            page = self.pages.get(key)
            if page is not None and not page.server.running:
                page.start()
        self.pages["home"].refresh()

    def _schedule_tick(self):
        """Every minute: let the Schedule page run whatever is due."""
        try:
            self.pages["schedule"].tick()
        finally:
            self.after(60000, self._schedule_tick)

    def _attention_tick(self):
        """Every minute: send a desktop message about anything new that needs attention."""
        try:
            self.pages["home"].check_attention()
        finally:
            self.after(60000, self._attention_tick)

    def _auto_update_tick(self):
        """Every minute: ask GitHub again and install a new version by itself, when that
        switch is on. The day-old cached answer is not enough here: a release that came out
        since then has to be seen, and GitHub answers "not changed" to the repeated look."""
        try:
            if be.read_auto_update()["enabled"]:
                self.pages["home"].check_updates(force=True)
        finally:
            self.after(be.AUTO_UPDATE_MINUTES * 60 * 1000, self._auto_update_tick)

    def show_page(self, key):
        for k, page in self.pages.items():
            if k != key:
                page.grid_remove()
            self.nav_items[k].set_active(k == key)
        page = self.pages[key]
        page.grid()
        if hasattr(page, "on_show"):
            page.on_show()

    def _folders_changed(self):
        """Save the folders a moment after the last change, so they are kept for next time."""
        if self._folder_save is not None:
            self.after_cancel(self._folder_save)
        self._folder_save = self.after(400, self._save_folders)

    def _save_folders(self):
        self._folder_save = None
        website = self.pages.get("website")
        if website is not None:
            try:
                website._save_site_fields()
            except Exception:
                pass
        try:
            be.save_folders(self.site_folder.get().strip(),
                            self.server_folder.get().strip())
        except OSError:
            pass

    def _on_close(self):
        if self._folder_save is not None:
            self.after_cancel(self._folder_save)
            self._folder_save = None
        self._save_folders()
        self._save_window()
        self.pages["website"].close()
        self.pages["server"].close()
        self.destroy()

    def _save_window(self):
        """Remember the window's size and place for the next time it opens."""
        try:
            be.save_window(self.winfo_width(), self.winfo_height(),
                           self.winfo_x(), self.winfo_y())
        except Exception:  # closing the window must not wait on remembering this
            pass


def run_schedule_cli(argv):
    """The no-window mode the background timer runs: do what the schedule says, print, exit."""
    def say(line):
        print(line, flush=True)

    print(f"m73mz schedule — {be.format_time(time.time())}")
    results = be.run_schedule_now(say)
    if not results:
        return 0
    for job in be.SCHEDULE_JOB_ORDER:
        entry = results.get(job)
        if entry:
            if entry.get("skipped"):
                outcome = "skipped"
            else:
                outcome = "ok" if entry["ok"] else "needs a look"
            print(f"{be.SCHEDULE_JOB_NAMES[job]}: {outcome} — {entry['detail']}",
                  flush=True)
    state = be.read_schedule()
    print(be.describe_next_run(state), flush=True)
    return 0 if all(entry.get("ok") or entry.get("skipped")
                    for entry in results.values()) else 1


def run_website_cli(argv):
    """The no-window mode the background service runs: show the website folder until stopped."""
    def say(line):
        print(line, flush=True)

    if len(argv) < 2:
        print("Use: m73mz --serve-website FOLDER PORT", flush=True)
        return 2
    folder, port_text = argv[0], argv[1]
    try:
        port = be.website_port_number(port_text)
    except ValueError as exc:
        print(str(exc), flush=True)
        return 2
    server = be.WebsiteServer()
    try:
        folder = server.start(folder, port, say, settings=be.website_settings_for(folder, port))
    except Exception as exc:
        print(f"The website could not be started: {exc}", flush=True)
        return 1
    print(f"Serving {folder} on port {port}", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


def main():
    args = sys.argv[1:]
    if "--run-schedule" in args:
        raise SystemExit(run_schedule_cli(args))
    if "--serve-website" in args:
        index = args.index("--serve-website")
        raise SystemExit(run_website_cli(args[index + 1:]))
    App(start_pages=be.autostart_pages()).mainloop()


if __name__ == "__main__":
    main()
