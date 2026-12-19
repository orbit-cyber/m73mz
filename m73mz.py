#!/usr/bin/env python3
"""m73mz - a small desktop panel for firewall, antivirus, antimalware and website hosting on Debian.

It does not ship its own security engine: it gives ufw, ClamAV, rkhunter and
chkrootkit one window with buttons and shows their output, plus a built-in
static web server for serving a folder.
"""
import os
import queue
import threading

try:
    import tkinter as tk
    import tkinter.font as tkfont
    from tkinter import filedialog, ttk
except ImportError:
    raise SystemExit("m73mz needs Tk. Install it with: sudo apt install python3-tk")

import backend as be

HEADING_FONT = ("TkDefaultFont", 13, "bold")
MUTED = "#555555"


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

    def __init__(self, widget, log, buttons, work, on_finish=None):
        self.widget = widget
        self.log = log
        self.buttons = list(buttons)
        self.work = work
        self.on_finish = on_finish
        self.result = None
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
            if self.on_finish is not None:
                self.on_finish(self.result)
            return
        self.widget.after(100, self._pump)


class FirewallTab(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=12)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(4, weight=1)

        ttk.Label(self, text="Firewall (ufw)", font=HEADING_FONT).grid(row=0, column=0, sticky="w")

        row1 = ttk.Frame(self)
        row1.grid(row=1, column=0, sticky="ew", pady=(10, 4))
        self.refresh_btn = ttk.Button(row1, text="Show status", command=lambda: self._run(be.firewall_status))
        self.refresh_btn.grid(row=0, column=0)
        self.enable_btn = ttk.Button(row1, text="Turn on",
                                     command=lambda: self._run(lambda emit: be.firewall_set(True, emit)))
        self.enable_btn.grid(row=0, column=1, padx=(8, 0))
        self.disable_btn = ttk.Button(row1, text="Turn off",
                                      command=lambda: self._run(lambda emit: be.firewall_set(False, emit)))
        self.disable_btn.grid(row=0, column=2, padx=(8, 0))
        ttk.Label(row1, text="A fresh Debian install has ufw installed but switched off.",
                  foreground=MUTED).grid(row=0, column=3, padx=(16, 0))

        row2 = ttk.Frame(self)
        row2.grid(row=2, column=0, sticky="ew", pady=4)
        ttk.Label(row2, text="Incoming connections by default:").grid(row=0, column=0)
        self.policy = tk.StringVar(value="deny")
        ttk.Combobox(row2, textvariable=self.policy, values=("deny", "allow", "reject"),
                     state="readonly", width=8).grid(row=0, column=1, padx=(8, 8))
        self.apply_btn = ttk.Button(row2, text="Apply", command=self.apply_policy)
        self.apply_btn.grid(row=0, column=2)

        row3 = ttk.Frame(self)
        row3.grid(row=3, column=0, sticky="ew", pady=(4, 10))
        ttk.Label(row3, text="Rule:").grid(row=0, column=0)
        self.action = tk.StringVar(value="allow")
        ttk.Combobox(row3, textvariable=self.action, values=("allow", "deny", "reject", "limit"),
                     state="readonly", width=8).grid(row=0, column=1, padx=(8, 8))
        ttk.Label(row3, text="Port:").grid(row=0, column=2)
        self.port = tk.StringVar(value="22")
        ttk.Entry(row3, textvariable=self.port, width=10).grid(row=0, column=3, padx=(8, 8))
        ttk.Label(row3, text="Protocol:").grid(row=0, column=4)
        self.proto = tk.StringVar(value="tcp")
        ttk.Combobox(row3, textvariable=self.proto, values=("tcp", "udp", "any"),
                     state="readonly", width=6).grid(row=0, column=5, padx=(8, 8))
        self.add_btn = ttk.Button(row3, text="Add rule", command=self.add_rule)
        self.add_btn.grid(row=0, column=6)
        self.delete_btn = ttk.Button(row3, text="Delete rule", command=self.delete_rule)
        self.delete_btn.grid(row=0, column=7, padx=(8, 0))

        self.log = LogView(self)
        self.log.grid(row=4, column=0, sticky="nsew")
        self.buttons = [self.refresh_btn, self.enable_btn, self.disable_btn,
                        self.apply_btn, self.add_btn, self.delete_btn]

    def _run(self, work):
        self.log.clear()
        Job(self, self.log, self.buttons, work).start()

    def apply_policy(self):
        policy = self.policy.get()
        self._run(lambda emit: be.firewall_default_incoming(policy, emit))

    def add_rule(self):
        action, port, proto = self.action.get(), self.port.get(), self.proto.get()
        self._run(lambda emit: be.firewall_add_rule(action, port, proto, emit))

    def delete_rule(self):
        action, port, proto = self.action.get(), self.port.get(), self.proto.get()
        self._run(lambda emit: be.firewall_delete_rule(action, port, proto, emit))


class AntivirusTab(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=12)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(4, weight=1)

        ttk.Label(self, text="Antivirus (ClamAV)", font=HEADING_FONT).grid(row=0, column=0, sticky="w")

        version = be.clamav_version() if be.has_tool("clamscan") else None
        engine = f"Engine: {version}" if version else "Not installed — run: sudo apt install clamav"
        ttk.Label(self, text=engine, foreground=MUTED).grid(row=1, column=0, sticky="w", pady=(2, 10))

        controls = ttk.Frame(self)
        controls.grid(row=2, column=0, sticky="ew")
        self.update_btn = ttk.Button(controls, text="Update signatures",
                                     command=self.update_signatures)
        self.update_btn.grid(row=0, column=0)
        ttk.Label(controls, text="Scan folder:").grid(row=0, column=1, padx=(14, 4))
        self.path_var = tk.StringVar(value=os.path.expanduser("~/"))
        ttk.Entry(controls, textvariable=self.path_var, width=28).grid(row=0, column=2, sticky="ew")
        self.scan_btn = ttk.Button(controls, text="Scan", command=self.scan)
        self.scan_btn.grid(row=0, column=3, padx=(8, 0))
        controls.columnconfigure(2, weight=1)

        self.quarantine = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            self,
            text=f"Quarantine infected files (move them to {be.QUARANTINE_DIR})",
            variable=self.quarantine,
        ).grid(row=3, column=0, sticky="w", pady=(10, 8))

        self.log = LogView(self)
        self.log.grid(row=4, column=0, sticky="nsew")
        self.buttons = [self.update_btn, self.scan_btn]

    def update_signatures(self):
        self.log.clear()
        Job(self, self.log, self.buttons, be.update_signatures).start()

    def scan(self):
        target = os.path.expanduser(self.path_var.get().strip() or "~")
        self.log.clear()
        if not os.path.exists(target):
            self.log.append(f"Error: {target} does not exist.")
            return
        quarantine = self.quarantine.get()
        Job(self, self.log, self.buttons,
            lambda emit: be.scan([target], emit, quarantine=quarantine)).start()


class AntimalwareTab(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=12)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)

        ttk.Label(self, text="Antimalware (rootkits and backdoors)", font=HEADING_FONT).grid(
            row=0, column=0, sticky="w")

        tools = " · ".join(f"{name}: {'installed' if be.has_tool(name) else 'not installed'}"
                           for name in ("rkhunter", "chkrootkit"))
        ttk.Label(self, text=f"{tools}   (sudo apt install rkhunter chkrootkit)",
                  foreground=MUTED).grid(row=1, column=0, sticky="w", pady=(2, 10))

        controls = ttk.Frame(self)
        controls.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        self.rkhunter_btn = ttk.Button(controls, text="Run rkhunter check",
                                       command=lambda: self._run(be.rkhunter_check))
        self.rkhunter_btn.grid(row=0, column=0)
        self.chkrootkit_btn = ttk.Button(controls, text="Run chkrootkit check",
                                         command=lambda: self._run(be.chkrootkit_check))
        self.chkrootkit_btn.grid(row=0, column=1, padx=(8, 0))
        self.buttons = [self.rkhunter_btn, self.chkrootkit_btn]

        self.log = LogView(self)
        self.log.grid(row=3, column=0, sticky="nsew")

    def _run(self, work):
        self.log.clear()
        Job(self, self.log, self.buttons, work).start()


class WebsiteTab(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=12)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(5, weight=1)

        self.server = be.WebsiteServer()
        self._lines = queue.Queue()

        ttk.Label(self, text="Website hosting", font=HEADING_FONT).grid(row=0, column=0, sticky="w")
        ttk.Label(self, text="Serves a folder of static files (HTML, CSS, images) over HTTP.",
                  foreground=MUTED).grid(row=1, column=0, sticky="w", pady=(2, 10))

        row1 = ttk.Frame(self)
        row1.grid(row=2, column=0, sticky="ew")
        ttk.Label(row1, text="Folder:").grid(row=0, column=0)
        self.folder_var = tk.StringVar(value=be.default_site_folder())
        self.folder_entry = ttk.Entry(row1, textvariable=self.folder_var)
        self.folder_entry.grid(row=0, column=1, sticky="ew", padx=(8, 8))
        self.browse_btn = ttk.Button(row1, text="Browse…", command=self.browse)
        self.browse_btn.grid(row=0, column=2)
        row1.columnconfigure(1, weight=1)

        row2 = ttk.Frame(self)
        row2.grid(row=3, column=0, sticky="ew", pady=(8, 0))
        ttk.Label(row2, text="Port:").grid(row=0, column=0)
        self.port_var = tk.StringVar(value="8000")
        self.port_entry = ttk.Entry(row2, textvariable=self.port_var, width=8)
        self.port_entry.grid(row=0, column=1, padx=(8, 16))
        self.start_btn = ttk.Button(row2, text="Start", command=self.start)
        self.start_btn.grid(row=0, column=2)
        self.stop_btn = ttk.Button(row2, text="Stop", command=self.stop, state="disabled")
        self.stop_btn.grid(row=0, column=3, padx=(8, 0))

        self.status_var = tk.StringVar(value="Stopped")
        ttk.Label(self, textvariable=self.status_var).grid(row=4, column=0, sticky="w", pady=(10, 8))

        self.log = LogView(self)
        self.log.grid(row=5, column=0, sticky="nsew")
        self.after(150, self._drain)

    def browse(self):
        current = os.path.expanduser(self.folder_var.get().strip() or "~")
        initial = current if os.path.isdir(current) else os.path.expanduser("~")
        chosen = filedialog.askdirectory(initialdir=initial)
        if chosen:
            self.folder_var.set(chosen)

    def start(self):
        if self.server.running:
            return
        folder = self.folder_var.get().strip() or "~"
        try:
            port = int(self.port_var.get().strip())
        except ValueError:
            self.log.append("Error: port must be a number, for example 8000.")
            return
        self.log.append(f"Starting web server for {os.path.expanduser(folder)} on port {port}…")
        try:
            folder = self.server.start(folder, port, self._lines.put)
        except Exception as exc:
            self.log.append(f"Error: {exc}")
            return
        self._set_running(True)
        local = f"http://localhost:{port}/"
        network = f"http://{be.lan_address()}:{port}/"
        self.status_var.set(f"Running — {local}  ·  {network}")
        self.log.append(f"Serving {folder}")
        self.log.append(f"Open in a browser: {local} on this computer, or {network} on other devices")

    def stop(self):
        self.server.stop()
        self._set_running(False)
        self.status_var.set("Stopped")
        self.log.append("Server stopped.")

    def close(self):
        if self.server.running:
            self.server.stop()

    def _set_running(self, running):
        self.start_btn.state(["disabled"] if running else ["!disabled"])
        self.stop_btn.state(["!disabled"] if running else ["disabled"])
        self.folder_entry.state(["disabled"] if running else ["!disabled"])
        self.port_entry.state(["disabled"] if running else ["!disabled"])

    def _drain(self):
        try:
            while True:
                self.log.append(self._lines.get_nowait())
        except queue.Empty:
            pass
        self.after(150, self._drain)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("m73mz")
        self.geometry("860x680")
        self.minsize(720, 560)

        footer = ttk.Label(
            self,
            text="Root actions run through pkexec (Polkit), so Debian asks for your password each time.",
            foreground=MUTED, padding=(12, 6),
        )
        footer.pack(side="bottom", fill="x")

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True)
        notebook.add(FirewallTab(notebook), text="  Firewall  ")
        notebook.add(AntivirusTab(notebook), text="  Antivirus  ")
        notebook.add(AntimalwareTab(notebook), text="  Antimalware  ")
        self.website_tab = WebsiteTab(notebook)
        notebook.add(self.website_tab, text="  Website  ")
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _on_close(self):
        self.website_tab.close()
        self.destroy()


def main():
    App().mainloop()


if __name__ == "__main__":
    main()
