"""
GhostScan - Hidden Process & System Threat Detector
Author: Episteme Digital
Requires: Python 3.8+, pywin32, psutil, wmi
Install:  pip install psutil pywin32 wmi
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import subprocess
import psutil
import os
import sys
import time
import json
import winreg
import socket
import ctypes
from datetime import datetime
from pathlib import Path
import hashlib

# ── Colour palette (dark industrial) ─────────────────────────────────────────
BG        = "#0e0e0f"
PANEL     = "#141416"
ACCENT    = "#c8ff00"       # electric lime
DANGER    = "#ff3c38"
WARN      = "#ffb800"
OK        = "#00e5a0"
TEXT      = "#d4d4d4"
MUTED     = "#555"
BORDER    = "#222"
FONT_MONO = ("Consolas", 9)
FONT_UI   = ("Segoe UI", 9)
FONT_H    = ("Segoe UI Semibold", 10)

# ── Known-clean system paths ──────────────────────────────────────────────────
TRUSTED_PATHS = [
    r"C:\Windows\System32",
    r"C:\Windows\SysWOW64",
    r"C:\Windows",
    r"C:\Program Files\\",
    r"C:\Program Files (x86)\\",
]

# ── Known legitimate process names that are sometimes faked ──────────────────
SPOOFABLE = {
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe",
    "explorer.exe", "services.exe", "smss.exe", "taskhost.exe",
    "taskhostw.exe", "spoolsv.exe", "RuntimeBroker.exe",
}

# ── Startup registry locations ────────────────────────────────────────────────
STARTUP_KEYS = [
    (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
]


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


def run_ps(cmd: str) -> str:
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
            capture_output=True, text=True, timeout=20
        )
        return r.stdout.strip()
    except Exception as e:
        return f"[PS ERROR] {e}"


def file_hash(path: str) -> str:
    try:
        h = hashlib.md5()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return "n/a"


def check_signature(path: str) -> str:
    result = run_ps(
        f'(Get-AuthenticodeSignature "{path}").Status'
    )
    return result if result else "Unknown"


# ══════════════════════════════════════════════════════════════════════════════
#  SCANNER ENGINE
# ══════════════════════════════════════════════════════════════════════════════

class ScanEngine:
    def __init__(self, callback):
        self.cb   = callback   # callback(category, severity, title, detail)
        self.stop = False

    def log(self, category, severity, title, detail=""):
        self.cb(category, severity, title, detail)

    # ── 1. Hidden / windowless processes ──────────────────────────────────────
    def scan_hidden_processes(self):
        self.log("system", "info", "⬡ Scanning processes …", "")
        suspicious = []

        try:
            all_procs = {p.info["pid"]: p.info
                         for p in psutil.process_iter(
                             ["pid","name","exe","status","cpu_percent",
                              "memory_info","username","ppid","create_time"])}
        except Exception as e:
            self.log("error", "warn", "Process list failed", str(e))
            return

        # Warm up CPU measure
        time.sleep(0.5)

        for pid, info in all_procs.items():
            if self.stop:
                return
            name  = info.get("name") or "unknown"
            exe   = info.get("exe")  or ""
            cpu   = info.get("cpu_percent") or 0
            mem   = info.get("memory_info")
            mb    = round(mem.rss / 1024 / 1024, 1) if mem else 0
            stat  = info.get("status") or ""

            flags = []

            # Flag: high CPU with no visible exe path
            if cpu > 30 and not exe:
                flags.append(f"HIGH CPU ({cpu}%) + no executable path")

            # Flag: spoofable name running from wrong location
            if name.lower() in {s.lower() for s in SPOOFABLE} and exe:
                trusted = any(exe.lower().startswith(p.lower()) for p in TRUSTED_PATHS)
                if not trusted:
                    flags.append(f"IMPERSONATING system process — runs from: {exe}")

            # Flag: no exe path at all (injected / kernel-level)
            if not exe and name not in ("System", "Idle", "Registry", "Secure System",
                                         "Memory Compression", "vmmem"):
                flags.append("No executable path (possible injected/kernel thread)")

            # Flag: zombie / stopped with high memory
            if stat in ("zombie","stopped") and mb > 50:
                flags.append(f"Zombie/stopped process holding {mb} MB RAM")

            # Flag: excessive memory with no name
            if mb > 500 and (not name or name == "unknown"):
                flags.append(f"Anonymous process using {mb} MB RAM")

            if flags:
                sev = "danger" if len(flags) > 1 else "warn"
                self.log(
                    "process", sev,
                    f"[PID {pid}] {name}",
                    " | ".join(flags) + (f" | EXE: {exe}" if exe else "")
                )
                suspicious.append(pid)

        self.log("process", "ok",
                 f"Process scan complete — {len(suspicious)} suspect(s) found",
                 f"Total processes scanned: {len(all_procs)}")

    # ── 2. Startup entries ────────────────────────────────────────────────────
    def scan_startup(self):
        self.log("startup", "info", "⬡ Scanning startup entries …", "")
        found = 0

        for hive, key_path in STARTUP_KEYS:
            hive_name = "HKCU" if hive == winreg.HKEY_CURRENT_USER else "HKLM"
            try:
                key = winreg.OpenKey(hive, key_path)
                i   = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(key, i)
                        i += 1
                        found += 1
                        exe_path = val.split('"')[1] if '"' in val else val.split()[0]
                        exists   = os.path.exists(exe_path)
                        trusted  = any(exe_path.lower().startswith(p.lower())
                                       for p in TRUSTED_PATHS)
                        sig      = check_signature(exe_path) if exists else "FILE MISSING"

                        sev = "ok"
                        flags = []
                        if not exists:
                            flags.append("GHOST ENTRY — file does not exist on disk")
                            sev = "danger"
                        elif not trusted:
                            flags.append("Runs from non-standard location")
                            sev = "warn"
                        if sig not in ("Valid", "n/a", "") and "ERROR" not in sig:
                            if sig not in ("Valid",):
                                flags.append(f"Signature: {sig}")
                                if sev == "ok":
                                    sev = "warn"

                        detail = f"Path: {val}"
                        if flags:
                            detail += " | " + " | ".join(flags)

                        self.log("startup", sev, f"[{hive_name}] {name}", detail)
                    except OSError:
                        break
                winreg.CloseKey(key)
            except FileNotFoundError:
                pass
            except Exception as e:
                self.log("startup", "warn", f"Registry read error [{hive_name}]", str(e))

        # Task Scheduler quick dump
        sched = run_ps(
            "Get-ScheduledTask | Where-Object {$_.State -eq 'Ready'} | "
            "Select-Object TaskName,TaskPath | ConvertTo-Json -Compress"
        )
        try:
            tasks = json.loads(sched)
            if isinstance(tasks, dict):
                tasks = [tasks]
            suspicious_tasks = [t for t in tasks
                                 if "\\Microsoft\\" not in t.get("TaskPath","")]
            for t in suspicious_tasks:
                self.log("startup", "warn",
                         f"[Scheduler] {t.get('TaskName','')}",
                         f"Path: {t.get('TaskPath','')} — non-Microsoft task")
        except Exception:
            pass

        self.log("startup", "ok", f"Startup scan complete — {found} registry entries read", "")

    # ── 3. Network-connected processes ────────────────────────────────────────
    def scan_network(self):
        self.log("network", "info", "⬡ Scanning network connections …", "")
        flagged = 0
        seen_pids = set()

        try:
            conns = psutil.net_connections(kind="inet")
        except Exception as e:
            self.log("network", "warn", "Net connection scan failed", str(e))
            return

        for c in conns:
            if self.stop:
                return
            if c.pid and c.status == "ESTABLISHED" and c.pid not in seen_pids:
                seen_pids.add(c.pid)
                try:
                    proc = psutil.Process(c.pid)
                    name = proc.name()
                    exe  = proc.exe() if proc.exe() else "no path"
                    raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "—"

                    trusted = any(exe.lower().startswith(p.lower())
                                  for p in TRUSTED_PATHS)
                    sev = "ok" if trusted else "warn"

                    # Flag unexpected outbound on unusual ports
                    if c.raddr and c.raddr.port not in (80, 443, 53, 8080, 8443):
                        sev = "warn"
                        note = f"unusual port {c.raddr.port}"
                    else:
                        note = ""

                    detail = f"Remote: {raddr} | EXE: {exe}"
                    if note:
                        detail += f" | {note}"
                        flagged += 1

                    self.log("network", sev, f"[PID {c.pid}] {name}", detail)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    self.log("network", "warn",
                             f"[PID {c.pid}] Access denied / process gone",
                             f"Remote: {c.raddr}")
                    flagged += 1

        self.log("network", "ok",
                 f"Network scan complete — {flagged} unusual connection(s)", "")

    # ── 4. Services audit ─────────────────────────────────────────────────────
    def scan_services(self):
        self.log("services", "info", "⬡ Scanning Windows services …", "")
        raw = run_ps(
            "Get-Service | Where-Object {$_.Status -eq 'Running'} | "
            "Select-Object Name,DisplayName,Status | ConvertTo-Json -Compress"
        )
        try:
            services = json.loads(raw)
            if isinstance(services, dict):
                services = [services]
        except Exception:
            self.log("services", "warn", "Could not parse service list", raw[:200])
            return

        # Cross-reference with WMI for exe path
        wmi_raw = run_ps(
            "Get-WmiObject Win32_Service | Where-Object {$_.State -eq 'Running'} | "
            "Select-Object Name,PathName | ConvertTo-Json -Compress"
        )
        wmi_paths = {}
        try:
            wmi_svcs = json.loads(wmi_raw)
            if isinstance(wmi_svcs, dict):
                wmi_svcs = [wmi_svcs]
            for s in wmi_svcs:
                wmi_paths[s.get("Name", "")] = s.get("PathName", "") or ""
        except Exception:
            pass

        flagged = 0
        for svc in services:
            name = svc.get("Name", "")
            disp = svc.get("DisplayName", "")
            path = wmi_paths.get(name, "")

            flags = []
            sev   = "ok"

            if path:
                exe_path = path.split('"')[1] if '"' in path else path.split()[0]
                trusted  = any(exe_path.lower().startswith(p.lower())
                               for p in TRUSTED_PATHS)
                if not trusted:
                    flags.append(f"Runs from non-standard location: {exe_path}")
                    sev = "warn"
                    flagged += 1

                if not os.path.exists(exe_path):
                    flags.append("SERVICE BINARY MISSING FROM DISK")
                    sev = "danger"
                    flagged += 1

            detail = f"Path: {path}" if path else "Path: unknown"
            if flags:
                detail += " | " + " | ".join(flags)

            if sev != "ok":
                self.log("services", sev, f"[Service] {disp} ({name})", detail)

        self.log("services", "ok",
                 f"Services scan complete — {flagged} flag(s)",
                 f"Total running services checked: {len(services)}")

    # ── 5. DLL / injection hints ──────────────────────────────────────────────
    def scan_injections(self):
        self.log("inject", "info", "⬡ Checking for DLL injection hints …", "")
        flagged = 0
        raw = run_ps(
            "Get-Process | ForEach-Object { "
            "  $p = $_; "
            "  try { $p.Modules | Where-Object { "
            "    $_.FileName -notmatch 'Windows|Microsoft|system32|SysWOW64' "
            "  } | Select-Object @{N='Proc';E={$p.Name}},@{N='PID';E={$p.Id}},FileName "
            "} catch {} } | ConvertTo-Json -Compress"
        )
        try:
            mods = json.loads(raw)
            if isinstance(mods, dict):
                mods = [mods]
            seen = set()
            for m in mods:
                key = (m.get("PID"), m.get("FileName","")[:60])
                if key in seen:
                    continue
                seen.add(key)
                self.log("inject", "warn",
                         f"[PID {m.get('PID')}] {m.get('Proc')} — non-system DLL",
                         m.get("FileName",""))
                flagged += 1
        except Exception:
            pass

        self.log("inject", "ok",
                 f"DLL scan complete — {flagged} non-system module(s) found", "")

    def run_all(self):
        for fn in [self.scan_hidden_processes, self.scan_startup,
                   self.scan_network, self.scan_services, self.scan_injections]:
            if self.stop:
                break
            fn()


# ══════════════════════════════════════════════════════════════════════════════
#  GUI
# ══════════════════════════════════════════════════════════════════════════════

class GhostScanApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("GhostScan — Hidden Process & Threat Detector")
        self.configure(bg=BG)
        self.geometry("1100x720")
        self.minsize(900, 600)
        self.resizable(True, True)

        self._engine   = None
        self._thread   = None
        self._running  = False
        self._findings = []    # (category, severity, title, detail, ts)

        self._build_ui()
        self._check_admin_banner()

    # ── UI construction ───────────────────────────────────────────────────────
    def _build_ui(self):
        # Top bar
        top = tk.Frame(self, bg=BG, pady=10)
        top.pack(fill="x", padx=16)

        tk.Label(top, text="GHOSTSCAN", font=("Consolas", 18, "bold"),
                 fg=ACCENT, bg=BG).pack(side="left")
        tk.Label(top, text="  hidden process & threat detector",
                 font=FONT_UI, fg=MUTED, bg=BG).pack(side="left", pady=4)

        # Admin badge
        self.admin_lbl = tk.Label(top, text="", font=FONT_MONO, bg=BG)
        self.admin_lbl.pack(side="right", padx=8)

        # Scan button + progress
        ctrl = tk.Frame(self, bg=PANEL, pady=8, padx=16)
        ctrl.pack(fill="x")

        self.scan_btn = tk.Button(
            ctrl, text="▶  RUN FULL SCAN", font=("Consolas", 10, "bold"),
            bg=ACCENT, fg="#000", relief="flat", padx=20, pady=6,
            cursor="hand2", activebackground="#aadd00",
            command=self._start_scan
        )
        self.scan_btn.pack(side="left")

        self.stop_btn = tk.Button(
            ctrl, text="■  STOP", font=("Consolas", 10, "bold"),
            bg=DANGER, fg="#fff", relief="flat", padx=16, pady=6,
            cursor="hand2", state="disabled",
            command=self._stop_scan
        )
        self.stop_btn.pack(side="left", padx=8)

        self.export_btn = tk.Button(
            ctrl, text="⬇  EXPORT REPORT", font=("Consolas", 10),
            bg=BORDER, fg=TEXT, relief="flat", padx=14, pady=6,
            cursor="hand2", command=self._export
        )
        self.export_btn.pack(side="left", padx=4)

        self.status_var = tk.StringVar(value="Ready — click RUN FULL SCAN")
        tk.Label(ctrl, textvariable=self.status_var, font=FONT_MONO,
                 fg=MUTED, bg=PANEL).pack(side="right", padx=12)

        self.progress = ttk.Progressbar(ctrl, mode="indeterminate", length=180)
        self.progress.pack(side="right", padx=8)

        # Main paned layout
        paned = tk.PanedWindow(self, orient="horizontal", bg=BG,
                               sashwidth=4, sashrelief="flat")
        paned.pack(fill="both", expand=True, padx=8, pady=8)

        # Left: category filter list
        left = tk.Frame(paned, bg=PANEL, width=170)
        paned.add(left, minsize=130)

        tk.Label(left, text="CATEGORIES", font=("Consolas", 8, "bold"),
                 fg=MUTED, bg=PANEL, pady=8).pack()

        self.cat_var = tk.StringVar(value="all")
        categories = [
            ("all",      "All findings"),
            ("process",  "Processes"),
            ("startup",  "Startup"),
            ("network",  "Network"),
            ("services", "Services"),
            ("inject",   "DLL / Inject"),
            ("system",   "System info"),
            ("error",    "Errors"),
        ]
        for val, label in categories:
            rb = tk.Radiobutton(
                left, text=label, variable=self.cat_var, value=val,
                font=FONT_UI, fg=TEXT, bg=PANEL, selectcolor=PANEL,
                activebackground=PANEL, activeforeground=ACCENT,
                indicatoron=False, relief="flat", anchor="w",
                padx=14, pady=4, bd=0,
                command=self._filter_findings
            )
            rb.pack(fill="x")

        # Right: findings pane
        right = tk.Frame(paned, bg=BG)
        paned.add(right, minsize=600)

        # Summary bar
        self.summary_frame = tk.Frame(right, bg=PANEL, pady=6, padx=12)
        self.summary_frame.pack(fill="x")

        self.cnt_danger = self._badge(self.summary_frame, "0", "DANGER",  DANGER)
        self.cnt_warn   = self._badge(self.summary_frame, "0", "WARN",    WARN)
        self.cnt_ok     = self._badge(self.summary_frame, "0", "CLEAN",   OK)

        # Findings tree
        cols = ("sev", "cat", "title", "detail", "time")
        self.tree = ttk.Treeview(right, columns=cols, show="headings",
                                  selectmode="browse")
        self.tree.heading("sev",    text="!")
        self.tree.heading("cat",    text="Category")
        self.tree.heading("title",  text="Finding")
        self.tree.heading("detail", text="Detail")
        self.tree.heading("time",   text="Time")

        self.tree.column("sev",    width=28,  stretch=False, anchor="center")
        self.tree.column("cat",    width=80,  stretch=False)
        self.tree.column("title",  width=260, stretch=True)
        self.tree.column("detail", width=380, stretch=True)
        self.tree.column("time",   width=70,  stretch=False, anchor="center")

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview",
                         background=BG, foreground=TEXT,
                         fieldbackground=BG, borderwidth=0,
                         font=FONT_MONO, rowheight=22)
        style.configure("Treeview.Heading",
                         background=PANEL, foreground=MUTED,
                         borderwidth=0, font=("Consolas", 8, "bold"))
        style.map("Treeview", background=[("selected", "#1e3a2f")])

        vsb = tk.Scrollbar(right, orient="vertical",   command=self.tree.yview)
        hsb = tk.Scrollbar(right, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        # Tag colours
        self.tree.tag_configure("danger", foreground=DANGER)
        self.tree.tag_configure("warn",   foreground=WARN)
        self.tree.tag_configure("ok",     foreground=OK)
        self.tree.tag_configure("info",   foreground=MUTED)

        # Detail panel at bottom
        self.detail_txt = scrolledtext.ScrolledText(
            self, height=5, font=FONT_MONO, bg=PANEL, fg=TEXT,
            relief="flat", bd=0, wrap="word", state="disabled"
        )
        self.detail_txt.pack(fill="x", padx=8, pady=(0, 8))
        self.tree.bind("<<TreeviewSelect>>", self._show_detail)

    def _badge(self, parent, count, label, colour):
        f = tk.Frame(parent, bg=PANEL)
        f.pack(side="left", padx=16)
        lbl_n = tk.Label(f, text=count, font=("Consolas", 22, "bold"),
                         fg=colour, bg=PANEL)
        lbl_n.pack()
        tk.Label(f, text=label, font=("Consolas", 7), fg=MUTED, bg=PANEL).pack()
        return lbl_n

    def _check_admin_banner(self):
        if is_admin():
            self.admin_lbl.config(text="✔ Administrator", fg=OK)
        else:
            self.admin_lbl.config(
                text="⚠ Not admin — some scans limited", fg=WARN)

    # ── Scan lifecycle ────────────────────────────────────────────────────────
    def _start_scan(self):
        if self._running:
            return
        self._running = True
        self._findings.clear()
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.cnt_danger.config(text="0")
        self.cnt_warn.config(text="0")
        self.cnt_ok.config(text="0")

        self.scan_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.progress.start(12)
        self.status_var.set("Scanning … please wait")

        self._engine = ScanEngine(self._on_finding)
        self._thread = threading.Thread(target=self._run_engine, daemon=True)
        self._thread.start()

    def _run_engine(self):
        self._engine.run_all()
        self.after(0, self._scan_done)

    def _stop_scan(self):
        if self._engine:
            self._engine.stop = True
        self.status_var.set("Stopping …")

    def _scan_done(self):
        self._running = False
        self.progress.stop()
        self.scan_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        d = sum(1 for f in self._findings if f[1] == "danger")
        w = sum(1 for f in self._findings if f[1] == "warn")
        self.status_var.set(
            f"Scan complete — {len(self._findings)} findings  |  "
            f"{d} danger  {w} warn  {len(self._findings)-d-w} other"
        )

    # ── Finding callback (from engine thread) ─────────────────────────────────
    def _on_finding(self, category, severity, title, detail):
        ts = datetime.now().strftime("%H:%M:%S")
        self._findings.append((category, severity, title, detail, ts))
        self.after(0, self._insert_row, category, severity, title, detail, ts)

    def _insert_row(self, category, severity, title, detail, ts):
        icons = {"danger": "●", "warn": "◉", "ok": "○", "info": "·"}
        icon  = icons.get(severity, "·")
        self.tree.insert("", "end",
                         values=(icon, category, title, detail, ts),
                         tags=(severity,))
        self.tree.yview_moveto(1.0)

        # Update badge counts
        d = sum(1 for f in self._findings if f[1] == "danger")
        w = sum(1 for f in self._findings if f[1] == "warn")
        o = sum(1 for f in self._findings if f[1] == "ok")
        self.cnt_danger.config(text=str(d))
        self.cnt_warn.config(text=str(w))
        self.cnt_ok.config(text=str(o))

        # Update status
        self.status_var.set(
            f"Scanning … {len(self._findings)} findings so far")

    # ── Filter by category ────────────────────────────────────────────────────
    def _filter_findings(self):
        cat = self.cat_var.get()
        for item in self.tree.get_children():
            self.tree.delete(item)
        for f in self._findings:
            if cat == "all" or f[0] == cat:
                self._insert_row(*f)

    # ── Detail panel ──────────────────────────────────────────────────────────
    def _show_detail(self, event):
        sel = self.tree.selection()
        if not sel:
            return
        vals = self.tree.item(sel[0], "values")
        title  = vals[2] if len(vals) > 2 else ""
        detail = vals[3] if len(vals) > 3 else ""
        self.detail_txt.config(state="normal")
        self.detail_txt.delete("1.0", "end")
        self.detail_txt.insert("end", f"{title}\n\n{detail}\n")
        self.detail_txt.config(state="disabled")

    # ── Export ────────────────────────────────────────────────────────────────
    def _export(self):
        path = Path.home() / f"ghostscan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        lines = [
            "GHOSTSCAN REPORT",
            f"Generated: {datetime.now().isoformat()}",
            f"Admin: {is_admin()}",
            "=" * 80,
            ""
        ]
        for cat, sev, title, detail, ts in self._findings:
            lines.append(f"[{ts}] [{sev.upper():7}] [{cat:9}] {title}")
            if detail:
                lines.append(f"         → {detail}")
        path.write_text("\n".join(lines), encoding="utf-8")
        messagebox.showinfo("Export complete", f"Report saved to:\n{path}")


if __name__ == "__main__":
    app = GhostScanApp()
    app.mainloop()
