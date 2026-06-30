"""
WebGuard - Defensive Security Audit Tool
Dark-themed Tkinter GUI with progress bar, live log, findings table,
score display, and HTML/JSON export.
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
import json
import os
import webbrowser
from datetime import datetime

from scanner import run_audit
from report import generate_html_report

# ── Theme
BG       = "#0d0d0d"
SURFACE  = "#161616"
SURFACE2 = "#1e1e1e"
BORDER   = "#2a2a2a"
ACCENT   = "#00e5ff"
ACCENT2  = "#1de9b6"
TEXT     = "#e0e0e0"
MUTED    = "#777"
CRITICAL = "#ff1744"
HIGH     = "#ff6d00"
MEDIUM   = "#ffd600"
LOW      = "#00e5ff"
INFO_C   = "#69f0ae"
FONT_MONO = ("Consolas", 10)
FONT_UI   = ("Segoe UI", 10)

SEV_COLORS = {
    "CRITICAL": CRITICAL, "HIGH": HIGH,
    "MEDIUM": MEDIUM,     "LOW": LOW,
    "INFO": INFO_C,       "ERROR": MUTED,
}

GRADE_COLORS = {
    "A": "#00e676", "B": "#69f0ae",
    "C": "#ffd600", "D": "#ff6d00", "F": "#ff1744"
}


def styled_button(parent, text, command, bg=ACCENT, fg=BG, **kw):
    return tk.Button(parent, text=text, command=command,
                     bg=bg, fg=fg, activebackground=ACCENT2,
                     activeforeground=BG, font=("Segoe UI", 9, "bold"),
                     bd=0, padx=12, pady=6, cursor="hand2", relief="flat", **kw)


class WebGuard(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("🛡️ WebGuard — Defensive Security Audit Tool")
        self.configure(bg=BG)
        self.geometry("1150x800")
        self.minsize(960, 660)
        self._scan_data = None
        self._scanning  = False
        self._build_ui()
        self._apply_style()

    def _apply_style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", background=SURFACE2, foreground=MUTED,
                    padding=[14, 6], font=("Segoe UI", 9, "bold"), borderwidth=0)
        s.map("TNotebook.Tab",
              background=[("selected", SURFACE)],
              foreground=[("selected", ACCENT)])
        s.configure("TProgressbar", troughcolor=SURFACE2,
                    background=ACCENT, thickness=6)
        s.configure("Treeview", background=SURFACE, foreground=TEXT,
                    fieldbackground=SURFACE, rowheight=26,
                    font=FONT_UI, borderwidth=0)
        s.configure("Treeview.Heading", background=SURFACE2, foreground=ACCENT,
                    font=("Segoe UI", 9, "bold"), relief="flat")
        s.map("Treeview",
              background=[("selected", "#1a3a3a")],
              foreground=[("selected", ACCENT)])

    def _build_ui(self):
        # Banner
        banner = tk.Frame(self, bg=SURFACE, height=52)
        banner.pack(fill="x")
        banner.pack_propagate(False)
        tk.Label(banner, text="🛡️  WebGuard",
                 bg=SURFACE, fg=ACCENT,
                 font=("Segoe UI", 13, "bold")).pack(side="left", padx=16, pady=10)
        tk.Label(banner,
                 text="Defensive Security Audit Tool  —  Read-only, no attack payloads",
                 bg=SURFACE, fg=MUTED,
                 font=("Segoe UI", 9)).pack(side="left")

        # Score display (top-right)
        self.score_frame = tk.Frame(banner, bg=SURFACE)
        self.score_frame.pack(side="right", padx=16)
        self.score_label = tk.Label(self.score_frame, text="—",
                                     bg=SURFACE, fg=MUTED,
                                     font=("Segoe UI", 18, "bold"))
        self.score_label.pack(side="left")
        tk.Label(self.score_frame, text=" /100",
                 bg=SURFACE, fg=MUTED,
                 font=("Segoe UI", 10)).pack(side="left", anchor="s", pady=4)
        self.grade_label = tk.Label(self.score_frame, text="",
                                     bg=SURFACE, fg=MUTED,
                                     font=("Segoe UI", 22, "bold"))
        self.grade_label.pack(side="left", padx=(8, 0))

        # Control row
        ctrl = tk.Frame(self, bg=BG, pady=10)
        ctrl.pack(fill="x", padx=16)
        tk.Label(ctrl, text="Target URL:", bg=BG, fg=TEXT,
                 font=("Segoe UI", 9, "bold")).pack(side="left", padx=(0, 6))
        self.url_var = tk.StringVar(value="https://")
        self.url_entry = tk.Entry(ctrl, textvariable=self.url_var,
                                   bg=SURFACE, fg=TEXT, insertbackground=ACCENT,
                                   relief="flat", font=("Segoe UI", 10),
                                   highlightthickness=1, highlightbackground=BORDER,
                                   highlightcolor=ACCENT, width=52)
        self.url_entry.pack(side="left", padx=(0, 10), ipady=5)
        self.scan_btn = styled_button(ctrl, "▶  Run Audit", self._start_scan)
        self.scan_btn.pack(side="left", padx=4)
        self.stop_btn = styled_button(ctrl, "■  Stop", self._stop_scan,
                                       bg="#333", fg=TEXT)
        self.stop_btn.pack(side="left", padx=4)
        self.stop_btn.config(state="disabled")
        self.export_btn = styled_button(ctrl, "⬇  HTML Report",
                                         self._export_html, bg=SURFACE2, fg=ACCENT2)
        self.export_btn.pack(side="left", padx=(16, 4))
        self.json_btn = styled_button(ctrl, "{ } JSON",
                                       self._export_json, bg=SURFACE2, fg=ACCENT2)
        self.json_btn.pack(side="left", padx=4)
        styled_button(ctrl, "✖  Clear", self._clear,
                      bg=SURFACE2, fg=MUTED).pack(side="left", padx=4)

        # Progress bar
        pf = tk.Frame(self, bg=BG)
        pf.pack(fill="x", padx=16, pady=(0, 6))
        self.progress_var = tk.IntVar(value=0)
        ttk.Progressbar(pf, variable=self.progress_var,
                         maximum=100).pack(fill="x", pady=(0, 3))
        self.status_var = tk.StringVar(value="Enter a URL and click Run Audit.")
        tk.Label(pf, textvariable=self.status_var,
                 bg=BG, fg=MUTED, font=("Segoe UI", 8), anchor="w").pack(fill="x")

        # Notebook
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=16, pady=(0, 14))
        self._build_log_tab()
        self._build_findings_tab()
        self._build_summary_tab()

    def _build_log_tab(self):
        frame = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(frame, text="  📋 Live Log  ")
        self.log_text = tk.Text(frame, bg=SURFACE, fg=TEXT, font=FONT_MONO,
                                 state="disabled", relief="flat",
                                 wrap="word", padx=10, pady=8,
                                 highlightthickness=0)
        sb = tk.Scrollbar(frame, command=self.log_text.yview,
                          bg=SURFACE2, troughcolor=BG, bd=0)
        self.log_text.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.log_text.pack(fill="both", expand=True)
        for tag, clr in [("CRIT", CRITICAL), ("HIGH", HIGH), ("MED", MEDIUM),
                          ("LOW", LOW), ("INFO", INFO_C), ("OK", ACCENT2),
                          ("MOD", ACCENT), ("MUTED", MUTED)]:
            self.log_text.tag_config(tag, foreground=clr)

    def _build_findings_tab(self):
        frame = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(frame, text="  ⚠️ Findings  ")

        # Filter bar
        filt = tk.Frame(frame, bg=BG, pady=8)
        filt.pack(fill="x", padx=12)
        tk.Label(filt, text="Filter:", bg=BG, fg=MUTED,
                 font=("Segoe UI", 9)).pack(side="left", padx=(0, 6))
        self.filter_var = tk.StringVar(value="ALL")
        for sev in ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            clr = SEV_COLORS.get(sev, ACCENT) if sev != "ALL" else SURFACE2
            tk.Radiobutton(filt, text=sev, variable=self.filter_var, value=sev,
                           bg=BG, fg=clr, activebackground=BG, selectcolor=BG,
                           font=("Segoe UI", 8, "bold"),
                           command=self._apply_filter,
                           cursor="hand2").pack(side="left", padx=4)

        cols = ("Severity", "ID", "Title", "CWE", "URL")
        self.tree = ttk.Treeview(frame, columns=cols,
                                  show="headings", selectmode="browse")
        widths = {"Severity": 90, "ID": 80, "Title": 280, "CWE": 90, "URL": 380}
        for c in cols:
            self.tree.heading(c, text=c,
                              command=lambda col=c: self._sort_tree(col))
            self.tree.column(c, width=widths[c], minwidth=60, anchor="w")
        vsb = tk.Scrollbar(frame, command=self.tree.yview,
                           bg=SURFACE2, troughcolor=BG, bd=0)
        hsb = tk.Scrollbar(frame, orient="horizontal",
                            command=self.tree.xview,
                            bg=SURFACE2, troughcolor=BG, bd=0)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        vsb.pack(side="right", fill="y")
        hsb.pack(side="bottom", fill="x")
        self.tree.pack(fill="both", expand=True)
        for sev, clr in SEV_COLORS.items():
            self.tree.tag_configure(sev, foreground=clr)

        # Detail + remediation panel
        detail_frame = tk.Frame(frame, bg=BG)
        detail_frame.pack(fill="x", padx=12, pady=(6, 8))
        tk.Label(detail_frame, text="Detail & Remediation:",
                 bg=BG, fg=MUTED, font=("Segoe UI", 8)).pack(anchor="w")
        self.detail_text = tk.Text(detail_frame, bg=SURFACE, fg=TEXT,
                                    font=("Segoe UI", 9), height=5,
                                    state="disabled", relief="flat",
                                    wrap="word", padx=8, pady=6,
                                    highlightthickness=0)
        self.detail_text.pack(fill="x")
        self.detail_text.tag_config("fix", foreground=INFO_C)
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)

    def _build_summary_tab(self):
        frame = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(frame, text="  📊 Summary  ")
        self.summary_text = tk.Text(frame, bg=SURFACE, fg=TEXT,
                                     font=("Segoe UI", 10),
                                     state="disabled", relief="flat",
                                     wrap="word", padx=14, pady=12,
                                     highlightthickness=0)
        self.summary_text.pack(fill="both", expand=True)
        for tag, clr, bold in [
            ("h", ACCENT, True), ("CRITICAL", CRITICAL, True),
            ("HIGH", HIGH, False), ("MEDIUM", MEDIUM, False),
            ("LOW", LOW, False), ("INFO", INFO_C, False),
            ("fix", INFO_C, False), ("muted", MUTED, False)
        ]:
            font = ("Segoe UI", 10, "bold") if bold else ("Segoe UI", 10)
            self.summary_text.tag_config(tag, foreground=clr, font=font)

    # ── Scan control

    def _start_scan(self):
        url = self.url_var.get().strip()
        if not url or url == "https://":
            messagebox.showwarning("Input Required", "Please enter a target URL.")
            return
        if self._scanning:
            return
        self._scanning  = True
        self._scan_data = None
        self._clear_outputs()
        self.scan_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.progress_var.set(0)
        self.status_var.set("Audit running…")
        self.score_label.config(text="—", fg=MUTED)
        self.grade_label.config(text="", fg=MUTED)
        self.notebook.select(0)
        threading.Thread(target=self._worker, args=(url,), daemon=True).start()

    def _worker(self, url):
        def log_cb(msg): self.after(0, self._append_log, msg)
        def prog_cb(p):  self.after(0, self.progress_var.set, p)
        try:
            findings, techs, subs, score, grade = run_audit(
                url, callback=log_cb, progress_callback=prog_cb)
            self._scan_data = (findings, techs, subs, score, grade)
            self.after(0, self._on_done, url)
        except Exception as e:
            self.after(0, self._append_log, f"[ERROR] {e}")
            self.after(0, self._finish)

    def _stop_scan(self):
        self._scanning = False
        self.status_var.set("Stopped by user.")
        self._finish()

    def _finish(self):
        self._scanning = False
        self.scan_btn.config(state="normal")
        self.stop_btn.config(state="disabled")

    def _on_done(self, url):
        findings, techs, subs, score, grade = self._scan_data
        self._populate_tree(findings)
        self._populate_summary(findings, techs, subs, score, grade, url)
        gc = GRADE_COLORS.get(grade, ACCENT)
        self.score_label.config(text=str(score), fg=gc)
        self.grade_label.config(text=f" {grade}", fg=gc)
        self.status_var.set(
            f"✓ Audit complete — {len(findings)} findings | Score: {score}/100 ({grade})")
        self._finish()
        self.notebook.select(1)

    # ── Log

    def _append_log(self, msg):
        self.log_text.config(state="normal")
        tag = "MUTED"
        if "[MODULE" in msg:      tag = "MOD"
        elif "[✓]" in msg:        tag = "OK"
        elif "[+]" in msg:        tag = "OK"
        elif "CRITICAL" in msg:   tag = "CRIT"
        elif "[FILES]" in msg:    tag = "HIGH"
        elif "[HEADERS]" in msg:  tag = "MOD"
        elif "[SSL]" in msg:      tag = "MOD"
        elif "[CORS]" in msg:     tag = "MED"
        elif "[COOKIES]" in msg:  tag = "MED"
        elif "[SUBDOMAIN]" in msg: tag = "INFO"
        elif "[ERROR]" in msg:    tag = "CRIT"
        self.log_text.insert("end", msg + "\n", tag)
        self.log_text.see("end")
        self.log_text.config(state="disabled")

    # ── Findings tree

    def _populate_tree(self, findings):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._all_findings = findings
        self._apply_filter()

    def _apply_filter(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        flt = self.filter_var.get()
        for f in getattr(self, "_all_findings", []):
            if flt != "ALL" and f["severity"] != flt:
                continue
            self.tree.insert("", "end", iid=f["id"],
                             values=(f["severity"], f["id"], f["title"],
                                     f.get("cwe", "—"), f["url"]),
                             tags=(f["severity"],))

    def _sort_tree(self, col):
        data = [(self.tree.set(k, col), k) for k in self.tree.get_children("")]
        data.sort()
        for i, (_, k) in enumerate(data):
            self.tree.move(k, "", i)

    def _on_tree_select(self, event):
        sel = self.tree.selection()
        if not sel:
            return
        iid = sel[0]
        f = next((x for x in getattr(self, "_all_findings", [])
                   if x["id"] == iid), None)
        if not f:
            return
        self.detail_text.config(state="normal")
        self.detail_text.delete("1.0", "end")
        self.detail_text.insert("end",
            f"[{f['severity']}]  {f['title']}  |  {f.get('cwe','')}\n\n"
            f"{f['detail']}\n")
        if f.get("remediation"):
            self.detail_text.insert("end", f"\n✅ Remediation: {f['remediation']}", "fix")
        self.detail_text.config(state="disabled")

    # ── Summary

    def _populate_summary(self, findings, techs, subs, score, grade, target):
        from collections import Counter
        self.summary_text.config(state="normal")
        self.summary_text.delete("1.0", "end")
        w = self.summary_text
        gc = GRADE_COLORS.get(grade, ACCENT)

        w.insert("end", "WebGuard Security Audit — Summary\n", "h")
        w.insert("end", "═" * 48 + "\n\n")
        w.insert("end", f"Target:       {target}\n")
        w.insert("end", f"Date:         {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        w.insert("end", f"Technologies: {', '.join(techs) if techs else 'None detected'}\n")
        w.insert("end", f"Subdomains:   {', '.join(subs) if subs else 'None found'}\n\n")

        w.insert("end", f"Security Score: ", "h")
        w.insert("end", f"{score}/100  Grade: {grade}\n\n")

        counts = Counter(f["severity"] for f in findings)
        w.insert("end", "Findings by Severity:\n", "h")
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "ERROR"]:
            n = counts.get(sev, 0)
            if n:
                w.insert("end", f"  {sev:10s}: {n}\n", sev if sev in SEV_COLORS else "muted")
        w.insert("end", f"\n  TOTAL     : {len(findings)}\n\n")

        w.insert("end", "Priority Fixes:\n", "h")
        for f in findings:
            if f["severity"] in ("CRITICAL", "HIGH") and f.get("remediation"):
                w.insert("end", f"  [{f['severity']:8s}] {f['title']}\n",
                         f["severity"])
                w.insert("end", f"             → {f['remediation'][:80]}\n", "fix")

        self.summary_text.config(state="disabled")

    # ── Export

    def _export_html(self):
        if not self._scan_data:
            messagebox.showwarning("No Data", "Run an audit first.")
            return
        findings, techs, subs, score, grade = self._scan_data
        html = generate_html_report(findings, techs, subs, score, grade,
                                     self.url_var.get().strip())
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML Report", "*.html")],
            initialfile=f"webguard_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        )
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(html)
            messagebox.showinfo("Exported", f"Report saved:\n{path}")
            webbrowser.open(f"file://{os.path.abspath(path)}")

    def _export_json(self):
        if not self._scan_data:
            messagebox.showwarning("No Data", "Run an audit first.")
            return
        findings, techs, subs, score, grade = self._scan_data
        payload = {
            "target": self.url_var.get().strip(),
            "timestamp": datetime.now().isoformat(),
            "score": score, "grade": grade,
            "technologies": techs,
            "subdomains": subs,
            "findings": findings,
        }
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json")],
            initialfile=f"webguard_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
            messagebox.showinfo("Exported", f"JSON saved:\n{path}")

    # ── Clear

    def _clear(self):
        self._clear_outputs()
        self.progress_var.set(0)
        self.status_var.set("Enter a URL and click Run Audit.")
        self.score_label.config(text="—", fg=MUTED)
        self.grade_label.config(text="", fg=MUTED)

    def _clear_outputs(self):
        for widget, enable in [(self.log_text, True), (self.summary_text, True),
                                (self.detail_text, True)]:
            widget.config(state="normal")
            widget.delete("1.0", "end")
            widget.config(state="disabled")
        for item in self.tree.get_children():
            self.tree.delete(item)


if __name__ == "__main__":
    WebGuard().mainloop()
