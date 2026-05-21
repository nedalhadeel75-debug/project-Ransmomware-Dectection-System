import tkinter as tk
from tkinter import ttk
from datetime import datetime
import random
import os
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import customtkinter as ctk
import gui.theme as T
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Sandbox Monitor")
        self.geometry("1300x720")
        self.configure(bg=T.BG)
        self.running = False
        self.session_count = 0
        self.stats = {
            "risk": 0,
            "created": 0,
            "modified": 0,
            "renamed": 0,
            "deleted": 0,
            "suspicious": 0,
            "alerts": 0
        }
        self.setup_style()
        self.build_header()
        self.build_tabs()
        self.build_dashboard()
        self.build_alerts()
        self.build_charts()
        self.build_reports()
        self.build_settings()
        self.build_statusbar()
        self.after(1200, self.live_demo)
    def setup_style(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "TNotebook",
            background=T.BG,
            borderwidth=0
        )
        style.configure(
            "TNotebook.Tab",
            background=T.PANEL,
            foreground=T.MUTED,
            padding=(18, 10),
            font=T.FONT_BODY
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", T.CARD)],
            foreground=[("selected", T.TEXT)]
        )
        style.configure(
            "Treeview",
            background=T.CARD,
            fieldbackground=T.CARD,
            foreground=T.TEXT,
            rowheight=28,
            borderwidth=0,
            font=T.FONT_MONO
        )
        style.configure(
            "Treeview.Heading",
            background=T.PANEL,
            foreground=T.PINK,
            font=T.FONT_HEADER
        )
    def build_header(self):
        header = tk.Frame(self, bg=T.BG)
        header.pack(fill="x", pady=15)
        tk.Label(
            header,
            text="Sandbox Monitor",
            bg=T.BG,
            fg=T.PINK,
            font=T.FONT_TITLE
        ).pack(anchor="w", padx=20)
        tk.Label(
            header,
            text="Defensive-only sandbox monitoring, anomaly detection, alerts, and reporting.",
            bg=T.BG,
            fg=T.MUTED,
            font=T.FONT_BODY
        ).pack(anchor="w", padx=22)
    def build_tabs(self):
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=5)
        self.dashboard_tab = tk.Frame(self.notebook, bg=T.BG)
        self.alerts_tab = tk.Frame(self.notebook, bg=T.BG)
        self.charts_tab = tk.Frame(self.notebook, bg=T.BG)
        self.reports_tab = tk.Frame(self.notebook, bg=T.BG)
        self.settings_tab = tk.Frame(self.notebook, bg=T.BG)
        self.notebook.add(self.dashboard_tab, text=" Dashboard ")
        self.notebook.add(self.alerts_tab, text=" Alerts ")
        self.notebook.add(self.charts_tab, text=" Charts ")
        self.notebook.add(self.reports_tab, text=" Reports ")
        self.notebook.add(self.settings_tab, text=" Settings ")
    def card(self, parent, title):
        frame = tk.Frame(
            parent,
            bg=T.CARD,
            highlightbackground=T.BORDER,
            highlightthickness=1
        )
        tk.Label(
            frame,
            text=title.upper(),
            bg=T.CARD,
            fg=T.MUTED,
            font=T.FONT_HEADER
        ).pack(anchor="w", padx=12, pady=10)
        return frame
    def button(self, parent, text, color, cmd):
        return tk.Button(
            parent,
            text=text,
            command=cmd,
            bg=color,
            fg="white",
            relief="flat",
            activebackground=color,
            activeforeground="white",
            padx=14,
            pady=8,
            font=T.FONT_BODY,
            cursor="hand2"
        )
    def build_dashboard(self):
        control = self.card(self.dashboard_tab, "Control Center")
        control.pack(fill="x", padx=15, pady=10)
        row = tk.Frame(control, bg=T.CARD)
        row.pack(fill="x", padx=10, pady=10)
        self.button(row, "Start Monitoring", T.GREEN, self.start_monitor).pack(side="left", padx=4)
        self.button(row, "Stop Monitoring", T.RED, self.stop_monitor).pack(side="left", padx=4)
        self.button(row, "Reset Session", T.PANEL, self.reset_session).pack(side="left", padx=4)
        stats_row = tk.Frame(self.dashboard_tab, bg=T.BG)
        stats_row.pack(fill="x", padx=10)
        self.risk_card = self.create_stat(stats_row, "Risk Score", "0", T.GREEN)
        self.created_card = self.create_stat(stats_row, "Created", "0", T.GREEN)
        self.modified_card = self.create_stat(stats_row, "Modified", "0", T.BLUE)
        self.renamed_card = self.create_stat(stats_row, "Renamed", "0", T.YELLOW)
        self.deleted_card = self.create_stat(stats_row, "Deleted", "0", T.RED)
        self.suspicious_card = self.create_stat(stats_row, "Suspicious", "0", T.YELLOW)
        self.alerts_card = self.create_stat(stats_row, "Alerts", "0", T.RED)
        monitor = self.card(self.dashboard_tab, "Live Monitor")
        monitor.pack(fill="both", expand=True, padx=15, pady=10)
        cols = ("time", "event", "file", "status")
        self.monitor_tree = ttk.Treeview(
            monitor,
            columns=cols,
            show="headings",
            height=14
        )
        for c in cols:
            self.monitor_tree.heading(c, text=c.upper())
        self.monitor_tree.column("time", width=120)
        self.monitor_tree.column("event", width=140)
        self.monitor_tree.column("file", width=700)
        self.monitor_tree.column("status", width=120)
        self.monitor_tree.pack(fill="both", expand=True, padx=10, pady=10)
    def create_stat(self, parent, title, value, color):
        card = tk.Frame(
            parent,
            bg=T.CARD,
            highlightbackground=T.BORDER,
            highlightthickness=1
        )
        card.pack(side="left", fill="both", expand=True, padx=5, pady=5)
        tk.Label(
            card,
            text=title.upper(),
            bg=T.CARD,
            fg=T.MUTED,
            font=T.FONT_HEADER
        ).pack(pady=(15, 5))
        lbl = tk.Label(
            card,
            text=value,
            bg=T.CARD,
            fg=color,
            font=T.FONT_BIG
        )
        lbl.pack(pady=10)
        return lbl
    def build_alerts(self):
        frame = self.card(self.alerts_tab, "Alerts Center")
        frame.pack(fill="both", expand=True, padx=15, pady=10)
        self.alert_box = tk.Text(
            frame,
            bg=T.PANEL,
            fg=T.TEXT,
            relief="flat",
            insertbackground=T.TEXT,
            font=T.FONT_MONO
        )
        self.alert_box.pack(fill="both", expand=True, padx=10, pady=10)
    def build_charts(self):
        events = ["CREATED", "MODIFIED", "RENAMED", "DELETED"]
        values = [
            self.stats["created"],
            self.stats["modified"],
            self.stats["renamed"],
            self.stats["deleted"]
        ]
        if not hasattr(self, 'chart_canvas'):
            self.fig, self.ax = plt.subplots(figsize=(9, 5))
            self.fig.patch.set_facecolor(T.BG)
            self.ax.set_facecolor(T.CARD)
            self.bars = self.ax.bar(
                events,
                values,
                color=[T.GREEN, T.BLUE, T.YELLOW, T.RED],
                width=0.6
            )
            self.ax.set_title(
                "Live Activity Monitor",
                color="white",
                fontsize=16
            )
            self.ax.set_xlabel("Event Type", color="white")
            self.ax.set_ylabel("Count", color="white")
            self.ax.tick_params(colors="white")
            self.ax.grid(
                axis="y",
                linestyle="--",
                alpha=0.3
            )
            self.chart_canvas = FigureCanvasTkAgg(
                self.fig,
                master=self.charts_tab
            )
            self.chart_canvas.draw()
            self.chart_canvas.get_tk_widget().pack(
                fill="both",
                expand=True,
                padx=15,
                pady=15
            )
            self.labels = []
            for bar in self.bars:
                txt = self.ax.text(
                    bar.get_x() + bar.get_width()/2,
                    bar.get_height() + 0.2,
                    str(int(bar.get_height())),
                    ha='center',
                    color='white',
                    fontsize=10
                )
                self.labels.append(txt)
            self.refresh_btn = self.button(
                self.charts_tab,
                "Refresh Chart",
                T.PANEL,
                self.build_charts
            )
            self.refresh_btn.pack(pady=10)
        else:
            for i, bar in enumerate(self.bars):
                new_height = values[i]
                bar.set_height(new_height)
                self.labels[i].set_y(new_height + 0.2)
                self.labels[i].set_text(str(new_height))
            self.ax.set_ylim(
                0,
                max(values + [5]) + 5
            )
            self.chart_canvas.draw_idle()
    def build_reports(self):
        frame = self.card(self.reports_tab, "Session Reports")
        frame.pack(fill="both", expand=True, padx=15, pady=10)
        cols = ("session", "started", "events", "alerts", "risk")
        self.reports_tree = ttk.Treeview(
            frame,
            columns=cols,
            show="headings",
            height=12
        )
        for c in cols:
            self.reports_tree.heading(c, text=c.upper())
        self.reports_tree.column("session", width=80)
        self.reports_tree.column("started", width=200)
        self.reports_tree.column("events", width=120)
        self.reports_tree.column("alerts", width=120)
        self.reports_tree.column("risk", width=100)
        self.reports_tree.pack(fill="both", expand=True, padx=10, pady=10)
        btn_row = tk.Frame(frame, bg=T.CARD)
        btn_row.pack(fill="x", padx=10, pady=5)
        self.button(btn_row, "Save Report", T.BLUE, self.export_report).pack(side="left", padx=4)
        self.button(btn_row, "Clear Reports", T.RED, self.clear_reports).pack(side="left", padx=4)
        self.button(btn_row, "Snapshot Session", T.GREEN, self.snapshot_session).pack(side="left", padx=4)
    def snapshot_session(self):
        self.session_count += 1
        total = (
            self.stats["created"] +
            self.stats["modified"] +
            self.stats["renamed"] +
            self.stats["deleted"]
        )
        tm = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.reports_tree.insert(
            "", "end",
            values=(self.session_count, tm, total, self.stats["alerts"], self.stats["risk"])
        )
        self.log(f"Session #{self.session_count} snapshot saved")
        self.set_status(f"Snapshot #{self.session_count} saved")
    def export_report(self):
        tm = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"reports/session_report_{tm}.txt"
        try:
            os.makedirs("reports", exist_ok=True)
            with open(filename, "w") as f:
                f.write(f"Session Report - {tm}\n")
                f.write("=" * 50 + "\n")
                f.write(f"Created   : {self.stats['created']}\n")
                f.write(f"Modified  : {self.stats['modified']}\n")
                f.write(f"Renamed   : {self.stats['renamed']}\n")
                f.write(f"Deleted   : {self.stats['deleted']}\n")
                f.write(f"Suspicious: {self.stats['suspicious']}\n")
                f.write(f"Alerts    : {self.stats['alerts']}\n")
                f.write(f"Risk Score: {self.stats['risk']}\n")
            self.log(f"Report saved to {filename}")
            self.set_status(f"Report saved: {filename}")
        except Exception as e:
            self.log(f"Export failed: {e}")
    def clear_reports(self):
        for item in self.reports_tree.get_children():
            self.reports_tree.delete(item)
        self.session_count = 0
        self.log("Reports cleared")
    def build_settings(self):
        frame = self.card(self.settings_tab, "Settings")
        frame.pack(fill="x", padx=15, pady=10)
        inner = tk.Frame(frame, bg=T.CARD)
        inner.pack(fill="x", padx=10, pady=10)
        tk.Label(inner, text="Scan Interval (ms):", bg=T.CARD, fg=T.TEXT, font=T.FONT_BODY).grid(row=0, column=0, sticky="w", pady=8, padx=5)
        self.interval_var = tk.StringVar(value="1200")
        tk.Entry(inner, textvariable=self.interval_var, bg=T.PANEL, fg=T.TEXT, relief="flat", font=T.FONT_BODY, width=12).grid(row=0, column=1, padx=10)
        tk.Label(inner, text="Risk Threshold:", bg=T.CARD, fg=T.TEXT, font=T.FONT_BODY).grid(row=1, column=0, sticky="w", pady=8, padx=5)
        self.threshold_var = tk.StringVar(value="50")
        tk.Entry(inner, textvariable=self.threshold_var, bg=T.PANEL, fg=T.TEXT, relief="flat", font=T.FONT_BODY, width=12).grid(row=1, column=1, padx=10)
        tk.Label(inner, text="Log Level:", bg=T.CARD, fg=T.TEXT, font=T.FONT_BODY).grid(row=2, column=0, sticky="w", pady=8, padx=5)
        self.log_level_var = tk.StringVar(value="HIGH")
        tk.OptionMenu(inner, self.log_level_var, "ALL", "HIGH", "CRITICAL").grid(row=2, column=1, padx=10, sticky="w")
        tk.Label(inner, text="Alert Sound:", bg=T.CARD, fg=T.TEXT, font=T.FONT_BODY).grid(row=3, column=0, sticky="w", pady=8, padx=5)
        self.sound_var = tk.BooleanVar(value=False)
        tk.Checkbutton(inner, variable=self.sound_var, bg=T.CARD, fg=T.TEXT, selectcolor=T.PANEL, activebackground=T.CARD).grid(row=3, column=1, padx=10, sticky="w")
        btn_row = tk.Frame(frame, bg=T.CARD)
        btn_row.pack(fill="x", padx=10, pady=10)
        self.button(btn_row, "Apply Settings", T.GREEN, self.apply_settings).pack(side="left", padx=4)
        self.button(btn_row, "Reset Defaults", T.PANEL, self.reset_defaults).pack(side="left", padx=4)
    def apply_settings(self):
        try:
            interval = int(self.interval_var.get())
            threshold = int(self.threshold_var.get())
            level = self.log_level_var.get()
            self.log(f"Settings applied — interval={interval}ms  threshold={threshold}  level={level}")
            self.set_status("Settings applied")
        except ValueError:
            self.log("Invalid setting value — please enter numbers only")
    def reset_defaults(self):
        self.interval_var.set("1200")
        self.threshold_var.set("50")
        self.log_level_var.set("HIGH")
        self.sound_var.set(False)
        self.log("Settings reset to defaults")
        self.set_status("Defaults restored")
    def build_statusbar(self):
        self.statusbar = tk.Frame(self, bg=T.PANEL, height=28)
        self.statusbar.pack(fill="x", side="bottom")
        self.status_lbl = tk.Label(
            self.statusbar,
            text="Ready",
            bg=T.PANEL,
            fg=T.MUTED,
            font=T.FONT_BODY,
            anchor="w"
        )
        self.status_lbl.pack(side="left", padx=10)
        self.clock_lbl = tk.Label(
            self.statusbar,
            text="",
            bg=T.PANEL,
            fg=T.MUTED,
            font=T.FONT_BODY
        )
        self.clock_lbl.pack(side="right", padx=10)
        self.update_clock()
    def update_clock(self):
        now = datetime.now().strftime("%Y-%m-%d  %H:%M:%S")
        self.clock_lbl.config(text=now)
        self.after(1000, self.update_clock)
    def set_status(self, msg):
        self.status_lbl.config(text=msg)
    def get_summary(self):
        total = (
            self.stats["created"] +
            self.stats["modified"] +
            self.stats["renamed"] +
            self.stats["deleted"]
        )
        return total
    def start_monitor(self):
        self.running = True
        self.log("Monitoring started")
        self.set_status("Monitoring active")
    def stop_monitor(self):
        self.running = False
        self.log("Monitoring stopped")
        self.set_status("Monitoring stopped")
    def reset_session(self):
        self.stats = {
            "risk": 0,
            "created": 0,
            "modified": 0,
            "renamed": 0,
            "deleted": 0,
            "suspicious": 0,
            "alerts": 0
        }
        for item in self.monitor_tree.get_children():
            self.monitor_tree.delete(item)
        self.alert_box.delete("1.0", "end")
        self.refresh_stats()
        self.log("Session reset")
        self.set_status("Session reset")
    def live_demo(self):
        if self.running:
            event = random.choice([
                "CREATED",
                "MODIFIED",
                "RENAMED",
                "DELETED"
            ])
            file = f"sandbox/file_{random.randint(1, 99)}.txt"
            status = random.choice([
                "SAFE",
                "WATCH",
                "SUSPICIOUS"
            ])
            tm = datetime.now().strftime("%H:%M:%S")
            self.monitor_tree.insert(
                "",
                0,
                values=(tm, event, file, status)
            )
            if event == "CREATED":
                self.stats["created"] += 1
            elif event == "MODIFIED":
                self.stats["modified"] += 1
            elif event == "RENAMED":
                self.stats["renamed"] += 1
            elif event == "DELETED":
                self.stats["deleted"] += 1
            if status == "SUSPICIOUS":
                self.stats["suspicious"] += 1
                self.stats["alerts"] += 1
                self.stats["risk"] += 10
                score = random.randint(50, 99)
                self.log(f"[HIGH] score={score} | Suspicious activity detected in {file}")
            else:
                self.stats["risk"] = max(0, self.stats["risk"] - 1)
            self.refresh_stats()
        self.after(1200, self.live_demo)
    def refresh_stats(self):
        self.risk_card.config(text=str(self.stats["risk"]))
        self.created_card.config(text=str(self.stats["created"]))
        self.modified_card.config(text=str(self.stats["modified"]))
        self.renamed_card.config(text=str(self.stats["renamed"]))
        self.deleted_card.config(text=str(self.stats["deleted"]))
        self.suspicious_card.config(text=str(self.stats["suspicious"]))
        self.alerts_card.config(text=str(self.stats["alerts"]))
        self.build_charts()
    def log(self, text):
        tm = datetime.now().strftime("%H:%M:%S")
        self.alert_box.insert(
            "end",
            f"[{tm}] {text}\n"
        )
        self.alert_box.see("end")
app = App()
app.mainloop()

