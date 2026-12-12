import tkinter as tk
from tkinter import ttk, messagebox

from main import read_logs, analyze_logs, detect_threats, filter_logs

# Palette
BG = "#ffffff"
SURFACE = "#f5f5f7"
BORDER = "#e8e8ec"
TEXT = "#1d1d1f"
MUTED = "#86868b"

FONT = "Segoe UI"
MONO = "Consolas"

STATUS_COLORS = {
    "CRITICAL": "#e5484d",
    "WARNING": "#f0a030",
    "NORMAL": "#30a46c",
}

SEVERITY_COLORS = {
    "HIGH": "#e5484d",
    "MEDIUM": "#f0a030",
}

CHART_BARS = [
    ("Info", "info", "#5b8def"),
    ("Warning", "warning", "#f0a030"),
    ("Error", "error", "#e5484d"),
]

STATS = [
    ("Total logs", "total"),
    ("Info", "info"),
    ("Warning", "warning"),
    ("Error", "error"),
    ("Successful logins", "successful_logins"),
    ("Failed logins", "failed_logins"),
    ("Logouts", "logouts"),
    ("Unauthorized", "unauthorized"),
]

MAX_ALERTS = 5


def get_status(alerts):
    if any(alert["severity"] == "HIGH" for alert in alerts):
        return "CRITICAL"
    if any(alert["severity"] == "MEDIUM" for alert in alerts):
        return "WARNING"
    return "NORMAL"


class SentinelXDashboard:
    def __init__(self, root):
        self.root = root
        self.root.title("SentinelX")
        self.root.geometry("780x720")
        self.root.minsize(640, 560)
        self.root.configure(bg=BG)

        self.logs = []
        self.results = None
        self.stat_vars = {}

        self.setup_styles()
        self.build_ui()
        self.refresh()

    def setup_styles(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")

        style.configure(
            "Minimal.TButton",
            background=SURFACE, foreground=TEXT, font=(FONT, 9),
            bordercolor=SURFACE, lightcolor=SURFACE, darkcolor=SURFACE,
            focuscolor=SURFACE, padding=(14, 5),
        )
        style.map(
            "Minimal.TButton",
            background=[("active", BORDER)],
            bordercolor=[("active", BORDER)],
            lightcolor=[("active", BORDER)],
            darkcolor=[("active", BORDER)],
        )

        style.configure(
            "Minimal.TCombobox",
            fieldbackground=BG, background=SURFACE, foreground=TEXT,
            bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER,
            arrowcolor=MUTED, padding=4,
        )
        style.map(
            "Minimal.TCombobox",
            fieldbackground=[("readonly", BG)],
            selectbackground=[("readonly", BG)],
            selectforeground=[("readonly", TEXT)],
        )
        self.root.option_add("*TCombobox*Listbox.background", BG)
        self.root.option_add("*TCombobox*Listbox.foreground", TEXT)
        self.root.option_add("*TCombobox*Listbox.selectBackground", SURFACE)
        self.root.option_add("*TCombobox*Listbox.selectForeground", TEXT)
        self.root.option_add("*TCombobox*Listbox.font", (FONT, 9))

        style.configure(
            "Minimal.Vertical.TScrollbar",
            troughcolor=BG, background=BORDER, bordercolor=BG,
            lightcolor=BORDER, darkcolor=BORDER, arrowcolor=BORDER,
        )
        style.map(
            "Minimal.Vertical.TScrollbar",
            background=[("active", "#d2d2d7")],
            arrowcolor=[("active", "#d2d2d7")],
        )

    def section(self, parent, title):
        tk.Frame(parent, bg=BORDER, height=1).pack(fill="x", pady=(14, 0))
        tk.Label(
            parent, text=title, font=(FONT, 10, "bold"), fg=TEXT, bg=BG
        ).pack(anchor="w", pady=(12, 8))

    def build_ui(self):
        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True, padx=28, pady=22)

        # Header
        header = tk.Frame(body, bg=BG)
        header.pack(fill="x")
        tk.Label(
            header, text="SentinelX", font=(FONT, 18, "bold"), fg=TEXT, bg=BG
        ).pack(side="left")
        tk.Label(
            header, text="SOC Dashboard", font=(FONT, 10), fg=MUTED, bg=BG
        ).pack(side="left", padx=(10, 0), pady=(7, 0))
        self.status_label = tk.Label(
            header, text="● -", font=(FONT, 11, "bold"), fg=MUTED, bg=BG
        )
        self.status_label.pack(side="right")

        # Statistics
        grid = tk.Frame(body, bg=BG)
        grid.pack(fill="x", pady=(20, 4))
        for index, (label, key) in enumerate(STATS):
            row, col = divmod(index, 4)
            grid.columnconfigure(col, weight=1, uniform="stat")
            var = tk.StringVar(value="0")
            self.stat_vars[key] = var
            cell = tk.Frame(grid, bg=BG)
            cell.grid(row=row, column=col, sticky="w", pady=(0, 12))
            tk.Label(
                cell, textvariable=var, font=(FONT, 20), fg=TEXT, bg=BG
            ).pack(anchor="w")
            tk.Label(
                cell, text=label, font=(FONT, 9), fg=MUTED, bg=BG
            ).pack(anchor="w")

        # Chart
        self.chart = tk.Canvas(body, height=90, bg=BG, highlightthickness=0)
        self.chart.pack(fill="x")
        self.chart.bind("<Configure>", lambda event: self.draw_chart())

        # Alerts
        self.section(body, "Alerts")
        self.alerts_frame = tk.Frame(body, bg=BG)
        self.alerts_frame.pack(fill="x")

        # Log events + filter
        self.section(body, "Log")

        filter_row = tk.Frame(body, bg=BG)
        filter_row.pack(fill="x", pady=(0, 8))

        tk.Label(
            filter_row, text="Level", font=(FONT, 9), fg=MUTED, bg=BG
        ).pack(side="left")
        self.level_var = tk.StringVar(value="ALL")
        level_box = ttk.Combobox(
            filter_row,
            textvariable=self.level_var,
            values=["ALL", "INFO", "WARNING", "ERROR"],
            width=9,
            state="readonly",
            style="Minimal.TCombobox",
            font=(FONT, 9),
        )
        level_box.pack(side="left", padx=(6, 16))
        level_box.bind("<<ComboboxSelected>>", lambda event: self.apply_filter())

        tk.Label(
            filter_row, text="Keyword", font=(FONT, 9), fg=MUTED, bg=BG
        ).pack(side="left")
        self.keyword_var = tk.StringVar()
        tk.Entry(
            filter_row,
            textvariable=self.keyword_var,
            font=(FONT, 10), fg=TEXT, bg=BG, insertbackground=TEXT,
            relief="flat", highlightthickness=1,
            highlightbackground=BORDER, highlightcolor=MUTED,
        ).pack(side="left", fill="x", expand=True, padx=(6, 12), ipady=4)

        ttk.Button(
            filter_row, text="Refresh", style="Minimal.TButton", command=self.refresh
        ).pack(side="left")

        self.match_label = tk.Label(
            body, text="0 events", font=(FONT, 9), fg=MUTED, bg=BG
        )
        self.match_label.pack(side="bottom", anchor="w", pady=(8, 0))

        list_frame = tk.Frame(
            body, bg=BG, highlightthickness=1, highlightbackground=BORDER
        )
        list_frame.pack(fill="both", expand=True)

        scrollbar = ttk.Scrollbar(
            list_frame, orient="vertical", style="Minimal.Vertical.TScrollbar"
        )
        scrollbar.pack(side="right", fill="y")

        self.event_list = tk.Listbox(
            list_frame,
            font=(MONO, 10), fg=TEXT, bg=BG,
            bd=0, relief="flat", highlightthickness=0,
            selectbackground=SURFACE, selectforeground=TEXT,
            activestyle="none",
            yscrollcommand=scrollbar.set,
            height=8,
        )
        self.event_list.pack(side="left", fill="both", expand=True, padx=(10, 0), pady=6)
        scrollbar.config(command=self.event_list.yview)

        # Filter as you type
        self.keyword_var.trace_add("write", lambda *args: self.apply_filter())

    def refresh(self):
        try:
            self.logs = read_logs()
        except FileNotFoundError:
            messagebox.showerror("SentinelX", "Log file not found: data/sample_logs.txt")
            return

        results = analyze_logs(self.logs)
        alerts = detect_threats(results, logs=self.logs)

        status = get_status(alerts)
        self.status_label.config(
            text="● " + status.title(),
            fg=STATUS_COLORS[status],
        )

        for key, var in self.stat_vars.items():
            var.set(str(results[key]))

        self.draw_chart(results)
        self.show_alerts(alerts)
        self.apply_filter()

    def draw_chart(self, results=None):
        if results is not None:
            self.results = results
        if self.results is None:
            return

        width = self.chart.winfo_width()
        if width <= 1:  # not laid out yet; <Configure> will redraw
            return

        self.chart.delete("all")

        max_value = max(1, *(self.results[key] for _, key, _ in CHART_BARS))
        label_w, value_w, row_h, thickness = 80, 48, 30, 6
        x0, x1 = label_w, width - value_w

        for index, (label, key, color) in enumerate(CHART_BARS):
            value = self.results[key]
            cy = index * row_h + row_h / 2
            top, bottom = cy - thickness / 2, cy + thickness / 2

            self.chart.create_text(
                0, cy, text=label, anchor="w", font=(FONT, 9), fill=MUTED
            )
            self.chart.create_rectangle(x0, top, x1, bottom, fill=BORDER, outline="")
            if value:
                fill_x = x0 + (x1 - x0) * value / max_value
                self.chart.create_rectangle(x0, top, fill_x, bottom, fill=color, outline="")
            self.chart.create_text(
                width, cy, text=str(value), anchor="e",
                font=(FONT, 10, "bold"), fill=TEXT
            )

    def show_alerts(self, alerts):
        for child in self.alerts_frame.winfo_children():
            child.destroy()

        if not alerts:
            tk.Label(
                self.alerts_frame, text="No suspicious activity detected.",
                font=(FONT, 10), fg=MUTED, bg=BG
            ).pack(anchor="w")
            return

        for alert in alerts[:MAX_ALERTS]:
            row = tk.Frame(self.alerts_frame, bg=BG)
            row.pack(fill="x", pady=2)
            tk.Label(
                row, text="● " + alert["severity"].title(), width=10, anchor="w",
                font=(FONT, 9, "bold"),
                fg=SEVERITY_COLORS.get(alert["severity"], MUTED), bg=BG
            ).pack(side="left")
            tk.Label(
                row, text=alert["message"], anchor="w", justify="left",
                wraplength=620, font=(FONT, 10), fg=TEXT, bg=BG
            ).pack(side="left", fill="x", expand=True)

        extra = len(alerts) - MAX_ALERTS
        if extra > 0:
            tk.Label(
                self.alerts_frame, text="+" + str(extra) + " more",
                font=(FONT, 9), fg=MUTED, bg=BG
            ).pack(anchor="w", pady=(4, 0))

    def apply_filter(self):
        level = self.level_var.get()
        level = None if level == "ALL" else level
        keyword = self.keyword_var.get().strip() or None

        filtered = filter_logs(self.logs, level, keyword)

        self.event_list.delete(0, "end")
        for entry in filtered:
            self.event_list.insert("end", entry)

        count = len(filtered)
        self.match_label.config(text=str(count) + (" event" if count == 1 else " events"))


def main():
    root = tk.Tk()
    SentinelXDashboard(root)
    root.mainloop()


if __name__ == "__main__":
    main()