import tkinter as tk
from tkinter import messagebox, ttk

from sentinelx.analysis import analyze_logs, filter_logs, read_logs
from sentinelx.detection import detect_threats, get_status

# Modern SOC Dark Palette
BG = "#0B0F17"
SURFACE = "#131A29"
SURFACE_ALT = "#1A2336"
TERMINAL_BG = "#0E1420"
BORDER = "#232F46"
BORDER_LIGHT = "#314160"

TEXT = "#F1F5F9"
TEXT_SECONDARY = "#94A3B8"
MUTED = "#64748B"

ACCENT = "#3B82F6"
ACCENT_HOVER = "#2563EB"

FONT = "Segoe UI"
MONO = "Consolas"

STATUS_STYLES = {
    "CRITICAL": {"fg": "#F87171", "bg": "#2B141A", "dot": "#EF4444"},
    "WARNING": {"fg": "#FBBF24", "bg": "#2B2112", "dot": "#F59E0B"},
    "NORMAL": {"fg": "#34D399", "bg": "#112922", "dot": "#10B981"},
}

SEVERITY_STYLES = {
    "HIGH": {"fg": "#F87171", "bg": "#26141B", "stripe": "#EF4444"},
    "MEDIUM": {"fg": "#FBBF24", "bg": "#261E14", "stripe": "#F59E0B"},
}

PRIMARY_KPIS = [
    ("TOTAL EVENTS", "total", "#3B82F6", "All ingested log lines"),
    ("CRITICAL ERRORS", "error", "#EF4444", "System & runtime failures"),
    ("FAILED LOGINS", "failed_logins", "#F59E0B", "Rejected auth attempts"),
    ("UNAUTHORIZED", "unauthorized", "#A855F7", "Blocked access requests"),
]

SECONDARY_METRICS = [
    ("Info", "info", "#38BDF8"),
    ("Warning", "warning", "#F59E0B"),
    ("Successful Logins", "successful_logins", "#10B981"),
    ("Logouts", "logouts", "#94A3B8"),
]

CHART_BARS = [
    ("INFO", "info", "#38BDF8"),
    ("WARNING", "warning", "#F59E0B"),
    ("ERROR", "error", "#EF4444"),
]

LEVEL_FILTERS = ["ALL", "INFO", "WARNING", "ERROR"]
MAX_ALERTS = 4
AUTO_REFRESH_MS = 5000


class SentinelXDashboard:
    def __init__(self, root):
        self.root = root
        self.root.title("SentinelX — SOC Command Center")
        self.root.geometry("1040x780")
        self.root.minsize(820, 640)
        self.root.configure(bg=BG)

        self.logs = []
        self.results = None
        self.stat_vars = {}
        self.level_buttons = {}
        self.current_level = "ALL"
        self.auto_refresh = False
        self._auto_job = None
        self._filter_job = None
        self._toast_job = None

        self.setup_styles()
        self.build_ui()
        self.refresh()

    def setup_styles(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")

        style.configure(
            "Modern.Vertical.TScrollbar",
            troughcolor=TERMINAL_BG,
            background=BORDER,
            bordercolor=TERMINAL_BG,
            lightcolor=BORDER,
            darkcolor=BORDER,
            arrowcolor=TEXT_SECONDARY,
            width=10,
        )
        style.map(
            "Modern.Vertical.TScrollbar",
            background=[("active", BORDER_LIGHT)],
        )

        style.configure(
            "Modern.Horizontal.TScrollbar",
            troughcolor=TERMINAL_BG,
            background=BORDER,
            bordercolor=TERMINAL_BG,
            lightcolor=BORDER,
            darkcolor=BORDER,
            arrowcolor=TEXT_SECONDARY,
            width=10,
        )
        style.map(
            "Modern.Horizontal.TScrollbar",
            background=[("active", BORDER_LIGHT)],
        )

    def create_card(self, parent, **pack_kwargs):
        card = tk.Frame(
            parent,
            bg=SURFACE,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        if pack_kwargs:
            card.pack(**pack_kwargs)
        return card

    def build_ui(self):
        container = tk.Frame(self.root, bg=BG)
        container.pack(fill="both", expand=True, padx=22, pady=18)

        # ── Top Navigation Bar ──────────────────────────────────────────
        topbar = tk.Frame(container, bg=BG)
        topbar.pack(fill="x", pady=(0, 16))

        # Brand Logo Badge
        logo = tk.Canvas(
            topbar, width=36, height=36, bg=BG, highlightthickness=0
        )
        logo.pack(side="left")
        self._draw_round_rect(logo, 1, 1, 35, 35, r=9, fill=ACCENT, outline="")
        logo.create_text(
            18, 18, text="SX", font=(FONT, 12, "bold"), fill="#FFFFFF"
        )

        title_box = tk.Frame(topbar, bg=BG)
        title_box.pack(side="left", padx=(12, 0))
        tk.Label(
            title_box,
            text="SentinelX",
            font=(FONT, 16, "bold"),
            fg=TEXT,
            bg=BG,
        ).pack(anchor="w")
        tk.Label(
            title_box,
            text="SECURITY OPERATIONS & THREAT TELEMETRY",
            font=(FONT, 8, "bold"),
            fg=MUTED,
            bg=BG,
        ).pack(anchor="w")

        # Right Controls
        controls = tk.Frame(topbar, bg=BG)
        controls.pack(side="right")

        # Status Pill
        self.status_pill = tk.Frame(
            controls,
            bg=SURFACE,
            highlightbackground=BORDER,
            highlightthickness=1,
            padx=12,
            pady=5,
        )
        self.status_pill.pack(side="left", padx=(0, 10))
        self.status_dot = tk.Label(
            self.status_pill, text="●", font=(FONT, 9), fg=MUTED, bg=SURFACE
        )
        self.status_dot.pack(side="left", padx=(0, 6))
        self.status_text = tk.Label(
            self.status_pill,
            text="INITIALIZING",
            font=(FONT, 9, "bold"),
            fg=TEXT_SECONDARY,
            bg=SURFACE,
        )
        self.status_text.pack(side="left")

        # Auto-Refresh Toggle
        self.auto_btn = tk.Button(
            controls,
            text="Live: OFF",
            font=(FONT, 9, "bold"),
            fg=TEXT_SECONDARY,
            bg=SURFACE,
            activebackground=SURFACE_ALT,
            activeforeground=TEXT,
            relief="flat",
            bd=0,
            highlightbackground=BORDER,
            highlightthickness=1,
            padx=12,
            pady=5,
            cursor="hand2",
            command=self.toggle_auto_refresh,
        )
        self.auto_btn.pack(side="left", padx=(0, 8))

        # Primary Refresh Button
        self.refresh_btn = tk.Button(
            controls,
            text="↻  Refresh",
            font=(FONT, 9, "bold"),
            fg="#FFFFFF",
            bg=ACCENT,
            activebackground=ACCENT_HOVER,
            activeforeground="#FFFFFF",
            relief="flat",
            bd=0,
            padx=14,
            pady=6,
            cursor="hand2",
            command=self.refresh,
        )
        self.refresh_btn.pack(side="left")

        # ── Row 1: Primary KPI Cards ────────────────────────────────────
        kpi_row = tk.Frame(container, bg=BG)
        kpi_row.pack(fill="x", pady=(0, 14))

        for idx, (label, key, accent, subtitle) in enumerate(PRIMARY_KPIS):
            kpi_row.columnconfigure(idx, weight=1, uniform="kpi")
            pad_r = 0 if idx == len(PRIMARY_KPIS) - 1 else 12

            card = tk.Frame(
                kpi_row,
                bg=SURFACE,
                highlightbackground=BORDER,
                highlightthickness=1,
            )
            card.grid(row=0, column=idx, sticky="nsew", padx=(0, pad_r))

            # Top accent bar
            tk.Frame(card, bg=accent, height=3).pack(fill="x")

            inner = tk.Frame(card, bg=SURFACE, padx=16, pady=12)
            inner.pack(fill="both", expand=True)

            tk.Label(
                inner,
                text=label,
                font=(FONT, 8, "bold"),
                fg=TEXT_SECONDARY,
                bg=SURFACE,
            ).pack(anchor="w")

            var = tk.StringVar(value="0")
            self.stat_vars[key] = var
            tk.Label(
                inner,
                textvariable=var,
                font=(FONT, 22, "bold"),
                fg=TEXT,
                bg=SURFACE,
            ).pack(anchor="w", pady=(2, 2))

            tk.Label(
                inner,
                text=subtitle,
                font=(FONT, 8),
                fg=MUTED,
                bg=SURFACE,
            ).pack(anchor="w")

        # ── Row 2: Bento Analytics & Threat Alerts ──────────────────────
        middle = tk.Frame(container, bg=BG)
        middle.pack(fill="x", pady=(0, 14))
        middle.columnconfigure(0, weight=5, uniform="mid")
        middle.columnconfigure(1, weight=6, uniform="mid")

        # Left Card: Telemetry Breakdown
        chart_card = tk.Frame(
            middle,
            bg=SURFACE,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        chart_card.grid(row=0, column=0, sticky="nsew", padx=(0, 12))

        chart_head = tk.Frame(chart_card, bg=SURFACE, padx=16, pady=12)
        chart_head.pack(fill="x")
        tk.Label(
            chart_head,
            text="Severity & Auth Telemetry",
            font=(FONT, 10, "bold"),
            fg=TEXT,
            bg=SURFACE,
        ).pack(side="left")
        tk.Label(
            chart_head,
            text="DISTRIBUTION",
            font=(FONT, 8, "bold"),
            fg=MUTED,
            bg=SURFACE,
        ).pack(side="right")

        self.chart = tk.Canvas(
            chart_card, height=118, bg=SURFACE, highlightthickness=0
        )
        self.chart.pack(fill="x", padx=16, pady=(0, 8))
        self.chart.bind("<Configure>", lambda _e: self.draw_chart())

        # Secondary compact stats footer inside chart card
        sec_bar = tk.Frame(chart_card, bg=SURFACE_ALT, padx=14, pady=8)
        sec_bar.pack(fill="x", side="bottom")
        for idx, (label, key, dot_color) in enumerate(SECONDARY_METRICS):
            sec_bar.columnconfigure(idx, weight=1)
            item = tk.Frame(sec_bar, bg=SURFACE_ALT)
            item.grid(row=0, column=idx, sticky="w")

            var = tk.StringVar(value="0")
            self.stat_vars[key] = var

            top_line = tk.Frame(item, bg=SURFACE_ALT)
            top_line.pack(anchor="w")
            tk.Label(
                top_line, text="●", font=(FONT, 7), fg=dot_color, bg=SURFACE_ALT
            ).pack(side="left", padx=(0, 4))
            tk.Label(
                top_line,
                textvariable=var,
                font=(FONT, 10, "bold"),
                fg=TEXT,
                bg=SURFACE_ALT,
            ).pack(side="left")

            tk.Label(
                item,
                text=label,
                font=(FONT, 8),
                fg=TEXT_SECONDARY,
                bg=SURFACE_ALT,
            ).pack(anchor="w")

        # Right Card: Active Threat Alerts
        alert_card = tk.Frame(
            middle,
            bg=SURFACE,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        alert_card.grid(row=0, column=1, sticky="nsew")

        alert_head = tk.Frame(alert_card, bg=SURFACE, padx=16, pady=12)
        alert_head.pack(fill="x")
        tk.Label(
            alert_head,
            text="Threat Detection Alerts",
            font=(FONT, 10, "bold"),
            fg=TEXT,
            bg=SURFACE,
        ).pack(side="left")

        self.alert_count_badge = tk.Label(
            alert_head,
            text="0 ACTIVE",
            font=(FONT, 8, "bold"),
            fg=TEXT_SECONDARY,
            bg=SURFACE_ALT,
            padx=8,
            pady=2,
        )
        self.alert_count_badge.pack(side="right")

        self.alerts_frame = tk.Frame(alert_card, bg=SURFACE, padx=16)
        self.alerts_frame.pack(fill="both", expand=True, pady=(0, 12))

        # ── Row 3: Full-Width Log Explorer ──────────────────────────────
        log_card = self.create_card(container, fill="both", expand=True)

        toolbar = tk.Frame(log_card, bg=SURFACE, padx=16, pady=12)
        toolbar.pack(fill="x")

        tk.Label(
            toolbar,
            text="Event Stream",
            font=(FONT, 10, "bold"),
            fg=TEXT,
            bg=SURFACE,
        ).pack(side="left")

        self.match_badge = tk.Label(
            toolbar,
            text="0 events",
            font=(FONT, 8, "bold"),
            fg=ACCENT,
            bg=SURFACE_ALT,
            padx=8,
            pady=2,
        )
        self.match_badge.pack(side="left", padx=(10, 18))

        # Segmented Level Filter Pills
        pill_group = tk.Frame(
            toolbar,
            bg=TERMINAL_BG,
            highlightbackground=BORDER,
            highlightthickness=1,
            padx=2,
            pady=2,
        )
        pill_group.pack(side="left")

        for lvl in LEVEL_FILTERS:
            btn = tk.Button(
                pill_group,
                text=lvl,
                font=(FONT, 8, "bold"),
                relief="flat",
                bd=0,
                padx=10,
                pady=3,
                cursor="hand2",
                command=lambda l=lvl: self.set_level_filter(l),
            )
            btn.pack(side="left", padx=1)
            self.level_buttons[lvl] = btn
        self._update_filter_pills()

        # Search Box
        search_wrap = tk.Frame(
            toolbar,
            bg=TERMINAL_BG,
            highlightbackground=BORDER,
            highlightthickness=1,
            padx=8,
            pady=3,
        )
        search_wrap.pack(side="right", fill="x", expand=True, padx=(16, 0))

        tk.Label(
            search_wrap, text="⌕", font=(FONT, 10), fg=MUTED, bg=TERMINAL_BG
        ).pack(side="left", padx=(0, 6))

        self.keyword_var = tk.StringVar()
        self.search_entry = tk.Entry(
            search_wrap,
            textvariable=self.keyword_var,
            font=(FONT, 9),
            fg=TEXT,
            bg=TERMINAL_BG,
            insertbackground=TEXT,
            relief="flat",
            bd=0,
        )
        self.search_entry.pack(side="left", fill="x", expand=True)

        clear_btn = tk.Label(
            search_wrap,
            text="✕",
            font=(FONT, 8, "bold"),
            fg=MUTED,
            bg=TERMINAL_BG,
            cursor="hand2",
            padx=4,
        )
        clear_btn.pack(side="right")
        clear_btn.bind("<Button-1>", lambda _e: self.keyword_var.set(""))

        self.keyword_var.trace_add("write", lambda *_args: self._schedule_filter())

        # terminal Listbox Area
        term_wrap = tk.Frame(
            log_card,
            bg=TERMINAL_BG,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        term_wrap.pack(fill="both", expand=True, padx=16, pady=(0, 8))

        v_scroll = ttk.Scrollbar(
            term_wrap, orient="vertical", style="Modern.Vertical.TScrollbar"
        )
        v_scroll.pack(side="right", fill="y")

        h_scroll = ttk.Scrollbar(
            term_wrap, orient="horizontal", style="Modern.Horizontal.TScrollbar"
        )
        h_scroll.pack(side="bottom", fill="x")

        self.event_list = tk.Listbox(
            term_wrap,
            font=(MONO, 10),
            fg=TEXT,
            bg=TERMINAL_BG,
            bd=0,
            relief="flat",
            highlightthickness=0,
            selectbackground=SURFACE_ALT,
            selectforeground="#FFFFFF",
            activestyle="none",
            yscrollcommand=v_scroll.set,
            xscrollcommand=h_scroll.set,
            height=9,
        )
        self.event_list.pack(
            side="left", fill="both", expand=True, padx=(10, 0), pady=6
        )
        v_scroll.config(command=self.event_list.yview)
        h_scroll.config(command=self.event_list.xview)
        self.event_list.bind("<Double-Button-1>", self.copy_selected_log)

        # Footer Hint Bar
        footer = tk.Frame(log_card, bg=SURFACE, padx=16, pady=6)
        footer.pack(fill="x")
        self.footer_hint = tk.Label(
            footer,
            text="Tip: Double-click any log line to copy it to your clipboard.",
            font=(FONT, 8),
            fg=MUTED,
            bg=SURFACE,
        )
        self.footer_hint.pack(side="left")

    # ── Helpers & Rendering ─────────────────────────────────────────────

    @staticmethod
    def _draw_round_rect(canvas, x1, y1, x2, y2, r=8, **kwargs):
        points = [
            x1 + r, y1,
            x2 - r, y1,
            x2, y1,
            x2, y1 + r,
            x2, y2 - r,
            x2, y2,
            x2 - r, y2,
            x1 + r, y2,
            x1, y2,
            x1, y2 - r,
            x1, y1 + r,
            x1, y1,
        ]
        return canvas.create_polygon(points, smooth=True, **kwargs)

    def _update_filter_pills(self):
        for lvl, btn in self.level_buttons.items():
            if lvl == self.current_level:
                btn.config(bg=ACCENT, fg="#FFFFFF")
            else:
                btn.config(bg=TERMINAL_BG, fg=TEXT_SECONDARY)

    def set_level_filter(self, level):
        self.current_level = level
        self._update_filter_pills()
        self.apply_filter()

    def _schedule_filter(self):
        if self._filter_job is not None:
            self.root.after_cancel(self._filter_job)
        self._filter_job = self.root.after(120, self.apply_filter)

    def toggle_auto_refresh(self):
        self.auto_refresh = not self.auto_refresh
        if self.auto_refresh:
            self.auto_btn.config(
                text="Live: ON",
                fg="#34D399",
                bg="#112922",
                highlightbackground="#10B981",
            )
            self._schedule_auto_refresh()
        else:
            self.auto_btn.config(
                text="Live: OFF",
                fg=TEXT_SECONDARY,
                bg=SURFACE,
                highlightbackground=BORDER,
            )
            if self._auto_job is not None:
                self.root.after_cancel(self._auto_job)
                self._auto_job = None

    def _schedule_auto_refresh(self):
        if self._auto_job is not None:
            self.root.after_cancel(self._auto_job)
        if self.auto_refresh:
            self._auto_job = self.root.after(AUTO_REFRESH_MS, self._auto_tick)

    def _auto_tick(self):
        self.refresh(silent=True)
        self._schedule_auto_refresh()

    def copy_selected_log(self, _event=None):
        sel = self.event_list.curselection()
        if not sel:
            return
        line = self.event_list.get(sel[0])
        self.root.clipboard_clear()
        self.root.clipboard_append(line)

        self.footer_hint.config(text="✓ Copied log event to clipboard.", fg="#34D399")
        if self._toast_job is not None:
            self.root.after_cancel(self._toast_job)
        self._toast_job = self.root.after(
            2200,
            lambda: self.footer_hint.config(
                text="Tip: Double-click any log line to copy it to your clipboard.",
                fg=MUTED,
            ),
        )

    def refresh(self, silent=False):
        try:
            self.logs = read_logs()
        except FileNotFoundError:
            if self.auto_refresh:
                self.toggle_auto_refresh()
            if not silent:
                messagebox.showerror(
                    "SentinelX", "Log file not found: data/sample_logs.txt"
                )
            return

        results = analyze_logs(self.logs)
        alerts = detect_threats(results, logs=self.logs)

        status = get_status(alerts)
        st = STATUS_STYLES.get(
            status, {"fg": TEXT_SECONDARY, "bg": SURFACE, "dot": MUTED}
        )
        self.status_pill.config(bg=st["bg"], highlightbackground=st["dot"])
        self.status_dot.config(fg=st["dot"], bg=st["bg"])
        self.status_text.config(
            text=f"SYSTEM {status.upper()}", fg=st["fg"], bg=st["bg"]
        )

        for key, var in self.stat_vars.items():
            var.set(str(results.get(key, 0)))

        self.draw_chart(results)
        self.show_alerts(alerts)
        self.apply_filter()

    def draw_chart(self, results=None):
        if results is not None:
            self.results = results
        if self.results is None:
            return

        width = self.chart.winfo_width()
        if width <= 1:
            return

        self.chart.delete("all")

        total = max(1, sum(self.results.get(k, 0) for _, k, _ in CHART_BARS))
        max_val = max(1, *(self.results.get(k, 0) for _, k, _ in CHART_BARS))

        # Top Stacked Proportion Strip
        seg_x = 0
        for _, key, color in CHART_BARS:
            val = self.results.get(key, 0)
            if val > 0:
                seg_w = max(4, int(width * (val / total)))
                self.chart.create_rectangle(
                    seg_x, 2, min(width, seg_x + seg_w - 2), 9,
                    fill=color, outline=""
                )
                seg_x += seg_w
        if seg_x == 0:
            self.chart.create_rectangle(0, 2, width, 9, fill=SURFACE_ALT, outline="")

        # Individual Horizontal Progress Bars
        label_w = 72
        pct_w = 78
        x0 = label_w
        x1 = max(x0 + 40, width - pct_w)
        start_y = 22
        row_h = 31
        bar_h = 8

        for idx, (label, key, color) in enumerate(CHART_BARS):
            val = self.results.get(key, 0)
            pct = (val / total * 100) if sum(
                self.results.get(k, 0) for _, k, _ in CHART_BARS
            ) > 0 else 0

            cy = start_y + idx * row_h + row_h / 2
            top = cy - bar_h / 2
            bottom = cy + bar_h / 2

            self.chart.create_text(
                0, cy, text=label, anchor="w", font=(FONT, 8, "bold"), fill=TEXT_SECONDARY
            )
            self._draw_round_rect(
                self.chart, x0, top, x1, bottom, r=4, fill=TERMINAL_BG, outline=""
            )
            if val > 0:
                fill_x = max(x0 + 8, x0 + (x1 - x0) * (val / max_val))
                self._draw_round_rect(
                    self.chart, x0, top, fill_x, bottom, r=4, fill=color, outline=""
                )

            self.chart.create_text(
                width,
                cy,
                text=f"{val}  ({pct:.0f}%)",
                anchor="e",
                font=(FONT, 9, "bold"),
                fill=TEXT,
            )

    def show_alerts(self, alerts):
        for child in self.alerts_frame.winfo_children():
            child.destroy()

        count = len(alerts)
        if count > 0:
            self.alert_count_badge.config(
                text=f"{count} ACTIVE", fg="#F87171", bg="#2B141A"
            )
        else:
            self.alert_count_badge.config(
                text="0 ACTIVE", fg="#34D399", bg="#112922"
            )

        if not alerts:
            empty = tk.Frame(
                self.alerts_frame,
                bg="#10231E",
                highlightbackground="#1B3B32",
                highlightthickness=1,
                padx=14,
                pady=14,
            )
            empty.pack(fill="x", pady=(4, 0))
            tk.Label(
                empty,
                text="✓  All Systems Nominal",
                font=(FONT, 10, "bold"),
                fg="#34D399",
                bg="#10231E",
            ).pack(anchor="w")
            tk.Label(
                empty,
                text="No anomalous spikes, brute-force patterns, or unauthorized bursts detected.",
                font=(FONT, 8),
                fg=TEXT_SECONDARY,
                bg="#10231E",
            ).pack(anchor="w", pady=(2, 0))
            return

        for alert in alerts[:MAX_ALERTS]:
            sev = alert.get("severity", "MEDIUM").upper()
            st = SEVERITY_STYLES.get(
                sev, {"fg": TEXT_SECONDARY, "bg": SURFACE_ALT, "stripe": MUTED}
            )

            item = tk.Frame(self.alerts_frame, bg=st["bg"])
            item.pack(fill="x", pady=(0, 6))

            # Left severity stripe
            tk.Frame(item, bg=st["stripe"], width=4).pack(side="left", fill="y")

            body = tk.Frame(item, bg=st["bg"], padx=10, pady=6)
            body.pack(side="left", fill="both", expand=True)

            tk.Label(
                body,
                text=sev,
                font=(FONT, 8, "bold"),
                fg=st["fg"],
                bg=st["bg"],
                width=8,
                anchor="w",
            ).pack(side="left")

            msg_lbl = tk.Label(
                body,
                text=alert.get("message", ""),
                anchor="w",
                justify="left",
                font=(FONT, 9),
                fg=TEXT,
                bg=st["bg"],
            )
            msg_lbl.pack(side="left", fill="x", expand=True)
            msg_lbl.bind(
                "<Configure>",
                lambda e, lbl=msg_lbl: (
                    lbl.configure(wraplength=max(120, e.width - 10))
                    if abs(int(lbl.cget("wraplength") or 0) - max(120, e.width - 10)) > 4
                    else None
                ),
            )

        extra = count - MAX_ALERTS
        if extra > 0:
            tk.Label(
                self.alerts_frame,
                text=f"+ {extra} additional alert{'s' if extra > 1 else ''} suppressed",
                font=(FONT, 8, "bold"),
                fg=MUTED,
                bg=SURFACE,
            ).pack(anchor="w", pady=(2, 0))

    def apply_filter(self):
        level = None if self.current_level == "ALL" else self.current_level
        keyword = self.keyword_var.get().strip() or None

        filtered = filter_logs(self.logs, level, keyword)

        self.event_list.delete(0, "end")
        if filtered:
            self.event_list.insert("end", *filtered)
            for idx, entry in enumerate(filtered):
                upper = entry.upper()
                if "ERROR" in upper:
                    self.event_list.itemconfig(idx, fg="#FCA5A5")
                elif "WARNING" in upper:
                    self.event_list.itemconfig(idx, fg="#FCD34D")
                elif "INFO" in upper:
                    self.event_list.itemconfig(idx, fg="#CBD5E1")

        count = len(filtered)
        self.match_badge.config(
            text=f"{count} event{'s' if count != 1 else ''}"
        )


def main():
    root = tk.Tk()
    SentinelXDashboard(root)
    root.mainloop()


if __name__ == "__main__":
    main()