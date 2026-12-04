"""PySide6 desktop dashboard for AI-Based Cybersecurity Threat Detector."""

from __future__ import annotations

import csv
import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QFont, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from threat_detector import __app_name__, __version__
from threat_detector.charts import (
    ConfusionMatrixWidget,
    HorizontalBarChart,
    MetricComparisonChart,
    ThreatTimelineChart,
)
from threat_detector.detector import score_records
from threat_detector.features import ENGINEERED_FEATURES
from threat_detector.live_monitor import LiveActivitySampler
from threat_detector.models import MODEL_ORDER, TrainedBundle, train_and_evaluate_all
from threat_detector.preprocessing import (
    PreprocessingReport,
    clean_and_prepare,
    load_records_from_file,
)
from threat_detector.sample_data import ensure_sample_datasets, generate_records, write_csv
from threat_detector.storage import ThreatStore
from threat_detector.windows_collector import WindowsTelemetryCollector


def build_stylesheet(dark: bool = False) -> str:
    if dark:
        p = {
            "bg": "#121316",
            "surface": "#191b1f",
            "surface_alt": "#1f2227",
            "sidebar": "#15161a",
            "border": "#282b33",
            "border_strong": "#373c47",
            "text": "#eceef2",
            "text2": "#cbd0d9",
            "muted": "#8b92a1",
            "accent": "#3b82f6",
            "accent_hover": "#2563eb",
            "row_hover": "#22252c",
            "toggle_bg": "#142a22",
            "toggle_bd": "#1f4d3b",
            "toggle_fg": "#34d399",
            "danger_bg": "#2b1618",
            "danger_bd": "#5c2529",
            "danger_fg": "#f87171",
        }
    else:
        p = {
            "bg": "#f4f5f7",
            "surface": "#ffffff",
            "surface_alt": "#f9fafb",
            "sidebar": "#eceef2",
            "border": "#dfe2e8",
            "border_strong": "#c8cdd6",
            "text": "#111827",
            "text2": "#374151",
            "muted": "#6b7280",
            "accent": "#1d4ed8",
            "accent_hover": "#1e40af",
            "row_hover": "#eef2ff",
            "toggle_bg": "#ecfdf5",
            "toggle_bd": "#a7f3d0",
            "toggle_fg": "#15803d",
            "danger_bg": "#fef2f2",
            "danger_bd": "#fecaca",
            "danger_fg": "#b91c1c",
        }

    return f"""
QMainWindow, QWidget {{
    background-color: {p['bg']};
    color: {p['text']};
    font-family: "Segoe UI", -apple-system, "Arial", sans-serif;
    font-size: 13px;
}}
QFrame#Sidebar {{
    background-color: {p['sidebar']};
    border-right: 1px solid {p['border']};
}}
QFrame#Card, QFrame#MetricStrip {{
    background-color: {p['surface']};
    border: 1px solid {p['border']};
    border-radius: 6px;
}}
QFrame#MetricDivider {{
    background-color: {p['border']};
    max-width: 1px;
    min-width: 1px;
}}
QLabel#PageTitle {{
    font-size: 18px;
    font-weight: 600;
    color: {p['text']};
}}
QLabel#CardTitle {{
    font-size: 13px;
    font-weight: 600;
    color: {p['text']};
}}
QLabel#MutedText {{
    font-size: 11.5px;
    color: {p['muted']};
}}
QLabel#SummaryText {{
    font-size: 12.5px;
    color: {p['text2']};
}}
QLabel#KpiLabel {{
    font-size: 11px;
    color: {p['muted']};
    font-weight: 500;
}}
QLabel#KpiValue {{
    font-size: 18px;
    font-weight: 600;
    color: {p['text']};
}}
QListWidget#NavList {{
    background-color: transparent;
    border: none;
    outline: none;
}}
QListWidget#NavList::item {{
    padding: 8px 11px;
    margin: 1px 4px;
    border-radius: 6px;
    color: {p['text2']};
    font-weight: 500;
    border: 1px solid transparent;
}}
QListWidget#NavList::item:selected {{
    background-color: {p['surface']};
    color: {p['accent']};
    border: 1px solid {p['border']};
    font-weight: 600;
}}
QListWidget#NavList::item:hover:!selected {{
    background-color: {p['row_hover']};
    color: {p['text']};
}}
QPushButton {{
    background-color: {p['surface']};
    border: 1px solid {p['border_strong']};
    border-radius: 5px;
    padding: 6px 12px;
    color: {p['text']};
    font-weight: 500;
}}
QPushButton:hover {{
    background-color: {p['surface_alt']};
}}
QPushButton:disabled {{
    color: {p['muted']};
    background-color: {p['bg']};
}}
QPushButton#PrimaryBtn {{
    background-color: {p['accent']};
    border: 1px solid {p['accent']};
    color: #ffffff;
    font-weight: 500;
}}
QPushButton#PrimaryBtn:hover {{
    background-color: {p['accent_hover']};
}}
QPushButton#ToggleOnBtn {{
    background-color: {p['toggle_bg']};
    border: 1px solid {p['toggle_bd']};
    color: {p['toggle_fg']};
    font-weight: 600;
}}
QPushButton#DangerBtn {{
    background-color: {p['danger_bg']};
    border: 1px solid {p['danger_bd']};
    color: {p['danger_fg']};
}}
QPushButton#DangerBtn:hover {{
    background-color: #dc2626;
    border-color: #dc2626;
    color: #ffffff;
}}
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QTextEdit {{
    background-color: {p['surface']};
    border: 1px solid {p['border_strong']};
    border-radius: 5px;
    padding: 5px 8px;
    color: {p['text']};
}}
QTableWidget {{
    background-color: {p['surface']};
    alternate-background-color: {p['surface_alt']};
    gridline-color: {p['border']};
    border: 1px solid {p['border']};
    border-radius: 5px;
    selection-background-color: {p['row_hover']};
    selection-color: {p['text']};
}}
QHeaderView::section {{
    background-color: {p['surface_alt']};
    color: {p['muted']};
    padding: 6px 8px;
    border: none;
    border-bottom: 1px solid {p['border']};
    border-right: 1px solid {p['border']};
    font-weight: 600;
    font-size: 11.5px;
}}
QScrollBar:vertical {{
    background: {p['bg']};
    width: 10px;
}}
QScrollBar::handle:vertical {{
    background: {p['border_strong']};
    border-radius: 5px;
    min-height: 24px;
}}
QTabWidget::pane {{
    border: 1px solid {p['border']};
    background-color: {p['surface']};
    border-radius: 5px;
}}
QTabBar::tab {{
    background-color: transparent;
    color: {p['muted']};
    padding: 7px 14px;
    margin-right: 6px;
    border-bottom: 2px solid transparent;
    font-weight: 500;
}}
QTabBar::tab:selected {{
    color: {p['accent']};
    border-bottom: 2px solid {p['accent']};
    font-weight: 600;
}}
QStatusBar {{
    background-color: {p['sidebar']};
    color: {p['muted']};
    border-top: 1px solid {p['border']};
}}
"""


def build_app_icon() -> QIcon:
    pix = QPixmap(64, 64)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setBrush(QColor("#1d4ed8"))
    p.setPen(Qt.PenStyle.NoPen)
    p.drawRoundedRect(4, 4, 56, 56, 12, 12)

    shield = QPainterPath()
    shield.moveTo(32, 14)
    shield.lineTo(48, 20)
    shield.lineTo(48, 33)
    shield.quadTo(48, 44, 32, 50)
    shield.quadTo(16, 44, 16, 33)
    shield.lineTo(16, 20)
    shield.closeSubpath()
    p.setPen(QPen(QColor("#ffffff"), 3.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawPath(shield)
    p.end()
    return QIcon(pix)


class _TaskSignal(QObject):
    done = Signal(object)
    failed = Signal(str)


def _severity_color(level: str, dark: bool = False) -> QColor:
    if dark:
        return {
            "Critical": QColor("#f87171"),
            "High": QColor("#fb923c"),
            "Medium": QColor("#fbbf24"),
            "Low": QColor("#34d399"),
        }.get(level, QColor("#8b92a1"))
    return {
        "Critical": QColor("#b91c1c"),
        "High": QColor("#c2410c"),
        "Medium": QColor("#b45309"),
        "Low": QColor("#15803d"),
    }.get(level, QColor("#6b7280"))


def _format_local_time(ts_text: str, include_date: bool = False) -> str:
    if not ts_text:
        return "-"
    try:
        dt = datetime.fromisoformat(str(ts_text).replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone()
        return dt.strftime("%Y-%m-%d %H:%M:%S" if include_date else "%H:%M:%S")
    except ValueError:
        return str(ts_text)[:19]


class AlertToastPopup(QFrame):
    """Non-blocking floating in-app toast pop-up for real-time alerts and USB/system events."""

    closed = Signal(object)
    inspect_clicked = Signal()

    def __init__(self, parent: QWidget, title: str, message: str, level: str = "High", dark: bool = False):
        super().__init__(parent)
        self.setFixedWidth(360)
        accent = {
            "Critical": "#dc2626",
            "High": "#ea580c",
            "Medium": "#d97706",
            "Low": "#16a34a",
        }.get(level, "#1d4ed8")
        bg = "#191b1f" if dark else "#ffffff"
        bd = "#373c47" if dark else "#c8cdd6"
        fg_title = "#eceef2" if dark else "#111827"
        fg_msg = "#cbd0d9" if dark else "#374151"
        fg_muted = "#8b92a1" if dark else "#6b7280"

        self.setStyleSheet(
            f"QFrame {{ background-color: {bg}; border: 1px solid {bd}; border-left: 4px solid {accent}; border-radius: 6px; }}"
        )

        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.setSpacing(5)

        top = QHBoxLayout()
        t_lbl = QLabel(title)
        t_lbl.setWordWrap(True)
        t_lbl.setStyleSheet(f"font-weight: 600; font-size: 12.5px; color: {fg_title}; background: transparent; border: none;")
        top.addWidget(t_lbl, 1)

        btn_close = QPushButton("×")
        btn_close.setFixedSize(22, 22)
        btn_close.setStyleSheet(f"background: transparent; border: none; color: {fg_muted}; font-size: 15px; font-weight: 600;")
        btn_close.clicked.connect(self.dismiss)
        top.addWidget(btn_close)
        lay.addLayout(top)

        m_lbl = QLabel(message)
        m_lbl.setWordWrap(True)
        m_lbl.setStyleSheet(f"font-size: 12px; color: {fg_msg}; background: transparent; border: none;")
        lay.addWidget(m_lbl)

        foot = QHBoxLayout()
        foot.addStretch()
        btn_inspect = QPushButton("Open Alerts →")
        btn_inspect.setStyleSheet("padding: 4px 10px; font-size: 11.5px;")
        btn_inspect.clicked.connect(self._on_inspect)
        foot.addWidget(btn_inspect)
        lay.addLayout(foot)

        self.adjustSize()
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.dismiss)
        self._timer.start(7500)

    def _on_inspect(self) -> None:
        self.inspect_clicked.emit()
        self.dismiss()

    def dismiss(self) -> None:
        if self._timer.isActive():
            self._timer.stop()
        self.hide()
        self.closed.emit(self)
        self.deleteLater()


class ThreatDetectorWindow(QMainWindow):
    """Main desktop application window implementing all 7 architecture stages."""

    def __init__(self, data_dir: Path, start_live: bool = True):
        super().__init__()
        self.data_dir = Path(data_dir)
        self.samples_dir = self.data_dir / "sample_datasets"
        self.sample_files = ensure_sample_datasets(self.samples_dir)
        self.model_path = self.data_dir / "trained_bundle.joblib"
        self.store = ThreatStore(self.data_dir / "threat_detector.db")
        self.sampler = LiveActivitySampler()
        self.win_collector = WindowsTelemetryCollector()
        self._win_poll_running = False

        self.cleaned_rows: list[dict[str, Any]] = []
        self.prep_report: PreprocessingReport | None = None
        self.bundle: TrainedBundle | None = None
        self.last_scan_results: list[dict[str, Any]] = []
        self.latest_live_snap: dict[str, Any] | None = None
        self.notifications_enabled = True
        self._dark_theme = False
        self._last_notified_alert_id = self.store.get_latest_alert_id()
        self._active_toasts: list[AlertToastPopup] = []
        self._active_signals: list[_TaskSignal] = []

        self.setWindowTitle(f"{__app_name__} v{__version__}")
        self.setWindowIcon(build_app_icon())
        self.resize(1300, 840)
        self.setStyleSheet(build_stylesheet(self._dark_theme))

        self._build_ui()
        self._setup_tray()
        self.live_timer = QTimer(self)
        self.live_timer.setInterval(3000)
        self.live_timer.timeout.connect(self._tick_live_monitor)

        self.win_timer = QTimer(self)
        self.win_timer.setInterval(15000)
        self.win_timer.timeout.connect(self._poll_windows_logs)

        self._bootstrap_state()
        if start_live:
            self._start_live_monitor()

    def _run_async(self, fn: Callable[[], Any], on_done: Callable[[Any], None], busy_msg: str) -> None:
        sig = _TaskSignal()
        self._active_signals.append(sig)
        self.statusBar().showMessage(busy_msg)

        def _cleanup():
            if sig in self._active_signals:
                self._active_signals.remove(sig)

        sig.done.connect(lambda res: (_cleanup(), on_done(res)))
        sig.failed.connect(lambda err: (_cleanup(), self._show_error(err)))

        def _worker():
            try:
                res = fn()
                sig.done.emit(res)
            except Exception as exc:
                sig.failed.emit(str(exc))

        threading.Thread(target=_worker, daemon=True).start()

    def _show_error(self, msg: str) -> None:
        self.statusBar().showMessage("Error: " + msg, 7000)
        QMessageBox.warning(self, "Operation Error", msg)

    def _build_ui(self) -> None:
        root = QWidget()
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(220)
        sb_layout = QVBoxLayout(sidebar)
        sb_layout.setContentsMargins(10, 16, 10, 14)
        sb_layout.setSpacing(10)

        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(6, 0, 6, 4)
        brand_row.setSpacing(9)
        icon_lbl = QLabel()
        icon_lbl.setPixmap(build_app_icon().pixmap(26, 26))
        brand_row.addWidget(icon_lbl)
        brand_txt = QVBoxLayout()
        brand_txt.setSpacing(0)
        brand = QLabel("Threat Detector")
        brand.setObjectName("CardTitle")
        sub = QLabel(f"Desktop · v{__version__}")
        sub.setObjectName("MutedText")
        brand_txt.addWidget(brand)
        brand_txt.addWidget(sub)
        brand_row.addLayout(brand_txt, 1)
        sb_layout.addLayout(brand_row)

        self.nav_list = QListWidget()
        self.nav_list.setObjectName("NavList")
        for title in [
            "Overview",
            "Datasets",
            "ML Models",
            "Log Scanner",
            "Live Monitor",
            "Alerts",
            "About",
        ]:
            self.nav_list.addItem(QListWidgetItem(title))
        self.nav_list.currentRowChanged.connect(self._on_nav_changed)
        sb_layout.addWidget(self.nav_list, 1)

        self.btn_theme_toggle = QPushButton("Theme: Light")
        self.btn_theme_toggle.clicked.connect(self._toggle_theme)
        sb_layout.addWidget(self.btn_theme_toggle)

        self.sidebar_model_lbl = QLabel("Loading model...")
        self.sidebar_model_lbl.setWordWrap(True)
        self.sidebar_model_lbl.setObjectName("MutedText")
        self.sidebar_model_lbl.setStyleSheet("padding: 8px;")
        sb_layout.addWidget(self.sidebar_model_lbl)

        root_layout.addWidget(sidebar)

        # Main page stack
        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_overview_page())
        self.stack.addWidget(self._build_data_page())
        self.stack.addWidget(self._build_models_page())
        self.stack.addWidget(self._build_scanner_page())
        self.stack.addWidget(self._build_live_page())
        self.stack.addWidget(self._build_alerts_page())
        self.stack.addWidget(self._build_about_page())
        root_layout.addWidget(self.stack, 1)

        self.setCentralWidget(root)
        self.nav_list.setCurrentRow(0)
        self.statusBar().showMessage(f"Portable data directory: {self.data_dir}")

    def _make_card(self, title: str | None = None) -> tuple[QFrame, QVBoxLayout]:
        card = QFrame()
        card.setObjectName("Card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(8)
        if title:
            lbl = QLabel(title)
            lbl.setObjectName("CardTitle")
            layout.addWidget(lbl)
        return card, layout

    def _make_metric_cell(self, title: str) -> tuple[QWidget, QLabel, QLabel]:
        cell = QWidget()
        lay = QVBoxLayout(cell)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.setSpacing(2)
        t_lbl = QLabel(title)
        t_lbl.setObjectName("KpiLabel")
        v_lbl = QLabel("0")
        v_lbl.setObjectName("KpiValue")
        s_lbl = QLabel("")
        s_lbl.setWordWrap(True)
        s_lbl.setObjectName("MutedText")
        lay.addWidget(t_lbl)
        lay.addWidget(v_lbl)
        lay.addWidget(s_lbl)
        return cell, v_lbl, s_lbl

    def _toggle_theme(self) -> None:
        self._dark_theme = not self._dark_theme
        self.btn_theme_toggle.setText("Theme: Dark" if self._dark_theme else "Theme: Light")
        self.setStyleSheet(build_stylesheet(self._dark_theme))
        for chart in (self.timeline_chart, self.metric_chart, self.cm_widget, self.fi_chart):
            chart.set_theme(self._dark_theme)
        self._refresh_all_views()
        if self.bundle:
            self._apply_trained_bundle(self.bundle, save_run=False)
        self._refresh_scan_table()

    # ---------------- Page 1: Overview ----------------
    def _build_overview_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(14)

        header = QHBoxLayout()
        title = QLabel("Overview")
        title.setObjectName("PageTitle")
        header.addWidget(title)
        header.addStretch()

        self.overview_live_btn = QPushButton("Live Protection: On")
        self.overview_live_btn.setObjectName("ToggleOnBtn")
        self.overview_live_btn.clicked.connect(self._toggle_live_monitor)
        header.addWidget(self.overview_live_btn)

        self.demo_combo = QComboBox()
        self.demo_combo.addItems(["Demo: Brute Force", "Demo: Port Scan", "Demo: DDoS Flood", "Demo: Scan Sample Logs"])
        header.addWidget(self.demo_combo)

        btn_run_demo = QPushButton("Run Demo")
        btn_run_demo.clicked.connect(self._run_overview_demo)
        header.addWidget(btn_run_demo)

        btn_export = QPushButton("Export JSON")
        btn_export.clicked.connect(self._export_summary_json)
        header.addWidget(btn_export)
        lay.addLayout(header)

        # Calm Device Status Strip
        self.status_banner = QFrame()
        self.status_banner.setObjectName("Card")
        banner_lay = QHBoxLayout(self.status_banner)
        banner_lay.setContentsMargins(14, 10, 14, 10)
        banner_text_lay = QVBoxLayout()
        banner_text_lay.setSpacing(2)
        self.banner_title = QLabel("Status: SAFE — No active threats")
        self.banner_title.setStyleSheet("font-size: 13.5px; font-weight: 600; background: transparent;")
        self.banner_detail = QLabel("Live monitoring is active. Recent network and system checks look clean.")
        self.banner_detail.setWordWrap(True)
        self.banner_detail.setObjectName("MutedText")
        banner_text_lay.addWidget(self.banner_title)
        banner_text_lay.addWidget(self.banner_detail)
        banner_lay.addLayout(banner_text_lay, 1)

        self.btn_banner_action = QPushButton("Live connections →")
        self.btn_banner_action.clicked.connect(self._on_banner_action)
        banner_lay.addWidget(self.btn_banner_action)
        lay.addWidget(self.status_banner)

        # Unified 4-column segmented metric strip
        strip = QFrame()
        strip.setObjectName("MetricStrip")
        kpi_row = QHBoxLayout(strip)
        kpi_row.setContentsMargins(0, 0, 0, 0)
        kpi_row.setSpacing(0)
        c1, self.kpi_health, self.kpi_health_sub = self._make_metric_cell("Device load")
        c2, self.kpi_total, self.kpi_total_sub = self._make_metric_cell("Events checked")
        c3, self.kpi_alerts, self.kpi_alerts_sub = self._make_metric_cell("Open alerts")
        c4, self.kpi_model, self.kpi_model_sub = self._make_metric_cell("Active model")
        for idx, c in enumerate((c1, c2, c3, c4)):
            kpi_row.addWidget(c, 1)
            if idx < 3:
                div = QFrame()
                div.setObjectName("MetricDivider")
                kpi_row.addWidget(div)
        lay.addWidget(strip)

        tl_card, tl_lay = self._make_card("Recent risk timeline (0 = normal, 50+ = flagged)")
        self.timeline_chart = ThreatTimelineChart()
        self.timeline_chart.setMinimumHeight(190)
        tl_lay.addWidget(self.timeline_chart)
        lay.addWidget(tl_card, 1)

        self.overview_bottom_tabs = QTabWidget()

        # Tab 1: All Checked Activities (shows every check made on the device/scans)
        events_tab = QWidget()
        ev_lay = QVBoxLayout(events_tab)
        ev_lay.setContentsMargins(10, 10, 10, 10)
        ev_lay.setSpacing(8)
        ev_top = QHBoxLayout()
        self.overview_event_search = QLineEdit()
        self.overview_event_search.setPlaceholderText("Filter checked records by app (chrome.exe), IP, or category...")
        self.overview_event_search.textChanged.connect(self._refresh_overview_tables)
        ev_top.addWidget(self.overview_event_search, 1)
        self.overview_event_filter = QComboBox()
        self.overview_event_filter.addItems(["All", "Normal", "Suspicious"])
        self.overview_event_filter.currentTextChanged.connect(self._refresh_overview_tables)
        ev_top.addWidget(self.overview_event_filter)
        ev_lay.addLayout(ev_top)

        self.overview_events_tbl = QTableWidget(0, 8)
        self.overview_events_tbl.setHorizontalHeaderLabels([
            "Checked At", "Source", "App / User", "Source IP", "Proto", "Result", "Category", "Score",
        ])
        self.overview_events_tbl.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.overview_events_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.overview_events_tbl.setAlternatingRowColors(True)
        ev_lay.addWidget(self.overview_events_tbl)
        self.overview_bottom_tabs.addTab(events_tab, "Checked activities")

        # Tab 2: Security Alerts
        alerts_tab = QWidget()
        al_lay = QVBoxLayout(alerts_tab)
        al_lay.setContentsMargins(10, 10, 10, 10)
        self.overview_alerts_tbl = QTableWidget(0, 6)
        self.overview_alerts_tbl.setHorizontalHeaderLabels(["Time", "Source IP", "Threat Type", "Level", "Score", "Why It Was Flagged"])
        self.overview_alerts_tbl.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.overview_alerts_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.overview_alerts_tbl.setAlternatingRowColors(True)
        al_lay.addWidget(self.overview_alerts_tbl)
        self.overview_bottom_tabs.addTab(alerts_tab, "Alerts (0)")

        lay.addWidget(self.overview_bottom_tabs, 1)

        return page

    # ---------------- Page 2: Dataset & Preprocessing ----------------
    def _build_data_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(12)

        top = QHBoxLayout()
        top.addWidget(QLabel("Training Datasets & Preprocessing"))
        top.itemAt(0).widget().setObjectName("PageTitle")
        top.addStretch()

        btn_sample = QPushButton("Load Built-in Dataset")
        btn_sample.setObjectName("PrimaryBtn")
        btn_sample.clicked.connect(lambda: self._load_dataset_file(self.sample_files["training_csv"]))
        top.addWidget(btn_sample)

        btn_browse = QPushButton("Open CSV / JSON / Log File...")
        btn_browse.clicked.connect(self._browse_training_file)
        top.addWidget(btn_browse)

        btn_regen = QPushButton("Generate Fresh Dataset")
        btn_regen.clicked.connect(self._generate_fresh_dataset)
        top.addWidget(btn_regen)
        lay.addLayout(top)

        summary_card, summary_lay = self._make_card("Preprocessing summary")
        self.prep_summary_lbl = QLabel("No dataset loaded yet.")
        self.prep_summary_lbl.setWordWrap(True)
        self.prep_summary_lbl.setObjectName("SummaryText")
        summary_lay.addWidget(self.prep_summary_lbl)
        lay.addWidget(summary_card)

        tbl_card, tbl_lay = self._make_card("Cleaned records preview (first 150 rows)")
        self.data_table = QTableWidget(0, 11)
        self.data_table.setHorizontalHeaderLabels([
            "Source IP", "Protocol", "Service", "Conn Freq", "Packets",
            "Bytes", "Fail Rate", "Req Freq", "Duration", "Ports", "Category",
        ])
        self.data_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.data_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.data_table.setAlternatingRowColors(True)
        tbl_lay.addWidget(self.data_table)
        lay.addWidget(tbl_card, 1)

        return page

    # ---------------- Page 3: Models & Evaluation ----------------
    def _build_models_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(12)

        top = QHBoxLayout()
        hdr = QLabel("ML Models & Evaluation")
        hdr.setObjectName("PageTitle")
        top.addWidget(hdr)
        top.addStretch()

        top.addWidget(QLabel("Test Split:"))
        self.split_spin = QDoubleSpinBox()
        self.split_spin.setRange(0.15, 0.40)
        self.split_spin.setSingleStep(0.05)
        self.split_spin.setValue(0.25)
        top.addWidget(self.split_spin)

        self.btn_train = QPushButton("Train All 5 Models")
        self.btn_train.setObjectName("PrimaryBtn")
        self.btn_train.clicked.connect(self._train_all_models)
        top.addWidget(self.btn_train)

        top.addWidget(QLabel("Active Detector:"))
        self.active_model_combo = QComboBox()
        self.active_model_combo.addItems(MODEL_ORDER)
        self.active_model_combo.currentTextChanged.connect(self._set_active_model)
        top.addWidget(self.active_model_combo)
        lay.addLayout(top)

        metrics_card, metrics_lay = self._make_card("Model Evaluation Metrics (Click any row to inspect Confusion Matrix)")
        self.models_table = QTableWidget(0, 7)
        self.models_table.setHorizontalHeaderLabels([
            "Algorithm", "Accuracy", "Precision", "Recall", "F1-Score", "Test Normal", "Test Suspicious",
        ])
        self.models_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.models_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.models_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.models_table.cellClicked.connect(self._on_model_row_clicked)
        metrics_lay.addWidget(self.models_table)
        lay.addWidget(metrics_card)

        vis_row = QHBoxLayout()
        cmp_card, cmp_lay = self._make_card("Algorithm Performance Comparison")
        self.metric_chart = MetricComparisonChart()
        cmp_lay.addWidget(self.metric_chart)
        vis_row.addWidget(cmp_card, 3)

        cm_card, cm_lay = self._make_card("Confusion Matrix")
        self.cm_widget = ConfusionMatrixWidget()
        cm_lay.addWidget(self.cm_widget)
        vis_row.addWidget(cm_card, 2)

        fi_card, fi_lay = self._make_card("Top Random Forest features")
        self.fi_chart = HorizontalBarChart("Train Random Forest to inspect feature importances", "#1d4ed8")
        fi_lay.addWidget(self.fi_chart)
        vis_row.addWidget(fi_card, 2)

        lay.addLayout(vis_row, 1)
        return page

    # ---------------- Page 4: Threat Scanner ----------------
    def _build_scanner_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(12)

        top = QHBoxLayout()
        hdr = QLabel("Log & Activity Scanner")
        hdr.setObjectName("PageTitle")
        top.addWidget(hdr)
        top.addStretch()

        btn_scan_csv = QPushButton("Scan Sample Unseen CSV")
        btn_scan_csv.setObjectName("PrimaryBtn")
        btn_scan_csv.clicked.connect(lambda: self._scan_file(self.sample_files["unseen_csv"]))
        top.addWidget(btn_scan_csv)

        btn_scan_log = QPushButton("Scan Sample Raw Security Log")
        btn_scan_log.clicked.connect(lambda: self._scan_file(self.sample_files["raw_log"]))
        top.addWidget(btn_scan_log)

        btn_browse_scan = QPushButton("Browse CSV / Log File...")
        btn_browse_scan.clicked.connect(self._browse_scan_file)
        top.addWidget(btn_browse_scan)

        btn_export_scan = QPushButton("Export Results CSV")
        btn_export_scan.clicked.connect(self._export_scan_csv)
        top.addWidget(btn_export_scan)
        lay.addLayout(top)

        # Manual single-record tester card
        manual_card, manual_lay = self._make_card("Test a single connection")
        form_grid = QGridLayout()
        self.in_ip = QLineEdit("185.220.101.45")
        self.in_user = QLineEdit("admin")
        self.in_proto = QComboBox()
        self.in_proto.addItems(["TCP", "UDP", "SSH", "HTTPS", "ICMP"])
        self.in_proto.setCurrentText("SSH")
        self.in_port = QSpinBox()
        self.in_port.setRange(1, 65535)
        self.in_port.setValue(22)
        self.in_conn_freq = QDoubleSpinBox()
        self.in_conn_freq.setRange(0, 5000)
        self.in_conn_freq.setValue(65.0)
        self.in_packets = QSpinBox()
        self.in_packets.setRange(1, 100000)
        self.in_packets.setValue(90)
        self.in_bytes = QSpinBox()
        self.in_bytes.setRange(1, 50000000)
        self.in_bytes.setValue(6500)
        self.in_fail_rate = QDoubleSpinBox()
        self.in_fail_rate.setRange(0.0, 1.0)
        self.in_fail_rate.setSingleStep(0.05)
        self.in_fail_rate.setValue(0.90)
        self.in_req_freq = QDoubleSpinBox()
        self.in_req_freq.setRange(0, 5000)
        self.in_req_freq.setValue(40.0)
        self.in_duration = QDoubleSpinBox()
        self.in_duration.setRange(0.01, 3600.0)
        self.in_duration.setValue(1.5)
        self.in_ports = QSpinBox()
        self.in_ports.setRange(1, 1000)
        self.in_ports.setValue(1)

        fields = [
            ("Source IP", self.in_ip),
            ("Username", self.in_user),
            ("Protocol", self.in_proto),
            ("Dst Port", self.in_port),
            ("Conn Freq", self.in_conn_freq),
            ("Packets", self.in_packets),
            ("Bytes", self.in_bytes),
            ("Failed Rate (0-1)", self.in_fail_rate),
            ("Request Freq", self.in_req_freq),
            ("Duration (s)", self.in_duration),
            ("Unique Ports", self.in_ports),
        ]
        for idx, (label, widget) in enumerate(fields):
            r, c = divmod(idx, 4)
            form_grid.addWidget(QLabel(label), r * 2, c)
            form_grid.addWidget(widget, r * 2 + 1, c)

        btn_test_one = QPushButton("Analyze Single Record")
        btn_test_one.setObjectName("PrimaryBtn")
        btn_test_one.clicked.connect(self._analyze_single_record)
        form_grid.addWidget(btn_test_one, 5, 3)
        manual_lay.addLayout(form_grid)
        lay.addWidget(manual_card)

        res_card, res_lay = self._make_card("Scan Results")
        filter_row = QHBoxLayout()
        self.scan_summary_lbl = QLabel("No scan executed yet.")
        filter_row.addWidget(self.scan_summary_lbl)
        filter_row.addStretch()
        self.scan_filter_combo = QComboBox()
        self.scan_filter_combo.addItems(["All Records", "Suspicious Only", "Normal Only"])
        self.scan_filter_combo.currentTextChanged.connect(self._refresh_scan_table)
        filter_row.addWidget(self.scan_filter_combo)
        res_lay.addLayout(filter_row)

        self.scan_table = QTableWidget(0, 8)
        self.scan_table.setHorizontalHeaderLabels([
            "Time", "Source IP", "User", "Proto", "Prediction", "Category", "Threat Score", "Explanation",
        ])
        self.scan_table.horizontalHeader().setSectionResizeMode(7, QHeaderView.ResizeMode.Stretch)
        self.scan_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.scan_table.setAlternatingRowColors(True)
        res_lay.addWidget(self.scan_table)
        lay.addWidget(res_card, 1)

        return page

    # ---------------- Page 5: Live Device Monitor ----------------
    def _build_live_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(12)

        top = QHBoxLayout()
        hdr = QLabel("Live Device & Network Monitor")
        hdr.setObjectName("PageTitle")
        top.addWidget(hdr)
        top.addStretch()

        self.btn_live_toggle = QPushButton("Start Monitor")
        self.btn_live_toggle.setObjectName("PrimaryBtn")
        self.btn_live_toggle.clicked.connect(self._toggle_live_monitor)
        top.addWidget(self.btn_live_toggle)

        btn_watch_log = QPushButton("Watch Log File...")
        btn_watch_log.clicked.connect(self._pick_watched_log)
        top.addWidget(btn_watch_log)

        self.btn_notify_toggle = QPushButton("Pop-ups: On")
        self.btn_notify_toggle.setObjectName("ToggleOnBtn")
        self.btn_notify_toggle.clicked.connect(self._toggle_notifications)
        top.addWidget(self.btn_notify_toggle)

        btn_test_popup = QPushButton("Test Notification")
        btn_test_popup.clicked.connect(self._send_test_notification)
        top.addWidget(btn_test_popup)
        lay.addLayout(top)

        stats_card, stats_lay = self._make_card("Host Telemetry, Windows Event Logs & USB Status")
        self.live_stats_lbl = QLabel("Monitor paused. Click 'Start Live Monitor' to analyze live network flows on this device.")
        self.live_stats_lbl.setWordWrap(True)
        stats_lay.addWidget(self.live_stats_lbl)

        self.win_sources_lbl = QLabel(
            "Windows Sources: Security (4624/4625): Checking... | System (7045): Checking... | Defender (1116/5001): Checking... | USB Monitor: Checking..."
        )
        self.win_sources_lbl.setWordWrap(True)
        self.win_sources_lbl.setObjectName("MutedText")
        stats_lay.addWidget(self.win_sources_lbl)

        sim_row = QHBoxLayout()
        sim_row.addWidget(QLabel("Demo attack simulator:"))
        for atk in ["Brute Force", "Port Scan", "DDoS Flood", "Anomalous Traffic"]:
            b = QPushButton(f"Simulate {atk}")
            b.clicked.connect(lambda _=False, a=atk: self._simulate_attack(a))
            sim_row.addWidget(b)
        sim_row.addStretch()
        stats_lay.addLayout(sim_row)
        lay.addWidget(stats_card)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        conn_card, conn_lay = self._make_card("App & Network Access Log (Shows Exact Access Time)")
        https_note = QLabel(
            "Accessed At freezes at the exact time each app/server connection started (newest on top). "
            "Because browsers encrypt HTTPS URLs, Server/Host shows the site/CDN server (e.g. 1e100.net = Google/YouTube)."
        )
        https_note.setWordWrap(True)
        https_note.setObjectName("MutedText")
        conn_lay.addWidget(https_note)
        self.live_conn_tbl = QTableWidget(0, 7)
        self.live_conn_tbl.setHorizontalHeaderLabels([
            "Accessed At", "Duration", "App / Process", "Remote IP", "Server / Host", "Port / Service", "Status",
        ])
        self.live_conn_tbl.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.live_conn_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        conn_lay.addWidget(self.live_conn_tbl)
        splitter.addWidget(conn_card)

        det_card, det_lay = self._make_card("AI Threat Assessments (First Seen Time)")
        self.live_det_tbl = QTableWidget(0, 7)
        self.live_det_tbl.setHorizontalHeaderLabels([
            "First Seen", "App / User", "Source IP", "Prediction", "Category", "Score", "Level",
        ])
        self.live_det_tbl.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.live_det_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        det_lay.addWidget(self.live_det_tbl)
        splitter.addWidget(det_card)

        lay.addWidget(splitter, 1)
        return page

    # ---------------- Page 6: Alerts & Investigation ----------------
    def _build_alerts_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(12)

        top = QHBoxLayout()
        hdr = QLabel("Alerts & Investigation")
        hdr.setObjectName("PageTitle")
        top.addWidget(hdr)
        top.addStretch()

        self.alert_search = QLineEdit()
        self.alert_search.setPlaceholderText("Search IP, user, category, reason...")
        self.alert_search.textChanged.connect(self._refresh_alerts_table)
        top.addWidget(self.alert_search)

        self.alert_status_filter = QComboBox()
        self.alert_status_filter.addItems(["All", "Open", "Acknowledged", "Resolved"])
        self.alert_status_filter.currentTextChanged.connect(self._refresh_alerts_table)
        top.addWidget(self.alert_status_filter)

        self.alert_level_filter = QComboBox()
        self.alert_level_filter.addItems(["All", "Critical", "High", "Medium", "Low"])
        self.alert_level_filter.currentTextChanged.connect(self._refresh_alerts_table)
        top.addWidget(self.alert_level_filter)

        btn_clear = QPushButton("Clear History")
        btn_clear.setObjectName("DangerBtn")
        btn_clear.clicked.connect(self._clear_history)
        top.addWidget(btn_clear)
        lay.addLayout(top)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.alerts_table = QTableWidget(0, 8)
        self.alerts_table.setHorizontalHeaderLabels([
            "ID", "Time", "Source IP", "User", "Category", "Level", "Score", "Status",
        ])
        self.alerts_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.alerts_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.alerts_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.alerts_table.cellClicked.connect(self._on_alert_selected)
        splitter.addWidget(self.alerts_table)

        detail_card, detail_lay = self._make_card("Alert Investigation Detail")
        self.alert_detail_text = QTextEdit()
        self.alert_detail_text.setReadOnly(True)
        detail_lay.addWidget(self.alert_detail_text)

        act_row = QHBoxLayout()
        for label, new_status in [("Acknowledge", "Acknowledged"), ("Resolve", "Resolved"), ("Reopen", "Open")]:
            b = QPushButton(label)
            b.clicked.connect(lambda _=False, s=new_status: self._set_selected_alert_status(s))
            act_row.addWidget(b)
        act_row.addStretch()
        detail_lay.addLayout(act_row)
        splitter.addWidget(detail_card)
        lay.addWidget(splitter, 1)

        return page

    # ---------------- Page 7: System Architecture ----------------
    def _build_about_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(12)

        card, c_lay = self._make_card("AI-Based Cybersecurity Threat Detector — Project Architecture")
        info = QTextEdit()
        info.setReadOnly(True)
        info.setHtml(
            f"""
            <h2>AI-Based Cybersecurity Threat Detector (v{__version__})</h2>
            <p><b>Team:</b> Anuj Rathore (2B), Devesh Kumar Sharma (2A), Ayush Maderna<br>
            <b>Course:</b> B.Tech – Computer Science &amp; Engineering (AI &amp; ML)</p>
            <h3>7-Stage System Architecture</h3>
            <ol>
              <li><b>Network Activity / Security Logs:</b> Supports CSV datasets, raw auth/firewall logs, and live cross-platform <code>psutil</code> monitoring.</li>
              <li><b>Data Collection:</b> Built-in dataset generator + external CSV/JSON/Log import.</li>
              <li><b>Data Preprocessing:</b> Deduplication, missing-value imputation, categorical one-hot encoding, and standard scaling.</li>
              <li><b>Feature Extraction &amp; Engineering:</b> Connection frequency, packet count, bytes transferred, failed-login rate, request frequency, connection duration, plus derived port/rate features.</li>
              <li><b>Machine Learning / Anomaly Detection:</b> Random Forest (primary), Decision Tree, Logistic Regression, Support Vector Machine, and Isolation Forest.</li>
              <li><b>Threat Classification &amp; Alert Generation:</b> Combined 0–100 Threat Score, Alert Level (Low/Medium/High/Critical), and explainable recommendations stored in SQLite.</li>
              <li><b>Dashboard &amp; Visualization:</b> Standalone native Python PySide6 desktop GUI with portable packaging support.</li>
            </ol>
            <h3>Portable Deployment</h3>
            <p>All runtime data (<code>threat_detector.db</code>, <code>trained_bundle.joblib</code>, and <code>sample_datasets/</code>) is stored locally in:<br>
            <code>{self.data_dir}</code></p>
            <p>Copy the application folder (or the packaged <code>ThreatDetector-Windows-x64.zip</code>) to any device and run without external servers or internet access.</p>
            """
        )
        c_lay.addWidget(info)
        lay.addWidget(card)
        return page

    # ---------------- Data & ML Workflows ----------------
    def _bootstrap_state(self) -> None:
        if self.model_path.exists():
            try:
                self.bundle = TrainedBundle.load(self.model_path)
                self._apply_trained_bundle(self.bundle, save_run=False)
            except Exception:
                self.bundle = None

        self._load_dataset_file(self.sample_files["training_csv"], auto_train=(self.bundle is None))
        self._refresh_all_views()

    def _on_nav_changed(self, row: int) -> None:
        self.stack.setCurrentIndex(row)
        if row == 0:
            self._refresh_overview()
        elif row == 5:
            self._refresh_alerts_table()

    def _run_overview_demo(self) -> None:
        choice = self.demo_combo.currentText()
        if "Brute Force" in choice:
            self._simulate_attack("Brute Force")
        elif "Port Scan" in choice:
            self._simulate_attack("Port Scan")
        elif "DDoS Flood" in choice:
            self._simulate_attack("DDoS Flood")
        else:
            self._scan_file(self.sample_files["raw_log"])

    def _browse_training_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Training Dataset or Security Log",
            str(self.samples_dir),
            "Data & Logs (*.csv *.json *.jsonl *.log *.txt);;All Files (*)",
        )
        if path:
            self._load_dataset_file(Path(path), auto_train=False)

    def _generate_fresh_dataset(self) -> None:
        rows = generate_records(n_rows=1200, seed=None, inject_dirty=True, include_labels=True)
        write_csv(self.sample_files["training_csv"], rows)
        self._load_dataset_file(self.sample_files["training_csv"], auto_train=False)
        self.statusBar().showMessage("Generated fresh cybersecurity dataset.", 5000)

    def _load_dataset_file(self, path: Path, auto_train: bool = False) -> None:
        def _job():
            records = load_records_from_file(path)
            cleaned, report = clean_and_prepare(records, source_name=path.name)
            return cleaned, report

        def _done(res):
            self.cleaned_rows, self.prep_report = res
            self._render_dataset_view()
            self.statusBar().showMessage(f"Loaded {self.prep_report.cleaned_rows} cleaned rows from {path.name}", 5000)
            if auto_train and self.prep_report.has_labels:
                self._train_all_models()

        self._run_async(_job, _done, f"Loading and preprocessing {path.name}...")

    def _render_dataset_view(self) -> None:
        if not self.prep_report:
            return
        r = self.prep_report
        cats = ", ".join(f"{k}: {v}" for k, v in r.category_counts.items())
        self.prep_summary_lbl.setText(
            f"<b>Source:</b> {r.source_name} &nbsp;|&nbsp; <b>Raw Rows:</b> {r.raw_rows} &nbsp;|&nbsp; "
            f"<b>Duplicates Removed:</b> {r.duplicates_removed} &nbsp;|&nbsp; <b>Cleaned Rows:</b> {r.cleaned_rows} &nbsp;|&nbsp; "
            f"<b>Missing Values Handled:</b> {r.missing_values_filled}<br>"
            f"<b>Categorical Encoded:</b> {', '.join(r.categorical_columns)} &nbsp;|&nbsp; "
            f"<b>Scaled Engineered Features ({len(r.numeric_columns)}):</b> {', '.join(ENGINEERED_FEATURES[:6])}...<br>"
            f"<b>Label Distribution:</b> Normal={r.normal_count}, Suspicious={r.suspicious_count} ({cats})"
        )

        preview = self.cleaned_rows[:150]
        self.data_table.setRowCount(len(preview))
        for i, row in enumerate(preview):
            vals = [
                row.get("source_ip", "-"),
                row.get("protocol", "-"),
                row.get("service", "-"),
                f"{float(row.get('connection_frequency', 0)):.1f}",
                f"{int(float(row.get('packet_count', 0)))}",
                f"{int(float(row.get('bytes_transferred', 0))):,}",
                f"{float(row.get('failed_login_rate', 0)):.2f}",
                f"{float(row.get('request_frequency', 0)):.1f}",
                f"{float(row.get('connection_duration', 0)):.2f}",
                f"{int(float(row.get('unique_dst_ports', 1)))}",
                row.get("_category_label", "Unknown"),
            ]
            for c, txt in enumerate(vals):
                self.data_table.setItem(i, c, QTableWidgetItem(str(txt)))

    def _train_all_models(self) -> None:
        if not self.cleaned_rows or not self.prep_report or not self.prep_report.has_labels:
            QMessageBox.information(
                self,
                "Labeled Dataset Required",
                "Please load a labeled cybersecurity dataset (such as the built-in training CSV) before training.",
            )
            return

        rows_snapshot = list(self.cleaned_rows)
        ds_name = self.prep_report.source_name
        test_ratio = float(self.split_spin.value())

        def _job():
            bundle = train_and_evaluate_all(rows_snapshot, dataset_name=ds_name, test_size=test_ratio)
            bundle.save(self.model_path)
            return bundle

        def _done(bundle: TrainedBundle):
            self._apply_trained_bundle(bundle, save_run=True)
            if self.live_timer.isActive():
                self._tick_live_monitor()
            else:
                self._refresh_all_views()
            self.statusBar().showMessage("All 5 ML models trained and evaluated successfully.", 6000)

        self._run_async(_job, _done, "Training Random Forest, Decision Tree, Logistic Regression, SVM & Isolation Forest...")

    def _apply_trained_bundle(self, bundle: TrainedBundle, save_run: bool) -> None:
        self.bundle = bundle
        eval_dicts = [e.to_dict() for e in bundle.evaluations]
        if save_run:
            self.store.save_model_runs(bundle.dataset_name, eval_dicts, bundle.active_model_name)

        self.active_model_combo.blockSignals(True)
        self.active_model_combo.setCurrentText(bundle.active_model_name)
        self.active_model_combo.blockSignals(False)

        self.models_table.setRowCount(len(bundle.evaluations))
        for r, ev in enumerate(bundle.evaluations):
            cells = [
                ev.model_name,
                f"{ev.accuracy * 100:.2f}%",
                f"{ev.precision * 100:.2f}%",
                f"{ev.recall * 100:.2f}%",
                f"{ev.f1_score * 100:.2f}%",
                str(ev.support_normal),
                str(ev.support_suspicious),
            ]
            for c, val in enumerate(cells):
                item = QTableWidgetItem(val)
                if ev.model_name == bundle.active_model_name and c == 0:
                    item.setForeground(QColor("#3b82f6" if self._dark_theme else "#1d4ed8"))
                    f = item.font()
                    f.setWeight(QFont.Weight.DemiBold)
                    item.setFont(f)
                self.models_table.setItem(r, c, item)

        self.metric_chart.set_data(eval_dicts)
        if bundle.evaluations:
            self.cm_widget.set_matrix(bundle.evaluations[0].confusion_matrix, bundle.evaluations[0].model_name)
        self.fi_chart.set_items(bundle.feature_importances, is_percent=True)

        active_eval = next((e for e in bundle.evaluations if e.model_name == bundle.active_model_name), bundle.evaluations[0])
        self.sidebar_model_lbl.setText(
            f"Active: {active_eval.model_name}\nF1: {active_eval.f1_score * 100:.1f}% | Acc: {active_eval.accuracy * 100:.1f}%"
        )

    def _on_model_row_clicked(self, row: int, _col: int) -> None:
        if self.bundle and 0 <= row < len(self.bundle.evaluations):
            ev = self.bundle.evaluations[row]
            self.cm_widget.set_matrix(ev.confusion_matrix, ev.model_name)

    def _set_active_model(self, name: str) -> None:
        if not self.bundle or name not in self.bundle.models:
            return
        self.bundle.active_model_name = name
        self.bundle.save(self.model_path)
        self.store.save_model_runs(
            self.bundle.dataset_name,
            [e.to_dict() for e in self.bundle.evaluations],
            name,
        )
        self._apply_trained_bundle(self.bundle, save_run=False)
        self._refresh_overview()
        self.statusBar().showMessage(f"Active threat detector switched to {name}", 4000)

    def _browse_scan_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select CSV or Security Log to Scan",
            str(self.samples_dir),
            "Data & Logs (*.csv *.json *.jsonl *.log *.txt);;All Files (*)",
        )
        if path:
            self._scan_file(Path(path))

    def _scan_file(self, path: Path) -> None:
        if not self.bundle:
            QMessageBox.information(self, "Model Not Ready", "Train models first before scanning records.")
            return
        bundle = self.bundle

        def _job():
            records = load_records_from_file(path)
            return score_records(bundle, records, source_name=path.name)

        def _done(scored: list[dict[str, Any]]):
            self.last_scan_results = scored
            res = self.store.record_detections(scored, generate_alerts=True)
            self._notify_new_alerts(batch_mode=True)
            self._refresh_scan_table()
            self._refresh_all_views()
            susp = sum(1 for r in scored if r["prediction"] == "Suspicious")
            self.scan_summary_lbl.setText(
                f"Scanned {len(scored)} records from {path.name}: {susp} Suspicious, {len(scored) - susp} Normal ({res['alerts']} alerts logged)."
            )
            self.statusBar().showMessage(f"Scan complete: {susp} threats detected in {path.name}", 5000)

        self._run_async(_job, _done, f"Scanning {path.name} with {bundle.active_model_name}...")

    def _analyze_single_record(self) -> None:
        if not self.bundle:
            QMessageBox.information(self, "Model Not Ready", "Train models first before analyzing records.")
            return
        rec = {
            "source_ip": self.in_ip.text().strip() or "-",
            "username": self.in_user.text().strip() or "-",
            "protocol": self.in_proto.currentText(),
            "service": "ssh" if self.in_port.value() == 22 else "http",
            "dst_port": self.in_port.value(),
            "auth_status": "FAILED" if self.in_fail_rate.value() >= 0.4 else "SUCCESS",
            "connection_frequency": self.in_conn_freq.value(),
            "packet_count": self.in_packets.value(),
            "bytes_transferred": self.in_bytes.value(),
            "failed_login_rate": self.in_fail_rate.value(),
            "request_frequency": self.in_req_freq.value(),
            "connection_duration": self.in_duration.value(),
            "unique_dst_ports": self.in_ports.value(),
        }
        scored = score_records(self.bundle, [rec], source_name="manual_tester")
        self.last_scan_results = scored + self.last_scan_results[:150]
        self.store.record_detections(scored, generate_alerts=True)
        self._notify_new_alerts(batch_mode=False)
        self._refresh_scan_table()
        self._refresh_all_views()
        top = scored[0]
        self.scan_summary_lbl.setText(
            f"Single Record Result → {top['prediction']} ({top['attack_category']}) | "
            f"Score: {top['threat_score']}/100 | Level: {top['alert_level']}"
        )

    def _refresh_scan_table(self) -> None:
        mode = self.scan_filter_combo.currentText()
        rows = self.last_scan_results
        if mode == "Suspicious Only":
            rows = [r for r in rows if r["prediction"] == "Suspicious"]
        elif mode == "Normal Only":
            rows = [r for r in rows if r["prediction"] == "Normal"]

        rows = rows[:300]
        self.scan_table.setRowCount(len(rows))
        for i, item in enumerate(rows):
            vals = [
                _format_local_time(item["timestamp"]),
                item["source_ip"],
                item["username"],
                item["protocol"],
                item["prediction"],
                item["attack_category"],
                f"{item['threat_score']} ({item['alert_level']})",
                item["reason"],
            ]
            for c, val in enumerate(vals):
                cell = QTableWidgetItem(str(val))
                if c in (4, 6):
                    ok_col = QColor("#34d399" if self._dark_theme else "#15803d")
                    cell.setForeground(_severity_color(item["alert_level"], self._dark_theme) if item["prediction"] == "Suspicious" else ok_col)
                self.scan_table.setItem(i, c, cell)

    def _export_scan_csv(self) -> None:
        if not self.last_scan_results:
            QMessageBox.information(self, "Nothing to Export", "Run a scan first before exporting.")
            return
        dest, _ = QFileDialog.getSaveFileName(self, "Export Scan Results", str(self.data_dir / "threat_scan_results.csv"), "CSV (*.csv)")
        if not dest:
            return
        fieldnames = ["timestamp", "source_name", "source_ip", "username", "protocol", "prediction", "attack_category", "threat_score", "alert_level", "reason"]
        with Path(dest).open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            for row in self.last_scan_results:
                writer.writerow({k: row.get(k, "") for k in fieldnames})
        self.statusBar().showMessage(f"Exported scan results to {dest}", 5000)

    # ---------------- Live Monitoring ----------------
    def _start_live_monitor(self) -> None:
        if not self.live_timer.isActive():
            self.live_timer.start()
        if not self.win_timer.isActive():
            self.win_timer.start()
        self.btn_live_toggle.setText("Pause Monitor")
        self.overview_live_btn.setText("Live Protection: On")
        self.overview_live_btn.setObjectName("ToggleOnBtn")
        self.overview_live_btn.setStyle(self.overview_live_btn.style())
        self._tick_live_monitor()
        self._poll_windows_logs()

    def _toggle_live_monitor(self) -> None:
        if self.live_timer.isActive():
            self.live_timer.stop()
            self.win_timer.stop()
            self.btn_live_toggle.setText("Start Monitor")
            self.overview_live_btn.setText("Live Protection: Paused")
            self.overview_live_btn.setObjectName("")
            self.overview_live_btn.setStyle(self.overview_live_btn.style())
            self._refresh_overview()
            self.statusBar().showMessage("Live device monitoring paused.", 4000)
        else:
            self._start_live_monitor()

    def _poll_windows_logs(self) -> None:
        if self._win_poll_running:
            return
        self._win_poll_running = True
        cursors = self.store.get_win_cursors()

        def _job():
            return self.win_collector.collect(cursors)

        def _done(res: dict[str, Any]):
            self._win_poll_running = False
            self.store.save_win_cursors(res.get("cursors", {}))
            win_records = res.get("records", [])
            if win_records:
                self.store.record_detections(win_records, generate_alerts=True)
                self._notify_new_alerts(batch_mode=False)
                # Also surface informational pop-ups for USB disconnect & normal Windows login/lock events if USB disconnected
                for rec in win_records:
                    if rec.get("source_name") == "Windows USB" and rec.get("attack_category") == "USB Disconnected":
                        self._push_notification(
                            "USB Device Disconnected",
                            rec.get("reason", "A USB device was disconnected."),
                            level="Low",
                        )
                self._refresh_all_views()

            sources = res.get("sources", {})
            parts = []
            ok_hex = "#34d399" if self._dark_theme else "#15803d"
            muted_hex = "#8b92a1" if self._dark_theme else "#6b7280"
            warn_hex = "#fbbf24" if self._dark_theme else "#b45309"
            for name in ("Security", "System", "Defender", "USB"):
                info = sources.get(name, {})
                st = info.get("status", "pending")
                det = info.get("detail", "")
                if st == "connected":
                    tag = f"<span style='color:{ok_hex};'>● {name}: Connected</span>"
                    if name == "USB":
                        tag += f" ({res.get('usb_count', 0)})"
                elif st == "unavailable":
                    tag = f"<span style='color:{muted_hex};'>○ {name}: N/A</span>"
                else:
                    short = det[:55] + ("..." if len(det) > 55 else "")
                    tag = f"<span style='color:{warn_hex};'>▲ {name}: {short or st}</span>"
                parts.append(tag)
            self.win_sources_lbl.setText("<b>OS Telemetry Sources:</b> &nbsp; " + " &nbsp;|&nbsp; ".join(parts))

        sig = _TaskSignal()
        self._active_signals.append(sig)

        def _cleanup():
            if sig in self._active_signals:
                self._active_signals.remove(sig)

        def _on_fail(err: str):
            self._win_poll_running = False
            _cleanup()
            self.win_sources_lbl.setText(f"<span style='color:#f59e0b;'>Windows source check error: {err[:120]}</span>")

        sig.done.connect(lambda r: (_cleanup(), _done(r)))
        sig.failed.connect(_on_fail)

        def _worker():
            try:
                sig.done.emit(_job())
            except Exception as exc:
                sig.failed.emit(str(exc))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_banner_action(self) -> None:
        s = self.store.get_summary()
        self.nav_list.setCurrentRow(5 if s["open_alerts"] > 0 else 4)

    def _pick_watched_log(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Watch Local Log File", str(self.samples_dir), "Logs (*.log *.txt);;All Files (*)")
        if path:
            self.sampler.set_watched_log(Path(path))
            self.statusBar().showMessage(f"Watching log file for new lines: {path}", 5000)

    def _simulate_attack(self, attack_type: str) -> None:
        self.sampler.queue_demo_attack(attack_type)
        self._tick_live_monitor()
        self.statusBar().showMessage(f"Simulated {attack_type} burst scored by ML pipeline.", 5000)

    def _tick_live_monitor(self) -> None:
        snap = self.sampler.sample()
        self.latest_live_snap = snap
        lim_note = " (socket list restricted by OS permissions)" if snap["access_limited"] else ""
        apps_text = ", ".join(snap.get("active_apps") or []) or "System network idle"
        kbps = (snap["bytes_per_sec"] * 8.0) / 1000.0
        self.live_stats_lbl.setText(
            f"<b>Last Checked:</b> {snap.get('local_time', '-')} &nbsp;|&nbsp; "
            f"<b>Host:</b> {snap['hostname']} ({snap['platform']}) &nbsp;|&nbsp; "
            f"<b>CPU:</b> {snap['cpu_percent']:.1f}% &nbsp;|&nbsp; <b>RAM:</b> {snap['memory_percent']:.1f}% &nbsp;|&nbsp; "
            f"<b>Network:</b> {kbps:.1f} Kbps ({snap['packets_per_sec']:.1f} pkt/s) &nbsp;|&nbsp; "
            f"<b>Remote IPs:</b> {snap['active_remote_ips']}{lim_note}<br>"
            f"<b>Apps Using Network:</b> {apps_text}"
        )

        conns = snap["connections"][:50]
        self.live_conn_tbl.setRowCount(len(conns))
        for i, conn in enumerate(conns):
            for c, key in enumerate(["time", "duration", "process", "remote_ip", "host", "remote_port", "status"]):
                self.live_conn_tbl.setItem(i, c, QTableWidgetItem(str(conn.get(key, "-"))))

        if self.bundle and snap["records"]:
            scored = score_records(self.bundle, snap["records"], source_name="live_monitor")
            self.store.record_detections(scored, generate_alerts=True)
            self._notify_new_alerts(batch_mode=False)
            recent_live = self.store.list_events(limit=80)
            self.live_det_tbl.setUpdatesEnabled(False)
            self.live_det_tbl.setRowCount(len(recent_live))
            for i, item in enumerate(recent_live):
                vals = [
                    _format_local_time(item["timestamp"]),
                    item["username"],
                    item["source_ip"],
                    item["prediction"],
                    item["attack_category"],
                    str(item["threat_score"]),
                    item["alert_level"],
                ]
                for c, val in enumerate(vals):
                    cell = QTableWidgetItem(val)
                    if c in (3, 5, 6):
                        if item["prediction"] == "Suspicious":
                            cell.setForeground(_severity_color(item["alert_level"], self._dark_theme))
                        else:
                            cell.setForeground(QColor("#34d399" if self._dark_theme else "#15803d"))
                    self.live_det_tbl.setItem(i, c, cell)
            self.live_det_tbl.setUpdatesEnabled(True)
        self._refresh_all_views()

    # ---------------- Overview & Alerts ----------------
    def _refresh_all_views(self) -> None:
        self._refresh_overview()
        self._refresh_alerts_table()

    def _refresh_overview(self) -> None:
        s = self.store.get_summary()
        pct_norm = (s["normal_events"] / s["total_events"] * 100.0) if s["total_events"] else 100.0

        if self.latest_live_snap:
            snap = self.latest_live_snap
            kbps = (snap["bytes_per_sec"] * 8.0) / 1000.0
            self.kpi_health.setText(f"CPU {snap['cpu_percent']:.0f}% | RAM {snap['memory_percent']:.0f}%")
            self.kpi_health_sub.setText(f"Net {kbps:.1f} Kbps • {snap['active_connections']} connections")
        else:
            self.kpi_health.setText("Starting...")
            self.kpi_health_sub.setText("Reading device telemetry")

        self.kpi_total.setText(f"{s['total_events']:,}")
        self.kpi_total_sub.setText(f"{pct_norm:.1f}% safe ({s['suspicious_events']} flagged)")
        self.kpi_alerts.setText(str(s["open_alerts"]))
        self.kpi_alerts_sub.setText(f"{s['critical_alerts']} High / Critical")

        if s["active_model"]:
            m = s["active_model"]
            self.kpi_model.setText(m["model_name"].replace("Support Vector Machine", "SVM"))
            self.kpi_model_sub.setText(f"F1: {m['f1_score'] * 100:.1f}% • Acc: {m['accuracy'] * 100:.1f}%")
        else:
            self.kpi_model.setText("Training...")
            self.kpi_model_sub.setText("Preparing AI models")

        # Update calm Device Status Strip (keeps SAFE / THREAT ALERT tokens cleanly)
        live_on = hasattr(self, "live_timer") and self.live_timer.isActive()
        mon_state = "Checking live traffic every 3s" if live_on else "Live monitoring paused"
        card_bg = "#191b1f" if self._dark_theme else "#ffffff"
        card_bd = "#282b33" if self._dark_theme else "#dfe2e8"
        title_fg = "#eceef2" if self._dark_theme else "#111827"
        detail_fg = "#8b92a1" if self._dark_theme else "#6b7280"
        if s["critical_alerts"] > 0:
            self.status_banner.setStyleSheet(
                f"QFrame#Card {{ background-color: {card_bg}; border: 1px solid {card_bd}; border-left: 4px solid #dc2626; border-radius: 6px; }}"
            )
            self.banner_title.setText(f"THREAT ALERT — {s['critical_alerts']} high-severity alert(s) detected")
            self.banner_title.setStyleSheet(f"font-size: 13.5px; font-weight: 600; color: {title_fg}; background: transparent;")
            self.banner_detail.setText(f"{mon_state}. {s['open_alerts']} open alert(s) waiting for review.")
            self.banner_detail.setStyleSheet(f"font-size: 12px; color: {detail_fg}; background: transparent;")
            self.btn_banner_action.setText("Review alerts →")
        elif s["open_alerts"] > 0:
            self.status_banner.setStyleSheet(
                f"QFrame#Card {{ background-color: {card_bg}; border: 1px solid {card_bd}; border-left: 4px solid #d97706; border-radius: 6px; }}"
            )
            self.banner_title.setText(f"ATTENTION — {s['open_alerts']} open alert(s) need review")
            self.banner_title.setStyleSheet(f"font-size: 13.5px; font-weight: 600; color: {title_fg}; background: transparent;")
            self.banner_detail.setText(f"{mon_state}. Inspect and resolve flagged events in Alerts.")
            self.banner_detail.setStyleSheet(f"font-size: 12px; color: {detail_fg}; background: transparent;")
            self.btn_banner_action.setText("Review alerts →")
        else:
            self.status_banner.setStyleSheet(
                f"QFrame#Card {{ background-color: {card_bg}; border: 1px solid {card_bd}; border-left: 4px solid #16a34a; border-radius: 6px; }}"
            )
            self.banner_title.setText("Status: SAFE — No active threats")
            self.banner_title.setStyleSheet(f"font-size: 13.5px; font-weight: 600; color: {title_fg}; background: transparent;")
            self.banner_detail.setText(f"{mon_state}. All {s['total_events']:,} recent checks look clean.")
            self.banner_detail.setStyleSheet(f"font-size: 12px; color: {detail_fg}; background: transparent;")
            self.btn_banner_action.setText("Live connections →")

        self.timeline_chart.set_points(s["recent_events"])
        self.overview_bottom_tabs.setTabText(1, f"Alerts ({s['open_alerts']})")
        self._refresh_overview_tables()

    def _refresh_overview_tables(self) -> None:
        recent_events = self.store.list_events(
            prediction_filter=self.overview_event_filter.currentText(),
            search=self.overview_event_search.text(),
            limit=120,
        )
        self.overview_events_tbl.setUpdatesEnabled(False)
        self.overview_events_tbl.setRowCount(len(recent_events))
        for i, ev in enumerate(recent_events):
            vals = [
                _format_local_time(ev["timestamp"]),
                ev["source_name"],
                ev["username"],
                ev["source_ip"],
                ev["protocol"],
                ev["prediction"],
                ev["attack_category"],
                str(ev["threat_score"]),
            ]
            for c, val in enumerate(vals):
                cell = QTableWidgetItem(val)
                if c in (5, 7):
                    ok_col = QColor("#34d399" if self._dark_theme else "#15803d")
                    cell.setForeground(_severity_color(ev["alert_level"], self._dark_theme) if ev["prediction"] == "Suspicious" else ok_col)
                self.overview_events_tbl.setItem(i, c, cell)
        self.overview_events_tbl.setUpdatesEnabled(True)

        recent_alerts = self.store.list_alerts(limit=25)
        self.overview_alerts_tbl.setRowCount(len(recent_alerts))
        for i, a in enumerate(recent_alerts):
            vals = [
                _format_local_time(a["timestamp"]),
                a["source_ip"],
                a["attack_category"],
                a["alert_level"],
                str(a["threat_score"]),
                a["reason"],
            ]
            for c, val in enumerate(vals):
                cell = QTableWidgetItem(val)
                if c == 3:
                    cell.setForeground(_severity_color(a["alert_level"], self._dark_theme))
                self.overview_alerts_tbl.setItem(i, c, cell)

    def _refresh_alerts_table(self) -> None:
        alerts = self.store.list_alerts(
            status_filter=self.alert_status_filter.currentText(),
            level_filter=self.alert_level_filter.currentText(),
            search=self.alert_search.text(),
            limit=300,
        )
        self._displayed_alerts = alerts
        self.alerts_table.setRowCount(len(alerts))
        for i, a in enumerate(alerts):
            vals = [
                str(a["id"]),
                _format_local_time(a["timestamp"], include_date=True),
                a["source_ip"],
                a["username"],
                a["attack_category"],
                a["alert_level"],
                str(a["threat_score"]),
                a["status"],
            ]
            for c, val in enumerate(vals):
                cell = QTableWidgetItem(val)
                if c == 5:
                    cell.setForeground(_severity_color(a["alert_level"], self._dark_theme))
                self.alerts_table.setItem(i, c, cell)

    def _on_alert_selected(self, row: int, _col: int) -> None:
        if not hasattr(self, "_displayed_alerts") or not (0 <= row < len(self._displayed_alerts)):
            return
        a = self._displayed_alerts[row]
        details = json.loads(a.get("details_json") or "{}")
        feat_lines = "\n".join(f"  • {k}: {v}" for k, v in details.items())
        self.alert_detail_text.setPlainText(
            f"Alert #{a['id']} [{a['status']}] — {a['attack_category']} ({a['alert_level']}, Score {a['threat_score']}/100)\n"
            f"Timestamp: {_format_local_time(a['timestamp'], include_date=True)}\n"
            f"Source: {a['source_name']} | IP: {a['source_ip']} | User: {a['username']} | Model: {a['model_name']}\n\n"
            f"Why flagged:\n  {a['reason']}\n\n"
            f"Recommended action:\n  {a['recommendation']}\n\n"
            f"Observed features:\n{feat_lines}"
        )

    def _set_selected_alert_status(self, new_status: str) -> None:
        row = self.alerts_table.currentRow()
        if not hasattr(self, "_displayed_alerts") or not (0 <= row < len(self._displayed_alerts)):
            return
        alert_id = int(self._displayed_alerts[row]["id"])
        self.store.update_alert_status(alert_id, new_status)
        self._refresh_all_views()
        self.statusBar().showMessage(f"Alert #{alert_id} marked {new_status}", 4000)

    def _clear_history(self) -> None:
        reply = QMessageBox.question(self, "Clear History", "Delete all stored analyzed events and alerts from SQLite?")
        if reply == QMessageBox.StandardButton.Yes:
            self.store.clear_history()
            self.last_scan_results = []
            self._refresh_scan_table()
            self._refresh_all_views()

    def _export_summary_json(self) -> None:
        dest, _ = QFileDialog.getSaveFileName(self, "Save Summary Report", str(self.data_dir / "security_report.json"), "JSON (*.json)")
        if not dest:
            return
        payload = {
            "summary": self.store.get_summary(),
            "alerts": self.store.list_alerts(limit=500),
            "model_evaluations": [e.to_dict() for e in self.bundle.evaluations] if self.bundle else [],
        }
        Path(dest).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        self.statusBar().showMessage(f"Exported report to {dest}", 5000)

    # ---------------- Notifications (Tray + In-App Pop-Up) ----------------
    def _setup_tray(self) -> None:
        self.tray: QSystemTrayIcon | None = None
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        tray = QSystemTrayIcon(self.windowIcon(), self)
        tray.setToolTip(f"{__app_name__} — Live Protection")
        menu = QMenu()
        act_open = QAction("Open Threat Detector", self)
        act_open.triggered.connect(self._reveal_window)
        menu.addAction(act_open)
        act_test = QAction("Test Pop-Up Notification", self)
        act_test.triggered.connect(self._send_test_notification)
        menu.addAction(act_test)
        act_quit = QAction("Quit", self)
        act_quit.triggered.connect(self.close)
        menu.addAction(act_quit)
        tray.setContextMenu(menu)
        tray.messageClicked.connect(self._open_alerts_from_notification)
        tray.activated.connect(
            lambda reason: self._reveal_window() if reason == QSystemTrayIcon.ActivationReason.DoubleClick else None
        )
        tray.show()
        self.tray = tray

    def _reveal_window(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _open_alerts_from_notification(self) -> None:
        self._reveal_window()
        self.nav_list.setCurrentRow(5)

    def _toggle_notifications(self) -> None:
        self.notifications_enabled = not self.notifications_enabled
        if self.notifications_enabled:
            self.btn_notify_toggle.setText("Pop-ups: On")
            self.btn_notify_toggle.setObjectName("ToggleOnBtn")
            self.statusBar().showMessage("Real-time pop-up notifications enabled.", 4000)
        else:
            self.btn_notify_toggle.setText("Pop-ups: Off")
            self.btn_notify_toggle.setObjectName("")
            self.statusBar().showMessage("Real-time pop-up notifications muted.", 4000)
        self.btn_notify_toggle.setStyle(self.btn_notify_toggle.style())

    def _send_test_notification(self) -> None:
        self._push_notification(
            "Test Alert Pop-Up",
            "Real-time desktop & in-app notifications are active for Windows logins, Defender, USB, and AI threats.",
            level="Medium",
        )

    def _notify_new_alerts(self, batch_mode: bool = False) -> None:
        new_alerts = self.store.list_alerts_since(self._last_notified_alert_id)
        if not new_alerts:
            return
        self._last_notified_alert_id = max(int(a["id"]) for a in new_alerts)
        if not self.notifications_enabled:
            return

        if batch_mode and len(new_alerts) > 3:
            for alert in new_alerts[:2]:
                self._push_notification(
                    f"{alert['alert_level'].upper()}: {alert['attack_category']}",
                    f"[{_format_local_time(alert['timestamp'])}] {alert['reason']} (Source: {alert['source_ip']})",
                    level=alert["alert_level"],
                )
            remaining = len(new_alerts) - 2
            self._push_notification(
                f"Scan Detected {len(new_alerts)} Total Alerts",
                f"+{remaining} additional threats logged. Open '6. Alerts & Investigation' to inspect all.",
                level="High",
            )
            return

        for alert in new_alerts[-5:]:
            self._push_notification(
                f"{alert['alert_level'].upper()}: {alert['attack_category']}",
                f"[{_format_local_time(alert['timestamp'])}] {alert['reason']} ({alert['username']} @ {alert['source_ip']})",
                level=alert["alert_level"],
            )

    def _push_notification(self, title: str, message: str, level: str = "High") -> None:
        if not self.notifications_enabled:
            return
        if self.tray is not None:
            icon = (
                QSystemTrayIcon.MessageIcon.Critical
                if level in {"Critical", "High"}
                else QSystemTrayIcon.MessageIcon.Warning
                if level == "Medium"
                else QSystemTrayIcon.MessageIcon.Information
            )
            self.tray.showMessage(title, message, icon, 8000)

        toast = AlertToastPopup(self, title, message, level=level, dark=self._dark_theme)
        toast.inspect_clicked.connect(self._open_alerts_from_notification)
        toast.closed.connect(self._on_toast_closed)
        self._active_toasts.append(toast)
        while len(self._active_toasts) > 4:
            oldest = self._active_toasts.pop(0)
            oldest.dismiss()
        self._layout_toasts()
        toast.show()
        toast.raise_()

    def _on_toast_closed(self, toast: AlertToastPopup) -> None:
        if toast in self._active_toasts:
            self._active_toasts.remove(toast)
        self._layout_toasts()

    def _layout_toasts(self) -> None:
        margin_right = 20
        y_bottom = self.height() - 34
        for toast in reversed(self._active_toasts):
            toast.adjustSize()
            x = max(12, self.width() - toast.width() - margin_right)
            y = max(12, y_bottom - toast.height())
            toast.move(x, y)
            y_bottom = y - 10

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        if hasattr(self, "_active_toasts") and self._active_toasts:
            self._layout_toasts()

    def closeEvent(self, event) -> None:
        if hasattr(self, "live_timer") and self.live_timer.isActive():
            self.live_timer.stop()
        if hasattr(self, "win_timer") and self.win_timer.isActive():
            self.win_timer.stop()
        for toast in list(getattr(self, "_active_toasts", [])):
            toast.dismiss()
        if getattr(self, "tray", None) is not None:
            self.tray.hide()
        try:
            self.sampler._dns_pool.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass
        super().closeEvent(event)
