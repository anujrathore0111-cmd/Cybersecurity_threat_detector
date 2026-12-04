"""Custom pure-PySide6 QPainter charts for ML metrics, confusion matrix, and threat timeline."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QLinearGradient, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QWidget


def _palette(dark: bool) -> dict[str, QColor]:
    if dark:
        return {
            "bg": QColor("#191b1f"),
            "grid": QColor("#282b33"),
            "border": QColor("#373c47"),
            "text": QColor("#cbd0d9"),
            "heading": QColor("#eceef2"),
            "muted": QColor("#8b92a1"),
            "track": QColor("#1f2227"),
            "accent": QColor("#3b82f6"),
            "warn": QColor("#fbbf24"),
            "ok": QColor("#34d399"),
            "bad": QColor("#f87171"),
            "cm_ok_bg": QColor(59, 130, 246, 48),
            "cm_err_bg": QColor(239, 68, 68, 42),
            "cm_ok_bd": QColor(59, 130, 246, 110),
            "cm_err_bd": QColor(239, 68, 68, 110),
        }
    return {
        "bg": QColor("#ffffff"),
        "grid": QColor("#e5e7eb"),
        "border": QColor("#d1d5db"),
        "text": QColor("#374151"),
        "heading": QColor("#111827"),
        "muted": QColor("#6b7280"),
        "track": QColor("#f3f4f6"),
        "accent": QColor("#1d4ed8"),
        "warn": QColor("#b45309"),
        "ok": QColor("#15803d"),
        "bad": QColor("#b91c1c"),
        "cm_ok_bg": QColor("#eff6ff"),
        "cm_err_bg": QColor("#fef2f2"),
        "cm_ok_bd": QColor("#bfdbfe"),
        "cm_err_bd": QColor("#fecaca"),
    }


class MetricComparisonChart(QWidget):
    """Grouped bar chart comparing Accuracy, Precision, Recall, and F1-Score across models."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._evaluations: list[dict[str, Any]] = []
        self._dark = False
        self.setMinimumHeight(240)

    def set_theme(self, dark: bool) -> None:
        self._dark = dark
        self.update()

    def set_data(self, evaluations: list[dict[str, Any]]) -> None:
        self._evaluations = evaluations
        self.update()

    def paintEvent(self, event) -> None:
        pal = _palette(self._dark)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = self.rect()
        painter.fillRect(rect, pal["bg"])

        if not self._evaluations:
            painter.setPen(pal["muted"])
            painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, "Train models to compare metrics")
            return

        left, top, right, bottom = 48, 32, 16, 40
        plot = QRectF(left, top, max(120, rect.width() - left - right), max(100, rect.height() - top - bottom))

        grid_pen = QPen(pal["grid"], 1)
        label_pen = QPen(pal["muted"])
        small_font = QFont(self.font())
        small_font.setPointSize(8)
        painter.setFont(small_font)

        for step in range(0, 5):
            val = step * 0.25
            y = plot.bottom() - val * plot.height()
            painter.setPen(grid_pen)
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            painter.setPen(label_pen)
            painter.drawText(QRectF(4, y - 9, left - 10, 18), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"{int(val * 100)}%")

        metrics = [
            ("accuracy", "Accuracy", QColor("#2563eb")),
            ("precision", "Precision", QColor("#059669")),
            ("recall", "Recall", QColor("#d97706")),
            ("f1_score", "F1-Score", QColor("#4f46e5")),
        ]

        lx = plot.left()
        for _, m_label, color in metrics:
            painter.fillRect(QRectF(lx, 10, 9, 9), color)
            painter.setPen(pal["text"])
            painter.drawText(QRectF(lx + 13, 6, 70, 16), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, m_label)
            lx += 82

        n_models = len(self._evaluations)
        group_w = plot.width() / max(n_models, 1)
        bar_w = min(15.0, (group_w * 0.68) / len(metrics))

        for idx, item in enumerate(self._evaluations):
            gx = plot.left() + idx * group_w + (group_w - bar_w * len(metrics)) / 2
            for m_idx, (key, _, color) in enumerate(metrics):
                val = max(0.0, min(1.0, float(item.get(key, 0.0))))
                bh = val * plot.height()
                bx = gx + m_idx * bar_w
                by = plot.bottom() - bh
                painter.fillRect(QRectF(bx, by, max(3.0, bar_w - 2.0), bh), color)

            name = str(item.get("model_name", ""))
            short = name.replace("Support Vector Machine", "SVM").replace("Logistic Regression", "Log. Reg.")
            painter.setPen(pal["text"])
            painter.drawText(
                QRectF(plot.left() + idx * group_w, plot.bottom() + 6, group_w, 28),
                Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop,
                short,
            )


class ConfusionMatrixWidget(QWidget):
    """2x2 Confusion Matrix grid widget."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._matrix: list[list[int]] = [[0, 0], [0, 0]]
        self._model_name = "Random Forest"
        self._dark = False
        self.setMinimumHeight(230)

    def set_theme(self, dark: bool) -> None:
        self._dark = dark
        self.update()

    def set_matrix(self, matrix: list[list[int]], model_name: str) -> None:
        self._matrix = matrix
        self._model_name = model_name
        self.update()

    def paintEvent(self, event) -> None:
        pal = _palette(self._dark)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = self.rect()
        painter.fillRect(rect, pal["bg"])

        painter.setPen(pal["heading"])
        title_font = QFont(self.font())
        title_font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(title_font)
        painter.drawText(QRectF(8, 6, rect.width() - 16, 22), Qt.AlignmentFlag.AlignLeft, self._model_name)

        total = sum(sum(r) for r in self._matrix) or 1
        left, top = 78, 52
        grid_w = max(120, rect.width() - left - 12)
        grid_h = max(110, rect.height() - top - 16)
        cell_w = grid_w / 2
        cell_h = grid_h / 2

        small_font = QFont(self.font())
        small_font.setPointSize(8)
        painter.setFont(small_font)
        painter.setPen(pal["muted"])
        painter.drawText(QRectF(left, 30, cell_w, 18), Qt.AlignmentFlag.AlignCenter, "Pred: Normal")
        painter.drawText(QRectF(left + cell_w, 30, cell_w, 18), Qt.AlignmentFlag.AlignCenter, "Pred: Suspicious")
        painter.drawText(QRectF(4, top, left - 10, cell_h), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, "Actual\nNormal")
        painter.drawText(QRectF(4, top + cell_h, left - 10, cell_h), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, "Actual\nSuspicious")

        labels = [["True Normal", "False Alarm"], ["Missed", "Threat Caught"]]
        for r in range(2):
            for c in range(2):
                val = int(self._matrix[r][c])
                ratio = val / total
                is_diag = r == c
                fill = pal["cm_ok_bg"] if is_diag else pal["cm_err_bg"]
                bd = pal["cm_ok_bd"] if is_diag else pal["cm_err_bd"]
                cell = QRectF(left + c * cell_w + 4, top + r * cell_h + 4, cell_w - 8, cell_h - 8)
                painter.setPen(QPen(bd, 1))
                painter.setBrush(fill)
                painter.drawRoundedRect(cell, 5, 5)

                painter.setPen(pal["heading"])
                num_font = QFont(self.font())
                num_font.setPointSize(13)
                num_font.setWeight(QFont.Weight.DemiBold)
                painter.setFont(num_font)
                painter.drawText(QRectF(cell.left(), cell.top() + 8, cell.width(), cell.height() * 0.50), Qt.AlignmentFlag.AlignCenter, str(val))

                painter.setFont(small_font)
                painter.setPen(pal["muted"])
                painter.drawText(
                    QRectF(cell.left(), cell.top() + cell.height() * 0.52, cell.width(), cell.height() * 0.40),
                    Qt.AlignmentFlag.AlignCenter,
                    f"{labels[r][c]} ({ratio * 100:.1f}%)",
                )


class HorizontalBarChart(QWidget):
    """Horizontal bar chart for Feature Importances or Attack Category Breakdown."""

    def __init__(self, empty_text: str = "No data available", bar_color: str = "#1d4ed8", parent: QWidget | None = None):
        super().__init__(parent)
        self._items: list[tuple[str, float]] = []
        self._empty_text = empty_text
        self._bar_color = QColor(bar_color)
        self._is_percent = True
        self._dark = False
        self.setMinimumHeight(210)

    def set_theme(self, dark: bool) -> None:
        self._dark = dark
        self._bar_color = QColor("#3b82f6" if dark else "#1d4ed8")
        self.update()

    def set_items(self, items: list[tuple[str, float]], is_percent: bool = True) -> None:
        self._items = items[:8]
        self._is_percent = is_percent
        self.update()

    def paintEvent(self, event) -> None:
        pal = _palette(self._dark)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = self.rect()
        painter.fillRect(rect, pal["bg"])

        if not self._items:
            painter.setPen(pal["muted"])
            painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, self._empty_text)
            return

        max_val = max((v for _, v in self._items), default=1.0) or 1.0
        left, right, top, bottom = 148, 58, 10, 10
        row_h = max(22.0, (rect.height() - top - bottom) / max(len(self._items), 1))
        bar_area_w = max(80.0, rect.width() - left - right)

        small_font = QFont(self.font())
        small_font.setPointSize(9)
        painter.setFont(small_font)

        for idx, (label, val) in enumerate(self._items):
            y = top + idx * row_h
            painter.setPen(pal["text"])
            painter.drawText(QRectF(6, y, left - 14, row_h), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, str(label))

            track = QRectF(left, y + row_h * 0.28, bar_area_w, row_h * 0.44)
            painter.fillRect(track, pal["track"])

            fill_w = (float(val) / max_val) * bar_area_w
            painter.fillRect(QRectF(left, track.top(), fill_w, track.height()), self._bar_color)

            val_str = f"{val * 100:.1f}%" if self._is_percent else f"{int(val)}"
            painter.setPen(pal["heading"])
            painter.drawText(QRectF(left + bar_area_w + 8, y, right - 10, row_h), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, val_str)


class ThreatTimelineChart(QWidget):
    """Line + point chart showing recent analyzed activity threat scores (0-100)."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._points: list[dict[str, Any]] = []
        self._dark = False
        self.setMinimumHeight(185)

    def set_theme(self, dark: bool) -> None:
        self._dark = dark
        self.update()

    def set_points(self, events: list[dict[str, Any]]) -> None:
        self._points = events[-50:]
        self.update()

    def paintEvent(self, event) -> None:
        pal = _palette(self._dark)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = self.rect()
        painter.fillRect(rect, pal["bg"])

        if not self._points:
            painter.setPen(pal["muted"])
            painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, "Waiting for analyzed activity...")
            return

        left, top, right, bottom = 42, 16, 14, 22
        plot = QRectF(left, top, max(100, rect.width() - left - right), max(80, rect.height() - top - bottom))

        small_font = QFont(self.font())
        small_font.setPointSize(8)
        painter.setFont(small_font)

        for score_tick in (0, 25, 50, 75, 100):
            y = plot.bottom() - (score_tick / 100.0) * plot.height()
            painter.setPen(QPen(pal["grid"], 1))
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            painter.setPen(pal["muted"])
            painter.drawText(QRectF(4, y - 8, left - 10, 16), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, str(score_tick))

        y_thresh = plot.bottom() - 0.5 * plot.height()
        dash_pen = QPen(pal["warn"], 1, Qt.PenStyle.DashLine)
        painter.setPen(dash_pen)
        painter.drawLine(QPointF(plot.left(), y_thresh), QPointF(plot.right(), y_thresh))

        n = len(self._points)
        step_x = plot.width() / max(n - 1, 1)
        path = QPainterPath()
        coords: list[tuple[QPointF, dict[str, Any]]] = []

        for idx, pt in enumerate(self._points):
            score = max(0.0, min(100.0, float(pt.get("threat_score", 0.0))))
            x = plot.left() + (idx * step_x if n > 1 else plot.width() / 2)
            y = plot.bottom() - (score / 100.0) * plot.height()
            p = QPointF(x, y)
            coords.append((p, pt))
            if idx == 0:
                path.moveTo(p)
            else:
                path.lineTo(p)

        if n > 1:
            area = QPainterPath(path)
            area.lineTo(QPointF(coords[-1][0].x(), plot.bottom()))
            area.lineTo(QPointF(coords[0][0].x(), plot.bottom()))
            area.closeSubpath()
            grad = QLinearGradient(0, plot.top(), 0, plot.bottom())
            accent = pal["accent"]
            grad.setColorAt(0, QColor(accent.red(), accent.green(), accent.blue(), 42))
            grad.setColorAt(1, QColor(accent.red(), accent.green(), accent.blue(), 3))
            painter.fillPath(area, grad)
            painter.setPen(QPen(accent, 1.8))
            painter.drawPath(path)

        for p, pt in coords:
            is_susp = pt.get("prediction") == "Suspicious"
            dot_color = pal["bad"] if is_susp else pal["ok"]
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(dot_color)
            painter.drawEllipse(p, 3.5 if is_susp else 2.5, 3.5 if is_susp else 2.5)
