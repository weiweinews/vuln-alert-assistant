# -*- coding: utf-8 -*-
"""系统托盘：后台静默运行入口、闪烁提醒与快捷菜单。"""

from PyQt6.QtCore import QTimer, Qt
from PyQt6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPixmap
from PyQt6.QtWidgets import QMenu, QSystemTrayIcon

from ..constants import APP_NAME


def make_tray_icon(alert: bool = False) -> QIcon:
    """代码绘制托盘图标，避免打包时依赖外部图标文件。"""
    pixmap = QPixmap(64, 64)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    color = QColor("#d93026" if alert else "#2f6f9f")

    path = QPainterPath()
    path.moveTo(32, 4)
    path.lineTo(56, 13)
    path.lineTo(56, 34)
    path.cubicTo(56, 48, 44, 57, 32, 61)
    path.cubicTo(20, 57, 8, 48, 8, 34)
    path.lineTo(8, 13)
    path.closeSubpath()
    painter.setBrush(color)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawPath(path)

    painter.setPen(QColor("#ffffff"))
    font = painter.font()
    font.setBold(True)
    font.setPixelSize(40)
    painter.setFont(font)
    painter.drawText(pixmap.rect(), Qt.AlignmentFlag.AlignCenter, "!" if alert else "V")
    painter.end()
    return QIcon(pixmap)


class TrayBlinker:
    """有新增漏洞时交替切换图标，提示后台运行中的用户。"""

    def __init__(self, tray: QSystemTrayIcon, normal: QIcon, alert: QIcon):
        self.tray = tray
        self.normal = normal
        self.alert = alert
        self._ticks = 0
        self._timer = QTimer()
        self._timer.setInterval(500)
        self._timer.timeout.connect(self._toggle)

    def start(self) -> None:
        if self._timer.isActive():
            self._ticks = 0
            return
        self._ticks = 0
        self._timer.start()

    def _toggle(self) -> None:
        self._ticks += 1
        self.tray.setIcon(self.alert if self._ticks % 2 else self.normal)
        if self._ticks >= 20:  # 闪烁约 10 秒后停止
            self.stop()

    def stop(self) -> None:
        self._timer.stop()
        self.tray.setIcon(self.normal)


class TrayManager:
    def __init__(self, window, app, logger=None):
        self.window = window
        self.logger = logger
        self.normal_icon = make_tray_icon(False)
        self.alert_icon = make_tray_icon(True)
        self.tray = QSystemTrayIcon(self.normal_icon, app)
        self.tray.setToolTip(f"{APP_NAME} - 后台监控中")

        menu = QMenu()
        self.action_show = menu.addAction("显示主界面")
        self.action_check = menu.addAction("立即检查更新")
        menu.addSeparator()
        self.action_quit = menu.addAction("退出")
        self.action_show.triggered.connect(self.show_window)
        self.action_check.triggered.connect(window.start_poll)
        self.action_quit.triggered.connect(window.quit_app)
        self.tray.setContextMenu(menu)

        self.tray.activated.connect(self._on_activated)
        self.tray.messageClicked.connect(self.show_window)
        self.tray.show()
        self.blinker = TrayBlinker(self.tray, self.normal_icon, self.alert_icon)

    def _on_activated(self, reason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.show_window()

    def show_window(self, *args) -> None:
        self.blinker.stop()
        self.window.show_and_focus()

    def notify_new(self) -> None:
        self.blinker.start()

    def hide(self) -> None:
        self.tray.hide()
