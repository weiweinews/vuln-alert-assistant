# -*- coding: utf-8 -*-
"""历史数据补全对话框：选择回溯范围、显示进度、支持取消。

提示：NVD 无 API Key 时限速 5 次/30 秒，补全一年数据通常需要数十分钟；
程序在页边界检查取消标志，点击取消后已完成部分保留，不会丢失。
"""

from PyQt6.QtWidgets import (
    QComboBox, QDialog, QDialogButtonBox, QLabel, QProgressBar, QVBoxLayout,
)

from ..history import HistoryWorker


class HistoryDialog(QDialog):
    def __init__(self, config, db, http, logger, parent=None):
        super().__init__(parent)
        self.setWindowTitle("补全 NVD 历史数据")
        self.setMinimumWidth(480)
        self.config = config
        self.db = db
        self.http = http
        self.logger = logger
        self.worker = None

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(
            "程序默认只拉取最近 7 天的新增漏洞。\n"
            "选择回溯范围，从库内最早记录往前补齐历史（重复数据自动去重）。"
        ))

        layout.addWidget(QLabel("回溯范围："))
        self.combo_range = QComboBox()
        for text, days in (
            ("最近 30 天", 30),
            ("最近 90 天", 90),
            ("最近 1 年", 365),
            ("最近 3 年（数据量较大，耗时较长）", 1095),
            ("全部历史（1999 年至今，可能需要数小时）", 10000),
        ):
            self.combo_range.addItem(text, days)
        self.combo_range.setCurrentIndex(1)  # 默认 90 天
        layout.addWidget(self.combo_range)

        self.label_hint = QLabel(
            "预计耗时：约 5~15 分钟（取决于网络与是否配置 NVD API Key）。"
        )
        self.label_hint.setWordWrap(True)
        layout.addWidget(self.label_hint)
        self.combo_range.currentIndexChanged.connect(self._update_hint)

        self.progress = QProgressBar()
        self.progress.setValue(0)
        layout.addWidget(self.progress)

        self.label_status = QLabel("尚未开始。")
        self.label_status.setWordWrap(True)
        layout.addWidget(self.label_status)

        self.buttons = QDialogButtonBox()
        self.btn_start = self.buttons.addButton("开始补全", QDialogButtonBox.ButtonRole.AcceptRole)
        self.btn_cancel = self.buttons.addButton("取消", QDialogButtonBox.ButtonRole.RejectRole)
        self.btn_close = self.buttons.addButton("关闭", QDialogButtonBox.ButtonRole.RejectRole)
        self.btn_close.setEnabled(False)
        self.buttons.accepted.connect(self.start)
        self.buttons.rejected.connect(self._on_reject)
        layout.addWidget(self.buttons)

        self._running = False

    def _update_hint(self) -> None:
        days = int(self.combo_range.currentData())
        if days <= 30:
            hint = "预计耗时：约 1~3 分钟。"
        elif days <= 90:
            hint = "预计耗时：约 5~15 分钟（取决于网络与是否配置 NVD API Key）。"
        elif days <= 365:
            hint = "预计耗时：约 30~60 分钟。建议先在设置中填入免费 NVD API Key 以提速。"
        else:
            hint = "预计耗时：数小时。建议配置 NVD API Key，并保持程序开启；可随时取消，已完成部分不会丢失。"
        self.label_hint.setText(hint)

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self.btn_start.setEnabled(False)
        self.btn_cancel.setEnabled(True)
        self.btn_close.setEnabled(False)
        self.combo_range.setEnabled(False)
        self.progress.setValue(0)
        self.label_status.setText("正在连接 NVD 官方 API...")

        days = int(self.combo_range.currentData())
        self.worker = HistoryWorker(self.config, self.db, self.http, self.logger, days, self)
        self.worker.progress.connect(self.on_progress)
        self.worker.finished.connect(self.on_finished)
        self.worker.start()

    def _on_reject(self) -> None:
        """取消按钮：运行中则请求停止，否则关闭对话框。"""
        if self._running and self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.label_status.setText("正在取消，等待当前请求返回...")
            self.btn_cancel.setEnabled(False)
        else:
            self.reject()

    def on_progress(self, done: int, total: int, added: int, detail: str) -> None:
        if total > 0:
            self.progress.setMaximum(total)
            self.progress.setValue(done)
        self.label_status.setText(detail)

    def on_finished(self, ok: bool, added: int, message: str) -> None:
        self._running = False
        self.progress.setValue(self.progress.maximum())
        self.label_status.setText(message)
        self.btn_start.setEnabled(True)
        self.btn_cancel.setEnabled(False)
        self.btn_close.setEnabled(True)
        self.combo_range.setEnabled(True)

    def closeEvent(self, event) -> None:
        if self._running and self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.worker.wait(3000)
        event.accept()
