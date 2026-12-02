# -*- coding: utf-8 -*-
"""设置页面：轮询、数据源、通知、关键词订阅与代理。"""

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFormLayout,
    QGroupBox, QLabel, QLineEdit, QMessageBox, QSpinBox, QTabWidget, QVBoxLayout, QWidget,
)

from .. import constants as C
from ..utils import set_auto_start


class SettingsDialog(QDialog):
    def __init__(self, config, parent=None):
        super().__init__(parent)
        self.config = config
        self.setWindowTitle("设置")
        self.resize(580, 520)

        root = QVBoxLayout(self)
        tabs = QTabWidget()
        tabs.addTab(self._general_tab(), "常规")
        tabs.addTab(self._source_tab(), "数据源")
        tabs.addTab(self._notify_tab(), "通知与过滤")
        tabs.addTab(self._proxy_tab(), "代理")
        root.addWidget(tabs)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

    def _general_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        group = QGroupBox("轮询与启动")
        form = QFormLayout(group)

        self.spin_interval = QSpinBox()
        self.spin_interval.setRange(C.MIN_POLL_INTERVAL, C.MAX_POLL_INTERVAL)
        self.spin_interval.setSuffix(" 分钟")
        self.spin_interval.setValue(int(self.config.get("poll_interval_minutes", 5)))
        form.addRow("轮询间隔：", self.spin_interval)

        self.cb_autostart = QCheckBox("开机自动启动（后台运行）")
        self.cb_autostart.setChecked(bool(self.config.get("auto_start", False)))
        form.addRow(self.cb_autostart)

        self.cb_minimized = QCheckBox("启动时最小化到系统托盘")
        self.cb_minimized.setChecked(bool(self.config.get("start_minimized", False)))
        form.addRow(self.cb_minimized)

        note = QLabel(
            "轮询间隔最低 1 分钟（程序强制限制）。所有接口均按官方限速要求访问，"
            "本程序不会高频请求数据源。"
        )
        note.setWordWrap(True)
        layout.addWidget(group)
        layout.addWidget(note)
        layout.addStretch(1)
        return widget

    def _source_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        group = QGroupBox("数据源开关")
        form = QFormLayout(group)

        sources = self.config.get("sources", {}) or {}
        self.cb_cve = QCheckBox("启用 CVE / NVD（官方 API，开箱可用）")
        self.cb_cve.setChecked(bool(sources.get("cve", True)))
        self.cb_cnnvd = QCheckBox("启用 CNNVD（需单位实名认证的 OpenAPI 密钥）")
        self.cb_cnnvd.setChecked(bool(sources.get("cnnvd", False)))
        self.cb_cnvd = QCheckBox("启用 CNVD（需自行配置可用的公开 RSS 地址）")
        self.cb_cnvd.setChecked(bool(sources.get("cnvd", False)))
        form.addRow(self.cb_cve)
        form.addRow(self.cb_cnnvd)
        form.addRow(self.cb_cnvd)

        self.le_nvd_key = QLineEdit(self.config.get_secret("nvd_api_key_enc"))
        self.le_nvd_key.setPlaceholderText("可选：NVD 官方免费 API Key")
        self.le_nvd_key.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("NVD API Key：", self.le_nvd_key)

        self.le_cnnvd_appid = QLineEdit(str(self.config.get("cnnvd_app_id", "")))
        form.addRow("CNNVD APP_ID：", self.le_cnnvd_appid)
        self.le_cnnvd_secret = QLineEdit(self.config.get_secret("cnnvd_app_secret_enc"))
        self.le_cnnvd_secret.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("CNNVD APP_SECRET：", self.le_cnnvd_secret)

        self.le_cnvd_rss = QLineEdit(str(self.config.get("cnvd_rss_url", "")))
        form.addRow("CNVD RSS 地址：", self.le_cnvd_rss)

        note = QLabel(
            "密钥使用 Windows DPAPI 按当前用户加密保存。"
            "CNNVD OpenAPI 仅限单位实名认证用户；CNVD 无公开 REST API，"
            "官方 rss.xml 当前不可用，程序不会使用爬虫绕过。"
        )
        note.setWordWrap(True)
        note.setStyleSheet("color:#6b7785;")
        layout.addWidget(group)
        layout.addWidget(note)
        layout.addStretch(1)
        return widget

    def _notify_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        group = QGroupBox("提醒设置")
        form = QFormLayout(group)

        self.cb_notify = QCheckBox("启用新漏洞提醒")
        self.cb_notify.setChecked(bool(self.config.get("notify_enabled", True)))
        form.addRow(self.cb_notify)

        self.combo_mode = QComboBox()
        self.combo_mode.addItem("Windows 通知中心（Toast）", "toast")
        self.combo_mode.addItem("托盘气泡（兼容性更好）", "balloon")
        current = self.config.get("notification_mode", "toast")
        idx = self.combo_mode.findData(current)
        self.combo_mode.setCurrentIndex(max(idx, 0))
        form.addRow("通知方式：", self.combo_mode)

        self.cb_keyword = QCheckBox("仅提醒包含以下关键词的漏洞（仍全部入库）")
        self.cb_keyword.setChecked(bool(self.config.get("keyword_filter_enabled", False)))
        form.addRow(self.cb_keyword)

        self.le_keywords = QLineEdit(", ".join(self.config.get("keywords", []) or []))
        self.le_keywords.setPlaceholderText("例如：nginx, windows, mysql, 华为")
        form.addRow("关键词：", self.le_keywords)
        layout.addWidget(group)
        layout.addStretch(1)
        return widget

    def _proxy_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        group = QGroupBox("网络代理（适配内网环境）")
        form = QFormLayout(group)
        proxy = self.config.get("proxy", {}) or {}

        self.cb_proxy = QCheckBox("启用代理")
        self.cb_proxy.setChecked(bool(proxy.get("enabled", False)))
        form.addRow(self.cb_proxy)

        self.combo_proxy_type = QComboBox()
        for text, value in (("HTTP", "http"), ("HTTPS", "https"), ("SOCKS5", "socks5")):
            self.combo_proxy_type.addItem(text, value)
        idx = self.combo_proxy_type.findData(proxy.get("type", "http"))
        self.combo_proxy_type.setCurrentIndex(max(idx, 0))
        form.addRow("代理类型：", self.combo_proxy_type)

        self.le_proxy_host = QLineEdit(str(proxy.get("host", "")))
        form.addRow("代理地址：", self.le_proxy_host)
        self.spin_proxy_port = QSpinBox()
        self.spin_proxy_port.setRange(0, 65535)
        self.spin_proxy_port.setValue(int(proxy.get("port") or 0))
        form.addRow("端口：", self.spin_proxy_port)
        self.le_proxy_user = QLineEdit(str(proxy.get("username", "")))
        form.addRow("用户名：", self.le_proxy_user)
        self.le_proxy_pwd = QLineEdit(str(proxy.get("password", "")))
        self.le_proxy_pwd.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("密码：", self.le_proxy_pwd)

        note = QLabel(
            "SOCKS5 代理需在打包环境中包含 requests[socks] 依赖。"
            "修改代理后，下一轮 polling 会自动使用新配置。"
        )
        note.setWordWrap(True)
        note.setStyleSheet("color:#6b7785;")
        layout.addWidget(group)
        layout.addWidget(note)
        layout.addStretch(1)
        return widget

    def _save(self) -> None:
        cfg = self.config
        cfg.set("poll_interval_minutes", self.spin_interval.value())
        cfg.set("sources", {
            "cve": self.cb_cve.isChecked(),
            "cnvd": self.cb_cnvd.isChecked(),
            "cnnvd": self.cb_cnnvd.isChecked(),
        })
        cfg.set("auto_start", self.cb_autostart.isChecked())
        cfg.set("start_minimized", self.cb_minimized.isChecked())

        cfg.set_secret("nvd_api_key_enc", self.le_nvd_key.text().strip())
        cfg.set("cnnvd_app_id", self.le_cnnvd_appid.text().strip())
        cfg.set_secret("cnnvd_app_secret_enc", self.le_cnnvd_secret.text().strip())
        cfg.set("cnvd_rss_url", self.le_cnvd_rss.text().strip() or C.DEFAULT_CNVD_RSS_URL)

        cfg.set("notify_enabled", self.cb_notify.isChecked())
        cfg.set("notification_mode", self.combo_mode.currentData())
        cfg.set("keyword_filter_enabled", self.cb_keyword.isChecked())
        cfg.set("keywords", [
            k.strip() for k in self.le_keywords.text().split(",") if k.strip()
        ])

        cfg.set("proxy", {
            "enabled": self.cb_proxy.isChecked(),
            "type": self.combo_proxy_type.currentData(),
            "host": self.le_proxy_host.text().strip(),
            "port": self.spin_proxy_port.value(),
            "username": self.le_proxy_user.text().strip(),
            "password": self.le_proxy_pwd.text(),
        })
        cfg.save()

        ok, message = set_auto_start(self.cb_autostart.isChecked())
        if not ok:
            QMessageBox.information(self, "开机自启动", message)
        self.accept()
