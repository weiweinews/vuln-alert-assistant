# -*- coding: utf-8 -*-
"""关于页面：版本、数据源说明与合规声明。"""

from PyQt6.QtWidgets import QDialog, QTextBrowser, QVBoxLayout

from .. import constants as C


class AboutDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"关于 {C.APP_NAME}")
        self.resize(620, 460)
        layout = QVBoxLayout(self)
        browser = QTextBrowser()
        browser.setOpenExternalLinks(True)
        browser.setHtml(self._html())
        layout.addWidget(browser)

    @staticmethod
    def _html() -> str:
        notes = "".join(
            f"<li><b>{name}</b>：{desc}</li>"
            for name, desc in C.SOURCE_NOTES.items()
        )
        return f"""
        <h2>{C.APP_NAME} v{C.APP_VERSION}</h2>
        <p>Windows 平台漏洞实时监控工具。后台静默运行，发现新漏洞时通过系统通知中心提醒。</p>
        <h3>数据源说明</h3>
        <ul>{notes}</ul>
        <h3>合规声明</h3>
        <p>本程序仅调用各平台公开、官方的接口或用户自行配置的公开 RSS 地址，
        不登录、不绕过鉴权、不破解接口、不进行高频抓取。轮询间隔最低 1 分钟，
        厂商补丁查询仅在用户手动点击时发起。</p>
        <p>{C.NVD_NOTICE}</p>
        <p style="color:#6b7785">数据与公告版权归各数据源平台所有。本工具仅供安全运维参考，
        修复决策请以厂商官方公告为准。</p>
        """
