# -*- coding: utf-8 -*-
"""补丁查询对话框：手动点击后才发起外部请求，异步执行不阻塞主程序。"""

import html

from PyQt6.QtCore import QThread, pyqtSignal
from PyQt6.QtWidgets import QDialog, QLabel, QPushButton, QTextBrowser, QVBoxLayout

from ..utils import open_url


class PatchWorker(QThread):
    result_ready = pyqtSignal(list)

    def __init__(self, lookup, vul_id, vendor, product, parent=None):
        super().__init__(parent)
        self.lookup = lookup
        self.vul_id = vul_id
        self.vendor = vendor
        self.product = product

    def run(self):  # noqa: D102
        self.result_ready.emit(self.lookup.lookup(self.vul_id, self.vendor, self.product))


class PatchDialog(QDialog):
    def __init__(self, vulnerability, config, http, logger, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"厂商补丁状态 - {vulnerability.vul_id}")
        self.resize(650, 500)
        self.vulnerability = vulnerability

        layout = QVBoxLayout(self)
        tip = QLabel(
            "仅在点击【开始查询】后请求外部官方接口；每个域名请求间隔不低于 5 秒。"
            "查询失败不影响主程序预警功能。"
        )
        tip.setWordWrap(True)
        layout.addWidget(tip)

        self.browser = QTextBrowser()
        self.browser.setOpenExternalLinks(True)
        self.browser.setHtml(
            f"<p>漏洞：<b>{html.escape(vulnerability.vul_id)}</b></p>"
            "<p>尚未发起查询。</p>"
        )
        layout.addWidget(self.browser, 1)

        self.btn_query = QPushButton("开始查询")
        self.btn_query.clicked.connect(self.start_query)
        layout.addWidget(self.btn_query)

        from ..patch.patch_lookup import PatchLookup

        self.worker = PatchWorker(
            PatchLookup(http, logger), vulnerability.vul_id,
            vulnerability.vendor, vulnerability.product, self,
        )
        self.worker.result_ready.connect(self.render_results)

    def start_query(self) -> None:
        if self.worker.isRunning():
            return
        self.btn_query.setEnabled(False)
        self.btn_query.setText("查询中，请稍候...")
        self.browser.setHtml("<p>正在查询官方数据源，可能需要数秒...</p>")
        self.worker.start()

    def render_results(self, results: list) -> None:
        self.btn_query.setEnabled(True)
        self.btn_query.setText("重新查询")
        if not results:
            self.browser.setHtml("<p>没有查询到结果。</p>")
            return

        def yes_no(value) -> str:
            if value is None:
                return "未明确（请查看官方公告）"
            return "是" if value else "否"

        parts = []
        for result in results:
            parts.append(
                "<div style='border:1px solid #dce3ea;background:#ffffff;"
                "padding:8px;margin-bottom:8px;border-radius:3px'>"
                f"<h4 style='margin:0 0 6px 0;color:#2f6f9f'>{html.escape(result.source)}</h4>"
            )
            if result.error:
                parts.append(f"<p style='color:#b9770e'>{html.escape(result.error)}</p>")
            else:
                parts.append(
                    "<table cellpadding='3'>"
                    f"<tr><td>厂商是否确认</td><td>{yes_no(result.confirmed)}</td></tr>"
                    f"<tr><td>补丁是否发布</td><td>{yes_no(result.patched)}</td></tr>"
                    f"<tr><td>修复版本</td><td>{html.escape(result.fixed_versions or '未提供')}</td></tr>"
                    f"</table><p>{html.escape(result.summary)}</p>"
                )
                if result.official_url.startswith(("http://", "https://")):
                    url = html.escape(result.official_url)
                    parts.append(f"<p><a href='{url}'>打开官方公告</a></p>")
            parts.append("</div>")
        self.browser.setHtml("".join(parts))
