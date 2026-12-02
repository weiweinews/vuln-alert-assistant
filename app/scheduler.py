# -*- coding: utf-8 -*-
"""后台轮询调度（工作线程）。

轮询定时器由主窗口的 QTimer 驱动；本线程只负责一次拉取，
执行完即退出，避免常驻线程占用资源，也便于程序快速退出。
"""

from PyQt6.QtCore import QThread, pyqtSignal

from .models import FetchResult
from .sources import CnvdSource, CnnvdSource, NvdSource


class PollWorker(QThread):
    # all_new: 全部新增；notify_new: 通过关键词过滤、需要提醒的新增
    new_items = pyqtSignal(list, list)
    # source: 源标识; message: 状态描述; ok: 是否成功; skipped: 是否因未配置/未启用而跳过
    source_status = pyqtSignal(str, str, bool, bool)
    all_done = pyqtSignal()

    def __init__(self, config, db, http, logger, parent=None):
        super().__init__(parent)
        self.config = config
        self.db = db
        self.http = http
        self.logger = logger

    def run(self):  # noqa: D102
        try:
            adapters = []
            if self.config.source_enabled("cve"):
                adapters.append(NvdSource(self.config, self.http, self.logger))
            if self.config.source_enabled("cnnvd"):
                adapters.append(CnnvdSource(self.config, self.http, self.logger))
            if self.config.source_enabled("cnvd"):
                adapters.append(CnvdSource(self.config, self.http, self.logger))

            if not adapters:
                self.source_status.emit("", "未启用任何数据源，请在设置中开启。", False, True)
                return

            for adapter in adapters:
                try:
                    result = adapter.fetch()
                except Exception as exc:  # 任何适配器异常都不能影响主程序
                    if self.logger:
                        self.logger.exception("[%s] 未预期错误", adapter.label)
                    result = FetchResult(adapter.key, ok=False, message=f"未预期错误: {exc}")

                if result.skipped:
                    self.db.add_fetch_log(adapter.key, "SKIP", result.message, 0)
                    self.source_status.emit(adapter.key, result.message, True, True)
                elif not result.ok:
                    self.db.add_fetch_log(adapter.key, "FAIL", result.message, 0)
                    self.source_status.emit(adapter.key, result.message, False, False)
                else:
                    added = self.db.upsert_many(result.items)
                    notify_items = self._apply_keyword_filter(added)
                    self.db.add_fetch_log(adapter.key, "OK", result.message, len(added))
                    self.source_status.emit(adapter.key, result.message, True, False)
                    if added:
                        self.new_items.emit(added, notify_items)
        finally:
            self.all_done.emit()

    def _apply_keyword_filter(self, items: list) -> list:
        """关键词只影响推送，不影响本地入库。"""
        if not self.config.get("keyword_filter_enabled", False):
            return list(items)
        keywords = [
            str(k).strip().lower()
            for k in (self.config.get("keywords", []) or [])
            if str(k).strip()
        ]
        if not keywords:
            return list(items)
        return [
            item for item in items
            if any(kw in item.keyword_text() for kw in keywords)
        ]
