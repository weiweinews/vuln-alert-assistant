# -*- coding: utf-8 -*-
"""按需补全 NVD 历史数据（用户手动触发，非后台自动轮询）。

与增量轮询的区别：
- 增量轮询只拉"上次水位之后"的新漏洞；本模块拉"指定回溯范围到库内最早记录"的缺口；
- 不动 last_poll 水位，避免影响正常轮询；
- 入库但不发通知，历史数据不算"新发布"，避免通知轰炸；
- 按 120 天分片（NVD 官方建议单次窗口不超过 120 天），每片分页拉完；
- 所有请求复用 HttpClient 的域名限速与代理配置，与增量轮询共享限速器；
- 支持中途取消（在页边界检查标志位，最多等当前请求返回）。
"""

from datetime import datetime, timedelta, timezone

from PyQt6.QtCore import QThread, pyqtSignal

from . import constants as C
from .network import FetchError
from .sources.nvd import NvdSource, _iso_utc

SEGMENT_DAYS = 120  # 官方建议单次查询窗口上限


class HistoryWorker(QThread):
    """分片补全历史；结果直接入库，通过信号回报进度。"""

    # done_segments, total_segments, added_so_far, detail
    progress = pyqtSignal(int, int, int, str)
    # ok, added_total, message
    finished = pyqtSignal(bool, int, str)

    def __init__(self, config, db, http, logger, days: int, parent=None):
        super().__init__(parent)
        self.config = config
        self.db = db
        self.http = http
        self.logger = logger
        self.days = max(1, int(days))
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def _log(self, msg: str) -> None:
        if self.logger:
            self.logger.info("[历史补全] %s", msg)

    def run(self) -> None:  # noqa: D102
        try:
            self._run()
        except Exception as exc:  # 任何异常都不能使主程序崩溃
            message = getattr(exc, "message", str(exc))
            if self.logger:
                self.logger.exception("[历史补全] 未预期错误")
            self.finished.emit(False, 0, f"未预期错误: {message}")

    def _run(self) -> None:
        # 目标起点（本地时间），回溯天数由用户选择
        local_now = datetime.now()
        target_start = local_now - timedelta(days=self.days)

        # 库内最早的 CVE 发布时间（本地时间字符串，字典序即时间序）
        earliest = self.db.earliest_published(C.SOURCE_CVE)
        # 已覆盖到目标起点之前 => 无需拉取
        if earliest and earliest[:19] <= target_start.strftime("%Y-%m-%d %H:%M:%S"):
            self.finished.emit(True, 0, f"库内最早记录为 {earliest[:10]}，已覆盖所选范围，无需补全。")
            return

        gap_end = (
            datetime.strptime(earliest[:19], "%Y-%m-%d %H:%M:%S")
            if earliest else local_now
        )
        if gap_end <= target_start:
            self.finished.emit(True, 0, "所选范围内没有需要补全的缺口。")
            return

        # 按 120 天分片，从旧到新
        segments = []
        cursor = target_start
        while cursor < gap_end:
            next_end = min(cursor + timedelta(days=SEGMENT_DAYS), gap_end)
            segments.append((cursor, next_end))
            cursor = next_end
        total_segments = len(segments)
        self._log(f"回溯 {self.days} 天，需补 {total_segments} 个时间段（{target_start:%Y-%m-%d} ~ {gap_end:%Y-%m-%d}）")

        api_key = self.config.get_secret("nvd_api_key_enc")
        headers = {"apiKey": api_key} if api_key else None
        min_interval = 1.6 if api_key else 6.2
        source = NvdSource(self.config, self.http, self.logger)
        added_total = 0

        for idx, (seg_start, seg_end) in enumerate(segments, 1):
            if self._cancelled:
                self.finished.emit(False, added_total, "已取消，已完成部分已保存。")
                return

            # UTC 时间传给 NVD API；东八区本地时间减 8 小时
            utc_start = seg_start.astimezone(timezone.utc)
            utc_end = seg_end.astimezone(timezone.utc)
            params = {
                "pubStartDate": _iso_utc(utc_start),
                "pubEndDate": _iso_utc(utc_end),
                "resultsPerPage": 2000,
                "startIndex": 0,
            }
            offset = 0
            total = 0
            while True:
                if self._cancelled:
                    self.finished.emit(False, added_total, "已取消，已完成部分已保存。")
                    return
                try:
                    data = self.http.get_json(
                        C.NVD_API_URL, params=params, headers=headers,
                        timeout=25, rate_key="services.nvd.nist.gov",
                        min_interval=min_interval,
                    )
                except FetchError as exc:
                    # 单个分片失败不影响已完成部分；记录后继续下一个分片
                    self._log(f"分片 {idx}/{total_segments} 拉取失败: {exc.message}")
                    if self.logger:
                        self.logger.warning("[历史补全] 分片 %d 失败: %s", idx, exc.message)
                    break

                batch = data.get("vulnerabilities", []) or []
                total = int(data.get("totalResults", 0) or 0)
                items = []
                for entry in batch:
                    item = source._parse_entry(entry.get("cve", {}) or {})
                    if item:
                        items.append(item)
                added = self.db.upsert_many(items)  # 只入库，不发通知
                added_total += len(added)
                offset += len(batch)
                self.progress.emit(
                    idx, total_segments, added_total,
                    f"时间段 {idx}/{total_segments}：{seg_start:%Y-%m-%d} ~ {seg_end:%Y-%m-%d} "
                    f"· 命中 {total} · 已处理 {offset} · 新增 {added_total}",
                )
                if not batch or offset >= total:
                    break
                params["startIndex"] = offset

        self._log(f"补全完成，新增 {added_total} 条")
        self.finished.emit(True, added_total, f"补全完成，新增 {added_total} 条漏洞历史记录。")
