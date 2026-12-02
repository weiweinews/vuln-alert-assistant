# -*- coding: utf-8 -*-
"""数据源适配器基类与通用工具。"""

from typing import Any

from ..constants import (
    SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_LOW, SEVERITY_MEDIUM, SEVERITY_UNKNOWN,
)
from ..models import FetchResult


class BaseSource:
    key = ""
    label = ""

    def __init__(self, config, http, logger=None):
        self.config = config
        self.http = http
        self.logger = logger

    def fetch(self) -> FetchResult:  # pragma: no cover - 由子类实现
        raise NotImplementedError

    def log(self, message: str) -> None:
        if self.logger:
            self.logger.info("[%s] %s", self.label, message)


def normalize_severity(value: Any) -> str:
    """把各平台的危害等级统一为四档 + 未知。"""
    text = str(value or "").strip().upper()
    if text in ("CRITICAL", "超危", "严重", "URGENT") or "CRITICAL" in text:
        return SEVERITY_CRITICAL
    if text in ("HIGH", "高危", "高") or "HIGH" in text:
        return SEVERITY_HIGH
    if text in ("MEDIUM", "MODERATE", "中危", "中") or "MEDIUM" in text:
        return SEVERITY_MEDIUM
    if text in ("LOW", "低危", "低") or "LOW" in text:
        return SEVERITY_LOW
    return SEVERITY_UNKNOWN
