# -*- coding: utf-8 -*-
"""漏洞数据模型。

使用 dataclass 在数据库行与业务对象之间转换，避免在各模块间传递裸字典。
"""

from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Optional, Dict, Any


@dataclass
class Vulnerability:
    vul_id: str
    source: str
    title: str = ""
    severity: str = "未知"
    published: str = ""            # 本地时间字符串 YYYY-MM-DD HH:MM:SS
    vendor: str = ""
    product: str = ""
    description: str = ""
    scope: str = ""                # 影响范围
    cause: str = ""                # 漏洞原理（若官方数据提供）
    fix_solution: str = ""         # 官方修复方案
    mitigation: str = ""           # 缓解措施
    reference_url: str = ""        # 官方参考链接
    detail_url: str = ""           # 详情页链接
    is_read: int = 0
    created_at: str = ""
    raw_json: str = ""             # 原始字段，便于排查解析问题

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_row(row) -> "Vulnerability":
        d = dict(row)
        d.pop("rowid", None)
        allowed = {f.name for f in Vulnerability.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return Vulnerability(**{k: v for k, v in d.items() if k in allowed})

    def keyword_text(self) -> str:
        """用于关键词订阅匹配的合并文本。"""
        return " ".join([
            self.vul_id, self.title, self.vendor, self.product,
            self.description, self.scope,
        ]).lower()


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def parse_iso_time(value: Optional[str], assume_utc: bool = False) -> str:
    """把官方 ISO-8601 时间转换为本地时间字符串，失败返回空串。

    NVD API 返回的时间形如 ``2026-12-03T01:17:55.133``——不带 Z 或时区偏移，
    但它实际是 UTC。对这类数据源传 ``assume_utc=True``，把无时区字符串按 UTC
    解析后再转本地；带时区标识的字符串始终按标识转换。
    """
    if not value:
        return ""
    try:
        v = value.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(v)
        if dt.tzinfo is None and assume_utc:
            dt = dt.replace(tzinfo=timezone.utc)
        if dt.tzinfo is not None:
            dt = dt.astimezone()
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError):
        return value[:19] if len(value) >= 19 else value


@dataclass
class FetchResult:
    """单次数据源拉取结果，用于统计与界面状态提示。"""
    source: str
    items: list = field(default_factory=list)
    ok: bool = True
    message: str = ""
    skipped: bool = False


@dataclass
class PatchResult:
    """厂商补丁查询结果。"""
    source: str
    vendor: str = ""
    confirmed: Optional[bool] = None      # 厂商是否确认
    patched: Optional[bool] = None        # 补丁是否发布
    fixed_versions: str = ""
    summary: str = ""
    official_url: str = ""
    error: str = ""
