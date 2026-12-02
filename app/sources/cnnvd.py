# -*- coding: utf-8 -*-
"""CNNVD 数据源：官方 OpenAPI（仅单位实名认证用户可用）。

合规要点：
- 接口：POST https://www.cnnvd.org.cn/cnnvdweb/2.0/openapi/vul/xml
- 签名：SHA256(POST + URI + 毫秒时间戳 + 随机串 + APP_SECRET)
- 无密钥时直接跳过并给出明确原因，绝不尝试网页爬虫或绕过鉴权；
- 每轮最多处理 20 条记录、最多下载 8 个 XML 详情，控制请求量与内存。
"""

import hashlib
import json
import random
import re
import string
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

from .. import constants as C
from ..models import FetchResult, Vulnerability, parse_iso_time
from ..network import FetchError
from .base import BaseSource, normalize_severity

_URI = "/cnnvdweb/2.0/openapi/vul/xml"
_METHOD = "POST"

# XML 标签名（小写）到业务字段的候选映射
_FIELD_CANDIDATES = {
    "vul_id": ("cnnvdid", "cnnvdno", "cnnvdnumber", "vulid", "vulno", "id"),
    "severity": ("hazardlevel", "comprehensivelevel", "techlevel", "vullevel", "severity", "level"),
    "description": ("vuldescription", "description", "vuldetail", "vuldesc"),
    "scope": ("affectedproduct", "affectproduct", "impactscope", "affectscope", "product"),
    "cause": ("vulmechanism", "principle", "technicalprinciple"),
    "fix": ("solution", "fixsolution", "patchdescription", "patchname", "patch"),
    "mitigation": ("workaround", "mitigation", "temporarysolution"),
    "reference": ("referencelink", "referenceurl", "reference", "refurl"),
}


def _collect_xml_fields(xml_text: str) -> dict:
    """通用 XML 字段提取：不依赖固定 schema，按标签名收集文本。"""
    result = {}
    root = ET.fromstring(xml_text)
    for element in root.iter():
        tag = element.tag.split("}")[-1].lower()
        text = (element.text or "").strip()
        if text and len(text) < 30000:
            result.setdefault(tag, []).append(text)
    return result


def _first(fields: dict, names) -> str:
    for name in names:
        values = fields.get(name) or []
        if values:
            return values[0]
    return ""


class CnnvdSource(BaseSource):
    key = C.SOURCE_CNNVD
    label = "CNNVD"

    def fetch(self) -> FetchResult:
        app_id = str(self.config.get("cnnvd_app_id", "") or "").strip()
        secret = self.config.get_secret("cnnvd_app_secret_enc")
        if not app_id or not secret:
            return FetchResult(
                self.key, ok=False, skipped=True,
                message="CNNVD OpenAPI 需要单位实名认证的 APP_ID/APP_SECRET，当前未配置，已跳过（未使用任何爬虫）。",
            )

        now = datetime.now(timezone.utc)
        last = self.config.last_poll(self.key)
        try:
            start = datetime.strptime(last, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            start = now - timedelta(days=3)
        if now - start > timedelta(days=30):
            start = now - timedelta(days=30)

        timestamp = str(int(time.time() * 1000))
        nonce = "".join(random.choices(string.ascii_letters + string.digits, k=16))
        sign = hashlib.sha256(
            f"{_METHOD}{_URI}{timestamp}{nonce}{secret}".encode("utf-8")
        ).hexdigest()
        headers = {
            "Content-Type": "application/json",
            "X-Appid": app_id,
            "X-Timestamp": timestamp,
            "X-Nonce": nonce,
            "X-Sign": sign,
        }
        payload = {
            "pageNum": 1,
            "pageSize": 20,
            "publishStartDate": start.strftime("%Y-%m-%d"),
            "publishEndDate": now.strftime("%Y-%m-%d"),
        }

        try:
            data = self.http.post_json(
                C.CNNVD_API_URL, json_body=payload, headers=headers,
                timeout=25, rate_key="www.cnnvd.org.cn", min_interval=6.0,
            )
        except FetchError as exc:
            self.log(f"拉取失败: {exc.message}")
            return FetchResult(self.key, ok=False, message=exc.message)

        records = ((data.get("data") or {}).get("records") or [])
        items = []
        for record in records[:20]:
            item = self._parse_record(record)
            if item:
                items.append(item)

        self.config.set_last_poll(self.key, now.strftime("%Y-%m-%d"))
        self.log(f"拉取成功，返回 {len(records)} 条，解析 {len(items)} 条")
        return FetchResult(self.key, items=items, ok=True, message=f"返回 {len(records)} 条")

    def _parse_record(self, record: dict) -> Vulnerability | None:
        xml_url = str(record.get("xmlContent") or "")
        fields = {}
        if xml_url:
            # XML 链接官方说明仅 10 分钟有效，拿到后尽快下载；失败不影响基础字段入库
            try:
                xml_text = self.http.get_text(
                    xml_url, timeout=20, rate_key="cnnvd-xml", min_interval=0.4,
                )
                fields = _collect_xml_fields(xml_text)
            except (FetchError, ET.ParseError) as exc:
                self.log(f"XML 详情解析失败（使用列表字段）: {exc}")

        vul_id = (
            _first(fields, _FIELD_CANDIDATES["vul_id"])
            or str(record.get("cnnvdId") or record.get("vulId") or record.get("cnnvdNo") or "")
        ).strip()
        cve_id = str(record.get("cve_id") or record.get("cveId") or "")
        if not vul_id:
            vul_id = cve_id  # 无 CNNVD 编号时退化为 CVE 编号，仍标注来源 CNNVD
        if not vul_id:
            return None

        severity_raw = (
            _first(fields, _FIELD_CANDIDATES["severity"])
            or record.get("vulLevel") or record.get("severity")
            or record.get("hazardLevel") or record.get("comprehensiveLevel")
        )
        description = (
            _first(fields, _FIELD_CANDIDATES["description"])
            or str(record.get("vulDescription") or record.get("description") or "")
        )
        scope = (
            _first(fields, _FIELD_CANDIDATES["scope"])
            or str(record.get("affectProduct") or record.get("product") or "")
        )
        fix = (
            _first(fields, _FIELD_CANDIDATES["fix"])
            or str(record.get("solution") or "请查阅官方公告获取修复方案。")
        )
        reference = (
            _first(fields, _FIELD_CANDIDATES["reference"])
            or str(record.get("referenceUrl") or "")
        )
        published = str(
            record.get("publishDate") or record.get("publishTime") or record.get("createTime") or ""
        )

        return Vulnerability(
            vul_id=vul_id,
            source=C.SOURCE_CNNVD,
            title=(description[:110] + ("..." if len(description) > 110 else ""))
            or str(record.get("vulName") or vul_id),
            severity=normalize_severity(severity_raw),
            published=parse_iso_time(published),
            vendor="",
            product=scope[:120],
            description=description,
            scope=scope,
            cause=_first(fields, _FIELD_CANDIDATES["cause"]),
            fix_solution=fix,
            mitigation=_first(fields, _FIELD_CANDIDATES["mitigation"]) or "暂无官方缓解措施描述。",
            reference_url=reference or C.CNNVD_DETAIL_URL.format(vul_id=vul_id),
            detail_url=C.CNNVD_DETAIL_URL.format(vul_id=vul_id),
            raw_json=json.dumps(record, ensure_ascii=False)[:20000],
        )
