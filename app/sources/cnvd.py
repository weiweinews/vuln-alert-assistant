# -*- coding: utf-8 -*-
"""CNVD 数据源：公开 RSS（如用户自行配置了可用地址）。

重要限制（不隐瞒）：
- CNVD 没有面向公众的 REST API；官方 rss.xml 实测返回 HTTP 521；
- 批量数据需登录网站下载，全量接口需向 CNVD 秘书处申请；
- 本模块只解析用户配置的公开 RSS 地址，请求间隔不低于 60 秒，
  不登录、不破解、不绕反爬，失败时明确提示而不是崩溃。
"""

import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from .. import constants as C
from ..models import FetchResult, Vulnerability
from ..network import FetchError
from .base import BaseSource, normalize_severity

_TAG_RE = re.compile(r"<[^>]+>")
_CNVD_ID_RE = re.compile(r"CNVD-\d{4}-\d+", re.IGNORECASE)
_CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def _strip_html(text: str) -> str:
    return re.sub(r"\s+", " ", _TAG_RE.sub("", text or "")).strip()


class CnvdSource(BaseSource):
    key = C.SOURCE_CNVD
    label = "CNVD"

    def fetch(self) -> FetchResult:
        url = str(self.config.get("cnvd_rss_url", "") or C.DEFAULT_CNVD_RSS_URL).strip()
        try:
            xml_text = self.http.get_text(
                url, timeout=20, rate_key="cnvd.org.cn", min_interval=60.0,
            )
        except FetchError as exc:
            message = (
                f"CNVD 无公开 REST API，且配置的 RSS 当前不可用（{exc.message}）。"
                "可在设置中更换可用的公开 RSS 地址，或更换为 CVE/CNNVD 数据源。"
            )
            self.log(message)
            return FetchResult(self.key, ok=False, message=message)

        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as exc:
            message = f"CNVD RSS 解析失败（地址可能已失效或返回非 XML）: {exc}"
            self.log(message)
            return FetchResult(self.key, ok=False, message=message)

        items = []
        for entry in root.findall(".//item")[:30]:
            item = self._parse_entry(entry)
            if item:
                items.append(item)

        if not items:
            message = "CNVD RSS 可访问，但未解析到漏洞条目（可能地址已变更或内容为空）。"
            self.log(message)
            return FetchResult(self.key, ok=False, message=message)

        self.log(f"RSS 解析成功，共 {len(items)} 条")
        return FetchResult(self.key, items=items, ok=True, message=f"RSS 解析 {len(items)} 条")

    def _parse_entry(self, entry: ET.Element) -> Vulnerability | None:
        def text_of(tag: str) -> str:
            node = entry.find(tag)
            return (node.text or "").strip() if node is not None else ""

        title_raw = _strip_html(text_of("title"))
        description = _strip_html(text_of("description"))
        content = f"{title_raw} {description}"

        id_match = _CNVD_ID_RE.search(content)
        if not id_match:
            return None
        vul_id = id_match.group(0).upper()
        cve_match = _CVE_ID_RE.search(content)

        severity = normalize_severity(
            next((s for s in ("超危", "高危", "中危", "低危") if s in content), "")
        )

        published = ""
        pub_text = text_of("pubDate")
        if pub_text:
            try:
                dt = parsedate_to_datetime(pub_text)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                published = dt.astimezone().strftime("%Y-%m-%d %H:%M:%S")
            except (ValueError, TypeError):
                published = pub_text[:32]

        link = text_of("link") or C.CNVD_DETAIL_URL.format(vul_id=vul_id)
        reference = link
        if cve_match:
            reference += " ; https://nvd.nist.gov/vuln/detail/" + cve_match.group(0)

        return Vulnerability(
            vul_id=vul_id,
            source=C.SOURCE_CNVD,
            title=title_raw[:160] or vul_id,
            severity=severity,
            published=published,
            product=title_raw[:120],
            description=description,
            scope=description[:200],
            fix_solution="请查阅 CNVD 官方通告获取解决方案。",
            mitigation="暂无官方缓解措施描述。",
            reference_url=reference,
            detail_url=link,
            raw_json=content[:5000],
        )
