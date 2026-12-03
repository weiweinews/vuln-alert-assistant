# -*- coding: utf-8 -*-
"""CVE 数据源：NVD 官方 CVE API 2.0。

合规要点：
- 只使用官方免费 REST API，不抓取网页；
- 无 API Key 时限速 5 次/30 秒，本实现每次请求间隔不低于 6.2 秒；
- 单页取官方上限 2000 条，无 Key 每轮最多 3 页、有 Key 最多 10 页；
- 按发布时间增量拉取：窗口内未取完时，把固定窗口与分页 offset 落盘，
  下一轮从 offset 继续，避免反复拉取同一批数据（旧版曾因此只入库前 400 条）；
- 请求失败时进度回退到本轮起点（而非当前页），避免已解析但未入库的数据丢失；
  重复拉取由数据库去重保证。
"""

import json
import re
from datetime import datetime, timedelta, timezone

from .. import constants as C
from ..models import FetchResult, Vulnerability, parse_iso_time
from ..network import FetchError
from .base import BaseSource, normalize_severity

_CPE_RE = re.compile(r"cpe:2\.3:[^:]+:([^:*]+):([^:*]+):")


def _iso_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def _parse_cpe(criteria: str):
    """从 CPE 2.3 字符串中提取厂商与产品。"""
    match = _CPE_RE.match(criteria or "")
    if not match:
        return "", ""
    return match.group(1).replace("_", " "), match.group(2).replace("_", " ")


class NvdSource(BaseSource):
    key = C.SOURCE_CVE
    label = "CVE / NVD"

    def fetch(self) -> FetchResult:
        api_key = self.config.get_secret("nvd_api_key_enc")
        headers = {"apiKey": api_key} if api_key else None
        min_interval = 1.6 if api_key else 6.2
        # NVD 官方允许 resultsPerPage 最大 2000；无 Key 每轮 3 页（约 6000 条），
        # 有 Key 每轮 10 页。单轮控制在数十秒内，兼顾补齐速度与时限。
        page_size = 2000
        max_pages = 10 if api_key else 3

        now = datetime.now(timezone.utc)
        # 续拉状态：固定窗口 + 已处理的偏移量。必须落盘，重启后仍可接着拉。
        state_key = "cve_fetch_state"
        state = self.config.get(state_key) or {}

        def _parse_iso(value) -> datetime | None:
            try:
                return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            except (ValueError, TypeError):
                return None

        start = _parse_iso(state.get("start")) if state else None
        end = _parse_iso(state.get("end")) if state else None
        try:
            offset = max(int(state.get("offset", 0)), 0) if state else 0
        except (ValueError, TypeError):
            offset = 0

        # 没有续拉状态则开启新窗口：首次回看 7 天，任何情况下不超过 30 天
        if start is None or end is None:
            start = _parse_iso(self.config.last_poll(self.key)) or (now - timedelta(days=7))
            if now - start > timedelta(days=30):
                start = now - timedelta(days=30)
            end = now
            offset = 0

        params = {
            "pubStartDate": _iso_utc(start),
            "pubEndDate": _iso_utc(end),
            "resultsPerPage": page_size,
            "startIndex": offset,
        }

        items = []
        total = 0
        complete = False
        # 本轮起点：失败时回退到这里，让下一轮重拉本轮所有页。
        # 只回退到"当前页"会丢掉本轮前面已解析、但因整体失败未入库的数据。
        round_start_offset = offset
        try:
            for _page in range(max_pages):
                data = self.http.get_json(
                    C.NVD_API_URL, params=params, headers=headers,
                    timeout=25, rate_key="services.nvd.nist.gov",
                    min_interval=min_interval,
                )
                batch = data.get("vulnerabilities", []) or []
                total = int(data.get("totalResults", 0) or 0)
                for entry in batch:
                    item = self._parse_entry(entry.get("cve", {}) or {})
                    if item:
                        items.append(item)
                offset += len(batch)
                if not batch or offset >= total:
                    complete = True
                    break
                params["startIndex"] = offset
        except FetchError as exc:
            # 进度回退到本轮起点；本轮解析结果不入库，下轮从同一起点重拉
            self.config.set(state_key, {
                "start": _iso_utc(start), "end": _iso_utc(end), "offset": round_start_offset,
            })
            self.log(f"拉取失败（已回退进度 offset={round_start_offset}）: {exc.message}")
            return FetchResult(self.key, ok=False, message=exc.message)

        if complete:
            # 窗口内全部取完：推进水位并清除续拉状态
            self.config.set_last_poll(self.key, _iso_utc(end))
            self.config.set(state_key, {})
        else:
            # 未取完：保存固定窗口和偏移量，下一轮从 offset 继续
            self.config.set(state_key, {
                "start": _iso_utc(start), "end": _iso_utc(end), "offset": offset,
            })

        self.log(
            f"拉取成功，窗口命中 {total} 条，本轮解析 {len(items)} 条，"
            f"累计进度 {offset}/{total}，窗口完成={complete}"
        )
        return FetchResult(
            self.key, items=items, ok=True,
            message=(f"命中 {total} 条，本轮新增解析 {len(items)} 条"
                     + ("" if complete else f"（累计 {offset}/{total}）")),
        )

    def _parse_entry(self, cve: dict) -> Vulnerability | None:
        vul_id = str(cve.get("id") or "").strip()
        if not vul_id:
            return None

        descriptions = cve.get("descriptions") or []
        desc = ""
        for d in descriptions:
            if str(d.get("lang", "")).lower().startswith("en"):
                desc = str(d.get("value") or "")
                break
        if not desc and descriptions:
            desc = str(descriptions[0].get("value") or "")

        severity = C.SEVERITY_UNKNOWN
        metrics = cve.get("metrics") or {}
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(key) or []
            if metric_list:
                cvss = (metric_list[0].get("cvssData") or {})
                severity = normalize_severity(cvss.get("baseSeverity") or metric_list[0].get("baseSeverity"))
                if severity != C.SEVERITY_UNKNOWN:
                    break

        vendor, product, affected_info = "", "", ""
        configurations = cve.get("configurations") or []
        for cfg in configurations:
            for node in cfg.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    vendor, product = _parse_cpe(match.get("criteria") or "")
                    if vendor or product:
                        break
                if vendor or product:
                    break
            if vendor or product:
                break

        # NVD 新增 affected 字段（供应商提交），大量新 CVE 用它代替传统 CPE
        if not (vendor or product):
            for entry in cve.get("affected") or []:
                for affected in entry.get("affectedData") or []:
                    vendor = str(affected.get("vendor") or "")
                    product = str(
                        affected.get("product") or affected.get("packageName") or ""
                    )
                    versions = [
                        str(v.get("version") or "")
                        for v in (affected.get("versions") or [])[:4]
                        if v.get("version")
                    ]
                    affected_info = " / ".join(x for x in (
                        vendor, product,
                        ("受影响版本: " + ", ".join(versions)) if versions else "",
                    ) if x)
                    break
                if vendor or product:
                    break

        references = cve.get("references") or []
        patch_links = [
            r.get("url") for r in references
            if any(t in (r.get("tags") or []) for t in ("Patch", "Vendor Advisory"))
        ]
        ref_url = patch_links[0] if patch_links else (
            references[0].get("url") if references else C.NVD_DETAIL_URL.format(vul_id=vul_id)
        )

        # NVD 不提供结构化修复方案，仅给出厂商公告链接，避免臆造内容
        fix = "请查阅厂商安全公告获取修复版本。"
        if patch_links:
            fix = "厂商公告 / 补丁链接：" + " ; ".join(str(x) for x in patch_links[:3])

        weakness = cve.get("weaknesses") or []
        cause = ""
        if weakness:
            desc_list = weakness[0].get("description") or []
            if desc_list:
                cause = f"官方归类（CWE）：{desc_list[0].get('value', '')}"

        return Vulnerability(
            vul_id=vul_id,
            source=C.SOURCE_CVE,
            title=(desc[:110] + ("..." if len(desc) > 110 else "")) or vul_id,
            severity=severity,
            published=parse_iso_time(cve.get("published"), assume_utc=True),
            vendor=vendor,
            product=product,
            description=desc,
            scope=affected_info or (
                "受影响产品请参考官方 CPE 配置字段："
                + (ref_url or C.NVD_DETAIL_URL.format(vul_id=vul_id))
            ),
            cause=cause,
            fix_solution=fix,
            mitigation="暂无官方缓解措施描述，请参考厂商公告。",
            reference_url=str(ref_url or ""),
            detail_url=C.NVD_DETAIL_URL.format(vul_id=vul_id),
            raw_json=json.dumps(cve, ensure_ascii=False)[:20000],
        )
