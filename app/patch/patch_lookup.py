# -*- coding: utf-8 -*-
"""厂商补丁状态查询（按需手动触发，禁止后台批量轮询）。

数据源：
1. GitHub Advisory Database 官方 REST API（无需 token，遵守匿名限速）
2. Red Hat Security Data API（官方公开接口）
3. 知名开源项目官方安全通告入口（仅返回官方链接，不抓取网页）

约束：每个域名请求间隔不低于 5 秒；查询在独立线程执行，失败只返回友好提示，
不影响主程序的漏洞预警功能。
"""

import re
from urllib.parse import quote

from .. import constants as C
from ..models import PatchResult
from ..network import FetchError

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def _join_versions(values) -> str:
    seen, result = set(), []
    for value in values or []:
        text = str(value or "").strip()
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return " ; ".join(result[:8])


class PatchLookup:
    def __init__(self, http, logger=None):
        self.http = http
        self.logger = logger

    def lookup(self, vul_id: str, vendor: str = "", product: str = "") -> list:
        """返回各来源的查询结果；单个来源失败不会影响其他来源。"""
        vul_id = str(vul_id or "").strip().upper()
        if not _CVE_RE.match(vul_id):
            return [PatchResult(
                source="提示", error="补丁查询目前仅支持标准 CVE 编号（例如 CVE-2026-12345）。"
            )]

        results = []
        for name, func in (
            ("GitHub Advisory Database", self._query_github),
            ("Red Hat 安全公告", self._query_redhat),
        ):
            try:
                results.append(func(vul_id))
            except FetchError as exc:
                results.append(PatchResult(source=name, error=f"接口请求失败: {exc.message}"))
            except Exception as exc:
                results.append(PatchResult(source=name, error=f"解析失败: {exc}"))
                if self.logger:
                    self.logger.warning("补丁查询异常 [%s] %s: %s", name, vul_id, exc)

        vendor_result = self._vendor_links(vendor, product)
        if vendor_result:
            results.append(vendor_result)
        return results

    def _query_github(self, vul_id: str) -> PatchResult:
        source = "GitHub Advisory Database"
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        # 优先使用官方 list 接口的 cve_id 过滤参数
        data = self.http.get_json(
            C.GITHUB_ADVISORY_API,
            params={"cve_id": vul_id, "per_page": 5},
            headers=headers, timeout=15, retries=1,
            rate_key="api.github.com", min_interval=5.0,
        )
        advisories = data if isinstance(data, list) else []
        if advisories:
            advisory = advisories[0]
        else:
            # 兼容部分版本：直接用 CVE 编号作为 advisory id 查询
            advisory = self.http.get_json(
                f"{C.GITHUB_ADVISORY_API}/{quote(vul_id)}",
                headers=headers, timeout=15, retries=1,
                rate_key="api.github.com", min_interval=5.0,
            )

        versions = []
        packages = []
        for vuln in advisory.get("vulnerabilities") or []:
            package = vuln.get("package") or {}
            packages.append(str(package.get("name") or ""))
            versions.append(vuln.get("patched_versions") or "")
        url = str(advisory.get("html_url") or "")
        if not url and advisory.get("ghsa_id"):
            url = "https://github.com/advisories/" + str(advisory["ghsa_id"])

        return PatchResult(
            source=source,
            vendor="GitHub Advisory",
            confirmed=True,
            patched=bool(versions),
            fixed_versions=_join_versions(versions),
            summary=str(advisory.get("summary") or advisory.get("description") or "")[:600],
            official_url=url,
        )

    def _query_redhat(self, vul_id: str) -> PatchResult:
        source = "Red Hat 安全公告"
        url = C.REDHAT_CVE_API.format(vul_id=quote(vul_id))
        data = self.http.get_json(
            url, timeout=15, retries=1,
            rate_key="access.redhat.com", min_interval=5.0,
        )
        if data.get("error"):
            return PatchResult(source=source, error=str(data["error"]))

        releases = data.get("affected_release") or []
        advisories = data.get("advisories") or []
        versions = _join_versions([r.get("package") for r in releases])
        if not versions:
            versions = _join_versions([a.get("advisory") for a in advisories])
        confirmed = bool(releases or advisories or data.get("bugzilla"))
        return PatchResult(
            source=source,
            vendor="Red Hat",
            confirmed=confirmed,
            patched=bool(releases),
            fixed_versions=versions,
            summary=str(data.get("description") or "")[:600],
            official_url=f"https://access.redhat.com/security/cve/{vul_id}",
            error="" if confirmed else "红帽数据中未找到该漏洞的修复记录（不代表其他厂商无补丁）",
        )

    @staticmethod
    def _vendor_links(vendor: str, product: str) -> PatchResult | None:
        """知名开源项目：只提供官方安全通告入口，不做网页抓取。"""
        text = f"{vendor} {product}".lower()
        links, names = [], []
        for key, url in C.VENDOR_SECURITY_PAGES.items():
            if key in text:
                names.append(key)
                links.append(url)
        if not links:
            return None
        return PatchResult(
            source="厂商官方安全通告",
            vendor=", ".join(names),
            confirmed=None,
            patched=None,
            fixed_versions="",
            summary="检测到相关开源项目。本工具不抓取厂商网页（遵守 robots 协议），"
                    "请点击官方安全通告链接人工确认补丁版本。",
            official_url=links[0],
        )
