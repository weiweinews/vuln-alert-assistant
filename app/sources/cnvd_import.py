# -*- coding: utf-8 -*-
"""CNVD 官方共享 XML 导入器（手动下载后本地导入，零网络请求）。

合规来源：CNVD 秘书处每周一在「统计查询 → 共享数据」发布上周收录漏洞的 XML 数据包，
注册用户（个人/企业账号）登录后即可下载。官方公告：
https://www.cert.org.cn/portal/yjtb/ldtb/2017/05/1765224440935150.htm

本模块只解析用户选择本地文件，不访问网络、不登录、不抓取网页。
字段在不同年份存在大小写与拼写差异（例如 serverity），因此采用宽容匹配。
"""

import io
import re
import xml.etree.ElementTree as ET
import zipfile
from typing import List, Tuple

from ..constants import CNVD_DETAIL_URL, SOURCE_CNVD
from ..models import Vulnerability, parse_iso_time
from .base import normalize_severity

_CNVD_ID_RE = re.compile(r"CNVD-\d{4}-\d+", re.IGNORECASE)
_CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# 官方字段在不同版本中的命名差异（小写比较）
FIELDS = {
    "vul_id": ("number", "cvdnumber", "cvnid", "cnvdnumber", "cnvdid", "vulid", "id"),
    "title": ("name", "vulname", "vulnerabilityname", "title", "vultitle"),
    "cve": ("cvenumber", "cveid", "cve", "referencecode"),
    "cve_url": ("cveurl",),
    "bid": ("bidnumber", "bidid"),
    "severity": ("serverity", "severity", "hazardlevel", "level", "vullevel", "vulseverity"),
    "product": ("product", "iproduct", "affectproduct", "affectedproduct", "productname"),
    "submit_time": ("submittime", "reporttime"),
    "open_time": ("opentime", "publishtime", "publictime"),
    "description": ("description", "vuldescription", "vuldetail", "detail"),
    "solution": ("solution", "solvesolution", "fix", "fixsolution"),
    "patch_name": ("patchname",),
    "patch_desc": ("patchdescription", "patchdesc"),
    "discoverer": ("discoverername", "discoverer", "finder"),
    "is_event": ("isevent", "eventtype"),
}


def _read_xml_bytes(path: str) -> bytes:
    """支持直接 XML 文件，也支持官方打包的 zip（取其中第一个 XML）。"""
    with open(path, "rb") as f:
        raw = f.read()
    if zipfile.is_zipfile(io.BytesIO(raw)):
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = [n for n in archive.namelist() if n.lower().endswith(".xml")]
            if not names:
                raise ValueError("压缩包内没有找到 XML 文件")
            raw = archive.read(names[0])
    return raw


def _decode(raw: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _field(element: ET.Element, names) -> str:
    """按候选标签名取第一个非空文本，忽略命名空间与大小写。"""
    for child in element:
        tag = child.tag.split("}")[-1].strip().lower()
        if tag in names:
            text = (child.text or "").strip()
            if text:
                return text
    return ""


def _iter_records(root: ET.Element) -> List[ET.Element]:
    """定位漏洞记录节点，兼容 <vul>、<vulnerability> 及容器节点。"""
    for tag in ("vul", "vulnerability", "record", "item", "cvd"):
        nodes = root.findall(".//" + tag)
        if not nodes:
            continue
        result = []
        for node in nodes:
            if _field(node, FIELDS["vul_id"]):
                result.append(node)
            else:  # 容器节点：取其带编号的子节点
                result.extend(
                    child for child in list(node)
                    if _field(child, FIELDS["vul_id"])
                )
        if result:
            return result
    # 回退：任意包含编号字段且不止一个子元素的节点
    return [
        el for el in root.iter()
        if len(list(el)) > 1 and _field(el, FIELDS["vul_id"])
    ]


def _parse_record(record: ET.Element) -> Vulnerability | None:
    raw_id = _field(record, FIELDS["vul_id"])
    match = _CNVD_ID_RE.search(raw_id)
    if match:
        vul_id = match.group(0).upper()
    elif raw_id:
        vul_id = raw_id.upper() if raw_id.upper().startswith("CNVD") else "CNVD-" + raw_id
    else:
        return None

    cve_match = _CVE_ID_RE.search(_field(record, FIELDS["cve"]))
    cve_id = cve_match.group(0).upper() if cve_match else ""
    title = _field(record, FIELDS["title"])
    description = _field(record, FIELDS["description"])
    if cve_id:
        description = f"[关联 {cve_id}] " + description

    product = _field(record, FIELDS["product"])
    solution = _field(record, FIELDS["solution"])
    patch_name = _field(record, FIELDS["patch_name"])
    patch_desc = _field(record, FIELDS["patch_desc"])
    if patch_name or patch_desc:
        solution = (solution + " 补丁：" + patch_name + " " + patch_desc).strip()

    cve_url = _field(record, FIELDS["cve_url"])
    reference = cve_url or (
        "https://nvd.nist.gov/vuln/detail/" + cve_id if cve_id
        else CNVD_DETAIL_URL.format(vul_id=vul_id)
    )
    is_event = _field(record, FIELDS["is_event"])
    scope = product + (f"（事件型：{is_event}）" if is_event else "")
    published = _field(record, FIELDS["open_time"]) or _field(record, FIELDS["submit_time"])

    return Vulnerability(
        vul_id=vul_id,
        source=SOURCE_CNVD,
        title=title[:160] or (description[:110] if description else vul_id),
        severity=normalize_severity(_field(record, FIELDS["severity"])),
        published=parse_iso_time(published),
        vendor="",
        product=product[:150],
        description=description,
        scope=scope,
        fix_solution=solution or "请查阅 CNVD 官方通告获取解决方案。",
        mitigation="暂无官方缓解措施描述。",
        reference_url=reference,
        detail_url=CNVD_DETAIL_URL.format(vul_id=vul_id),
        raw_json=ET.tostring(record, encoding="unicode")[:20000],
    )


def parse_cnvd_share_xml(path: str) -> Tuple[List[Vulnerability], List[str]]:
    """解析官方共享 XML，返回 (漏洞列表, 跳过原因列表)。"""
    text = _decode(_read_xml_bytes(path))
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(f"XML 格式错误: {exc}") from exc

    records = _iter_records(root)
    items, skipped = [], []
    for record in records:
        item = _parse_record(record)
        if item:
            items.append(item)
        else:
            skipped.append("缺少 CNVD 编号的记录已跳过")
    return items, skipped
