# -*- coding: utf-8 -*-
"""按需翻译：把 CVE 英文描述译为中文。

合规与资源约定：
- 只在用户点击按钮时请求，绝不后台批量翻译；
- 使用 MyMemory 公开翻译 API（免费、无需密钥），复用统一网络层的代理/限速/重试；
- 免费额度有限，结果持久化到 SQLite，重复查看同一条漏洞不再请求；
- 单次请求上限 500 字符，长文本按句子/空格分段，段间限速 1.2 秒。
"""

import re

from . import constants as C
from .network import FetchError

TRANSLATE_API_URL = "https://api.mymemory.translated.net/get"
MAX_SEGMENT = 450  # 官方单次上限 500，留余量


def split_text(text: str, max_len: int = MAX_SEGMENT) -> list:
    """按句子边界与空格切分，尽量不切断单词。"""
    value = str(text or "").strip()
    if not value:
        return []
    if len(value) <= max_len:
        return [value]
    parts = []
    for sentence in re.split(r"(?<=[.!?;])\s+", value):
        sentence = sentence.strip()
        if not sentence:
            continue
        while len(sentence) > max_len:
            cut = sentence.rfind(" ", 0, max_len)
            if cut < max_len // 2:
                cut = max_len
            parts.append(sentence[:cut].strip())
            sentence = sentence[cut:].lstrip()
        if sentence:
            parts.append(sentence)
    return [part for part in parts if part]


class Translator:
    def __init__(self, config, http, db, logger=None):
        self.config = config
        self.http = http
        self.db = db
        self.logger = logger

    def translate(self, vul_id: str, text: str, target: str = "zh-CN") -> str:
        """翻译描述；命中本地缓存时直接返回，不发起任何请求。"""
        cached = self.db.get_translation(vul_id)
        if cached:
            return cached
        translated = self._request(text, "en", target)
        self.db.save_translation(vul_id, translated)
        return translated

    def _request(self, text: str, source: str, target: str) -> str:
        segments = split_text(text)
        if not segments:
            return ""
        results = []
        for segment in segments:
            data = self.http.get_json(
                TRANSLATE_API_URL,
                params={"q": segment, "langpair": f"{source}|{target}"},
                timeout=20,
                rate_key="api.mymemory.translated.net",
                min_interval=1.2,
                retries=1,
            )
            if bool(data.get("quotaFinished")):
                raise FetchError("翻译服务免费额度已用尽，请稍后再试", retryable=False)
            translated = str(
                (data.get("responseData") or {}).get("translatedText") or ""
            ).strip()
            if str(data.get("responseStatus")) != "200" or not translated:
                detail = str(data.get("responseDetails") or "接口未返回译文")[:120]
                raise FetchError(f"翻译接口异常: {detail}", retryable=False)
            results.append(translated)
        return " ".join(results)
