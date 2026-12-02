# -*- coding: utf-8 -*-
"""网络层：统一的限速、代理、超时、重试与日志。

设计原则：
1. 只访问各平台公开的官方接口，不绕过登录、验证码或反爬机制；
2. 每个域名独立限速，429 / 5xx 采用退避重试；
3. 任何异常都封装为 FetchError，由上层记录日志并等待下一轮，绝不使主程序崩溃。
"""

import threading
import time
from typing import Dict
from urllib.parse import quote

import requests

from . import constants as C


class FetchError(Exception):
    def __init__(self, message: str, status_code: int = 0, retryable: bool = True):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.retryable = retryable


class RateLimiter:
    """按 key（通常是域名）限制最小请求间隔。"""

    def __init__(self) -> None:
        self._last: Dict[str, float] = {}
        self._lock = threading.Lock()

    def wait(self, key: str, min_interval: float) -> None:
        if min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            delay = self._last.get(key, 0.0) + min_interval - now
            if delay > 0:
                time.sleep(delay)
            self._last[key] = time.monotonic()


class HttpClient:
    def __init__(self, config, logger=None):
        self.config = config
        self.logger = logger
        self.limiter = RateLimiter()
        self._local = threading.local()

    def _session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is not None:
            return session
        session = requests.Session()
        session.headers.update({"User-Agent": C.USER_AGENT, "Accept": "*/*"})
        proxy = self.config.get("proxy", {}) or {}
        if proxy.get("enabled") and proxy.get("host"):
            scheme = proxy.get("type", "http") or "http"
            host = str(proxy.get("host")).strip()
            port = int(proxy.get("port") or 80)
            user = str(proxy.get("username") or "")
            pwd = str(proxy.get("password") or "")
            auth = f"{quote(user)}:{quote(pwd)}@" if user else ""
            url = f"{scheme}://{auth}{host}:{port}"
            session.proxies.update({"http": url, "https": url})
            if self.logger:
                self.logger.info("使用代理: %s://%s:%s", scheme, host, port)
        self._local.session = session
        return session

    def request(
        self,
        method: str,
        url: str,
        *,
        params=None,
        json_body=None,
        data=None,
        headers=None,
        timeout: int = 20,
        rate_key: str = "",
        min_interval: float = 0.0,
        retries: int = 2,
    ) -> requests.Response:
        """发起请求；失败抛 FetchError，调用方负责容错。"""
        if rate_key:
            self.limiter.wait(rate_key, min_interval)
        last_error = "未知错误"
        for attempt in range(retries + 1):
            try:
                resp = self._session().request(
                    method, url, params=params, json=json_body, data=data,
                    headers=headers, timeout=timeout,
                )
                if resp.status_code in (429, 500, 502, 503, 504) and attempt < retries:
                    time.sleep(2 * (attempt + 1))
                    last_error = f"HTTP {resp.status_code}"
                    continue
                if not (200 <= resp.status_code < 300):
                    raise FetchError(
                        f"HTTP {resp.status_code}: {resp.text[:160]}",
                        resp.status_code, retryable=resp.status_code in (429, 500, 502, 503, 504),
                    )
                if self.logger:
                    self.logger.info("请求成功 %s %s -> %s", method, url, resp.status_code)
                return resp
            except requests.RequestException as exc:
                last_error = str(exc)
                if attempt < retries:
                    time.sleep(2 * (attempt + 1))
                    continue
            except FetchError:
                raise
        raise FetchError(f"请求失败: {last_error}")

    def get_json(self, url: str, **kwargs) -> dict:
        resp = self.request("GET", url, **kwargs)
        try:
            return resp.json()
        except ValueError as exc:
            raise FetchError(f"响应不是合法 JSON: {exc}", retryable=False)

    def post_json(self, url: str, **kwargs) -> dict:
        resp = self.request("POST", url, **kwargs)
        try:
            return resp.json()
        except ValueError as exc:
            raise FetchError(f"响应不是合法 JSON: {exc}", retryable=False)

    def get_text(self, url: str, **kwargs) -> str:
        return self.request("GET", url, **kwargs).text
