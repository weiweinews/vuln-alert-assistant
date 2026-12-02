# -*- coding: utf-8 -*-
"""本地配置管理。

配置文件位于 %APPDATA%/VulnAlertAssistant/config.json。
APP_SECRET / NVD API Key 使用 Windows DPAPI（当前用户密钥）加密后落盘，
避免明文保存；非 Windows 环境下自动降级为不保存密钥。
"""

import base64
import ctypes
import json
import os
import threading
from typing import Any, Dict

from . import constants as C


def _app_data_dir() -> str:
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    path = os.path.join(base, C.CONFIG_DIR_NAME)
    os.makedirs(path, exist_ok=True)
    return path


CONFIG_DIR = _app_data_dir()
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")
LOG_DIR = os.path.join(CONFIG_DIR, "logs")
DB_PATH = os.path.join(CONFIG_DIR, "vulns.sqlite3")


# ---------- Windows DPAPI 加解密（无第三方依赖） ----------
class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_ulong), ("pbData", ctypes.c_void_p)]


def _dpapi_available() -> bool:
    return os.name == "nt"


def protect_secret(plain: str) -> str:
    """加密密钥，返回 base64 文本；失败返回空串。"""
    if not plain or not _dpapi_available():
        return ""
    try:
        crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        raw = plain.encode("utf-8")
        buf = ctypes.create_string_buffer(raw)
        blob_in = _DataBlob(len(raw), ctypes.cast(buf, ctypes.c_void_p))
        blob_out = _DataBlob(0, None)
        ok = crypt32.CryptProtectData(
            ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
        )
        if not ok:
            return ""
        result = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        kernel32.LocalFree(blob_out.pbData)
        return base64.b64encode(result).decode("ascii")
    except Exception:
        return ""


def unprotect_secret(token: str) -> str:
    """解密密钥；失败返回空串。"""
    if not token or not _dpapi_available():
        return ""
    try:
        crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        raw = base64.b64decode(token)
        buf = ctypes.create_string_buffer(raw)
        blob_in = _DataBlob(len(raw), ctypes.cast(buf, ctypes.c_void_p))
        blob_out = _DataBlob(0, None)
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
        )
        if not ok:
            return ""
        result = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        kernel32.LocalFree(blob_out.pbData)
        return result.decode("utf-8", errors="replace")
    except Exception:
        return ""


DEFAULT_CONFIG: Dict[str, Any] = {
    "poll_interval_minutes": C.DEFAULT_POLL_INTERVAL,
    "sources": {"cve": True, "cnvd": False, "cnnvd": False},
    "notify_enabled": True,
    "notification_mode": "toast",       # toast（通知中心） / balloon（托盘气泡）
    "keyword_filter_enabled": False,
    "keywords": [],
    "proxy": {
        "enabled": False,
        "type": "http",                 # http / https / socks5
        "host": "",
        "port": 0,
        "username": "",
        "password": "",
    },
    "auto_start": False,
    # 默认手动启动显示主界面；开机自启动项通过 --minimized 参数静默运行
    "start_minimized": False,
    # 迁移标记：老版本默认 start_minimized=True，升级后需纠正一次，之后尊重用户选择
    "start_minimized_v2": False,
    "cnvd_rss_url": C.DEFAULT_CNVD_RSS_URL,
    "cnnvd_app_id": "",
    "cnnvd_app_secret_enc": "",
    "nvd_api_key_enc": "",
    "last_poll": {},                    # {source: ISO 时间字符串}
    # NVD 分批续拉进度 {start, end, offset}；窗口未取完时落盘，重启后可继续
    "cve_fetch_state": {},
    "first_run": True,
}


class Config:
    """线程安全的配置读写器，修改后即时落盘。"""

    def __init__(self, path: str = CONFIG_PATH):
        self.path = path
        self._lock = threading.RLock()
        self.data: Dict[str, Any] = {}
        self.load()

    def load(self) -> None:
        with self._lock:
            self.data = json.loads(json.dumps(DEFAULT_CONFIG))  # 深拷贝
            migrated = False
            if os.path.exists(self.path):
                try:
                    with open(self.path, "r", encoding="utf-8") as f:
                        saved = json.load(f)
                    if isinstance(saved, dict):
                        self._merge(self.data, saved)
                        # 老版本默认 start_minimized=True 会导致每次双击都隐藏窗口；
                        # 升级后首次加载纠正一次，之后完全尊重用户在设置里的选择。
                        if not saved.get("start_minimized_v2", False):
                            self.data["start_minimized"] = False
                            self.data["start_minimized_v2"] = True
                            migrated = True
                except Exception:
                    pass  # 配置损坏时使用默认值，保证程序仍能启动
            # 轮询间隔硬性下限
            try:
                interval = int(self.data.get("poll_interval_minutes", C.DEFAULT_POLL_INTERVAL))
                self.data["poll_interval_minutes"] = max(
                    C.MIN_POLL_INTERVAL, min(C.MAX_POLL_INTERVAL, interval)
                )
            except (TypeError, ValueError):
                self.data["poll_interval_minutes"] = C.DEFAULT_POLL_INTERVAL
            # 迁移结果立即落盘，避免下次启动重复纠正
            if migrated:
                self.save()

    @staticmethod
    def _merge(target: dict, source: dict) -> None:
        for key, value in source.items():
            if key not in target:
                continue
            if isinstance(target[key], dict) and isinstance(value, dict):
                Config._merge(target[key], value)
            else:
                target[key] = value

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self.data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            self.data[key] = value
            self.save()

    def save(self) -> None:
        with self._lock:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.data, f, ensure_ascii=False, indent=2)
            os.replace(tmp, self.path)

    def source_enabled(self, key: str) -> bool:
        with self._lock:
            return bool(self.data.get("sources", {}).get(key, False))

    def set_secret(self, key: str, plain: str) -> None:
        self.set(key, protect_secret(plain) if plain else "")

    def get_secret(self, key: str) -> str:
        return unprotect_secret(str(self.get(key, "")))

    def last_poll(self, source: str) -> str:
        with self._lock:
            return str(self.data.get("last_poll", {}).get(source, ""))

    def set_last_poll(self, source: str, iso_time: str) -> None:
        with self._lock:
            self.data.setdefault("last_poll", {})[source] = iso_time
            self.save()
