# -*- coding: utf-8 -*-
"""系统相关工具：开机自启动（仅当前用户）。"""

import os
import sys

from . import constants as C


def set_auto_start(enabled: bool) -> tuple:
    """写入/删除 HKCU Run 项。打包为 exe 后有效，返回 (是否成功, 说明)。"""
    if os.name != "nt":
        return False, "仅 Windows 支持开机自启动"
    if enabled and not getattr(sys, "frozen", False):
        return False, "开发环境（python.exe）下自启动不会加载脚本，请在打包后的 exe 中设置"

    try:
        import winreg  # 标准库，无额外依赖

        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0, winreg.KEY_SET_VALUE,
        )
        try:
            if enabled:
                command = f'"{sys.executable}" --minimized'
                winreg.SetValueEx(key, C.APP_NAME, 0, winreg.REG_SZ, command)
            else:
                try:
                    winreg.DeleteValue(key, C.APP_NAME)
                except FileNotFoundError:
                    pass
        finally:
            winreg.CloseKey(key)
        return True, "已生效" if enabled else "已取消自启动"
    except Exception as exc:
        return False, f"写入注册表失败（可能受安全软件限制）: {exc}"


def open_url(url: str) -> None:
    """使用系统默认浏览器打开链接。"""
    if not url:
        return
    try:
        import webbrowser

        webbrowser.open(url)
    except Exception:
        pass
