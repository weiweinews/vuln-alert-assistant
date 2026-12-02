# -*- coding: utf-8 -*-
"""Windows 通知中心（Toast）推送与托盘气泡回退。

使用系统内置 PowerShell 调用 WinRT ToastNotificationManager，不引入 comtypes /
winrt 等第三方包，降低打包体积与杀毒误报概率。点击 Toast 使用 protocol 激活
直接打开该漏洞的官方详情页。
"""

import os
import subprocess
import tempfile

from PyQt6.QtGui import QIcon
from PyQt6.QtWidgets import QSystemTrayIcon

# 运行时写入临时目录，打包后无需附带外部脚本文件
_PS_TOAST = r'''
param(
  [Parameter(Mandatory=$true)][string]$Title,
  [Parameter(Mandatory=$true)][string]$Message,
  [string]$Url = ""
)
$ErrorActionPreference = "Stop"
function Esc([string]$s) { return [System.Security.SecurityElement]::Escape($s) }
$launch = ""
if ($Url -and $Url.Length -gt 0) {
  $launch = ' launch="' + (Esc $Url) + '" activationType="protocol"'
}
$xmlText = '<toast scenario="reminder"' + $launch + '><visual><binding template="ToastGeneric"><text>' + (Esc $Title) + '</text><text>' + (Esc $Message) + '</text></binding></visual></toast>'
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom, ContentType=WindowsRuntime] | Out-Null
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] | Out-Null
$doc = New-Object Windows.Data.Xml.Dom.XmlDocument
$doc.LoadXml($xmlText)
$toast = New-Object Windows.UI.Notifications.ToastNotification -ArgumentList $doc
# A desktop process without a registered AUMID gets a Null Default notifier.
# Try the app AUMID first, then fall back to a built-in system AppID.
$notifier = $null
foreach ($appId in @('VulnAlertAssistant.App.1', 'Microsoft.WindowsPowerShell')) {
  try {
    $n = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId)
    if ($n) { $notifier = $n; break }
  } catch { }
}
if (-not $notifier) { throw '无法获取 ToastNotifier' }
$notifier.Show($toast)
'''


class Notifier:
    def __init__(self, config, tray_icon: QSystemTrayIcon, logger=None):
        self.config = config
        self.tray_icon = tray_icon
        self.logger = logger
        self._script_path = os.path.join(tempfile.gettempdir(), "vuln_alert_toast.ps1")

    def show(self, title: str, message: str, url: str = "") -> None:
        """按配置发送通知；Toast 失败时自动回退到托盘气泡。"""
        if not self.config.get("notify_enabled", True):
            return
        mode = self.config.get("notification_mode", "toast")
        if mode == "toast" and os.name == "nt" and self._send_toast(title, message, url):
            return
        self._show_balloon(title, message)

    def _send_toast(self, title: str, message: str, url: str) -> bool:
        try:
            if not os.path.exists(self._script_path):
                # PowerShell 5.1 读取无 BOM 的 UTF-8 文件会按 GBK 解码，带 BOM 更稳妥
                with open(self._script_path, "w", encoding="utf-8-sig") as f:
                    f.write(_PS_TOAST)
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            result = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-File", self._script_path,
                    title, message, url or "",
                ],
                timeout=10, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                creationflags=flags,
            )
            if result.returncode == 0:
                return True
            if self.logger:
                self.logger.warning("Toast 发送失败: %s", result.stderr[:300].decode("utf-8", "replace"))
        except Exception as exc:
            if self.logger:
                self.logger.warning("Toast 发送异常，回退托盘气泡: %s", exc)
        return False

    def _show_balloon(self, title: str, message: str) -> None:
        try:
            self.tray_icon.showMessage(
                title, message[:240], QSystemTrayIcon.MessageIcon.Information, 8000,
            )
        except Exception as exc:
            if self.logger:
                self.logger.warning("托盘气泡发送失败: %s", exc)
