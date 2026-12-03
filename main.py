# -*- coding: utf-8 -*-
"""漏洞预警助手 - 程序入口。

打包命令见 build_exe.bat；运行参数：
  --minimized   启动时最小化到托盘（开机自启动项自动带此参数）
"""

import ctypes
import os
import sys


def _set_app_user_model_id() -> None:
    """设置 Windows AppUserModelID，使通知中心正确显示应用名称。"""
    if os.name != "nt":
        return
    try:
        from app import constants as C

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(  # type: ignore[attr-defined]
            ctypes.c_wchar_p(C.APP_AUMID)
        )
    except Exception:
        pass


def _ensure_single_instance():
    """单实例保护：重复双击 exe 时不启动第二个后台轮询进程。"""
    from PyQt6.QtNetwork import QLocalServer, QLocalSocket

    from app import constants as C

    socket = QLocalSocket()
    socket.connectToServer(C.APP_AUMID)
    if socket.waitForConnected(200):
        socket.disconnectFromServer()
        return None

    server = QLocalServer()
    if not server.listen(C.APP_AUMID):
        QLocalServer.removeServer(C.APP_AUMID)
        server.listen(C.APP_AUMID)
    return server


def main() -> None:
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QApplication

    from app import constants as C
    from app.config import CONFIG_DIR, DB_PATH, LOG_DIR, Config
    from app.database import Database
    from app.logger import setup_logger
    from app.network import HttpClient
    from app.ui.main_window import MainWindow
    from app.ui.style import APP_STYLE
    from app.ui.toast import Notifier
    from app.ui.tray import TrayManager

    try:
        QApplication.setHighDpiScaleFactorRoundingPolicy(
            Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
        )
    except Exception:
        pass

    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setApplicationName(C.APP_NAME)
    app.setStyleSheet(APP_STYLE)

    if _ensure_single_instance() is None:
        sys.exit(0)
    _set_app_user_model_id()

    config = Config()
    logger = setup_logger(LOG_DIR)
    logger.info("=== %s v%s 启动，配置目录: %s ===", C.APP_NAME, C.APP_VERSION, CONFIG_DIR)

    db = Database(DB_PATH, logger)
    # 一次性修正旧版本误按 UTC 存储的发布时间（幂等，raw_json 精确重解析）
    try:
        fixed = db.migrate_published_timezone()
        if fixed:
            logger.info("时区迁移：修正了 %d 条漏洞的发布时间为本地时间", fixed)
    except Exception as exc:
        logger.warning("时区迁移失败（不影响启动）: %s", exc)
    http = HttpClient(config, logger)
    window = MainWindow(config, db, http, logger)
    tray = TrayManager(window, app, logger)
    window.set_tray(tray)
    window.set_notifier(Notifier(config, tray.tray, logger))

    first_run = bool(config.get("first_run", True))
    minimized = (
        "--minimized" in sys.argv
        or (bool(config.get("start_minimized", False)) and not first_run)
    )
    if first_run:
        config.set("first_run", False)
    if minimized:
        window.hide()
    else:
        window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
