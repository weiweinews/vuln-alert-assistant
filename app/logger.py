# -*- coding: utf-8 -*-
"""本地日志：记录拉取时间、接口结果、错误信息。

打包后为 --noconsole 模式，因此日志是排查问题的唯一依据。
"""

import logging
import os
from logging.handlers import RotatingFileHandler


def setup_logger(log_dir: str) -> logging.Logger:
    os.makedirs(log_dir, exist_ok=True)
    logger = logging.getLogger("vuln_alert")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if logger.handlers:
        return logger

    fmt = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(threadName)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler = RotatingFileHandler(
        os.path.join(log_dir, "app.log"), maxBytes=2 * 1024 * 1024,
        backupCount=3, encoding="utf-8",
    )
    file_handler.setFormatter(fmt)
    logger.addHandler(file_handler)
    return logger
