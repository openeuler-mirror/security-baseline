"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 统一日志体系: 标准 logging 模块
# 终端输出 = INFO 级(简洁), 文件 = DEBUG 级(带堆栈, 便于排查)
# daemon_log 的业务日志(自动加固/巡检摘要)继续走 JSON 行格式,
# 本模块管的是程序运行日志(错误/调试/关键节点)。
import logging
import os
from config import LOG_DIR as _SB_LOG_DIR

LOG_DIR = _SB_LOG_DIR
LOG_FILE = os.path.join(LOG_DIR, "security-baseline.log")

_initialized = False


def get_logger(name="security-baseline"):
    """获取统一 logger, 首次调用时初始化双 handler(终端+文件)。

    终端: INFO 级, 简洁格式(级别: 消息)
    文件: DEBUG 级, 带时间/模块/行号/堆栈
    NO_COLOR 环境变量不影响 logging(无 ANSI 码)。
    """
    global _initialized
    logger = logging.getLogger(name)
    if _initialized:
        return logger
    logger.setLevel(logging.DEBUG)

    # 终端 handler: INFO 级
    console = logging.StreamHandler()
    console.setLevel(logging.INFO)
    console.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    logger.addHandler(console)

    # 文件 handler: DEBUG 级(目录不可写时静默降级, 不影响主流程)
    # RotatingFileHandler 轮转(修复裸 FileHandler 无限增长): daemon 每轮
    # 巡检都写 DEBUG 日志, 不轮转长期运行膨胀至数 GB; 5MB×3 备份(共 20MB 上限)
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        from logging.handlers import RotatingFileHandler
        fh = RotatingFileHandler(LOG_FILE, maxBytes=5 * 1024 * 1024,
                                 backupCount=3, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s:%(lineno)d %(message)s"
        ))
        logger.addHandler(fh)
    except (IOError, OSError):
        pass

    _initialized = True
    return logger
