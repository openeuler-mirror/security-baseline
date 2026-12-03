"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# daemon 模式修改日志: 记录每次自动加固的时间/项/结果, JSON 行格式
import json
import os
import time

LOG_DIR = "/var/log/security-baseline"
LOG_FILE = os.path.join(LOG_DIR, "daemon.log")


def _ensure_dir():
    os.makedirs(LOG_DIR, exist_ok=True)


def log_fix(item_id, description, result, detail=""):
    """记录一次 daemon 自动加固。

    参数:
      item_id     加固项编号
      description 加固项描述
      result      "success" / "failed"
      detail      附加说明(如异常信息)
    """
    _ensure_dir()
    entry = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "type": "auto_fix",
        "item_id": item_id,
        "description": description,
        "result": result,
        "detail": detail,
    }
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def log_round(checked, fixed, failed):
    """记录一轮 daemon 巡检摘要。"""
    _ensure_dir()
    entry = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "type": "round_summary",
        "checked": checked,
        "fixed": fixed,
        "failed": failed,
    }
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def clear_log():
    """清空 daemon 修改日志, 返回是否清过(文件是否存在)。"""
    if not os.path.exists(LOG_FILE):
        return False
    os.remove(LOG_FILE)
    return True


def read_log(limit=50):
    """读取最近 limit 条日志(倒序)。"""
    if not os.path.exists(LOG_FILE):
        return []
    with open(LOG_FILE, encoding="utf-8") as f:
        lines = f.readlines()
    result = []
    for line in reversed(lines[-limit:]):
        line = line.strip()
        if not line:
            continue
        try:
            result.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return result
