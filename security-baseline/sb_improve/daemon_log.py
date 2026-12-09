"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# daemon 模式修改日志: 记录每次自动加固的时间/项/结果, JSON 行格式
import json
import os
import time

from config import LOG_DIR as _SB_LOG_DIR
from file_utils import atomic_json_dump

LOG_DIR = _SB_LOG_DIR
LOG_FILE = os.path.join(LOG_DIR, "daemon.log")
STATE_FILE = os.path.join(LOG_DIR, "last_run.json")
# daemon 日志轮转上限(防长期运行无限增长): 保留最近 N 条
_LOG_MAX = 5000


def _ensure_dir():
    os.makedirs(LOG_DIR, exist_ok=True)


def write_state(checked, fixed, failed, maintained_ids):
    """每轮巡检结束后写状态文件, 供外部(监控/脚本)查询最近一轮结果。"""
    _ensure_dir()
    state = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "checked": checked,
        "fixed": fixed,
        "failed": failed,
        "maintained_ids": maintained_ids,
    }
    # 原子写: 防止巡检写状态中断留下半个损坏 JSON,
    # 外部监控/脚本读 read_state() 时拿到 None 误判为从未运行
    atomic_json_dump(state, STATE_FILE)
    return state


def read_state():
    """读取最近一轮巡检状态; 不存在返回 None。"""
    if not os.path.exists(STATE_FILE):
        return None
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError, OSError):
        return None


def _rotate_log():
    """轮转 daemon 日志(保留最近 _LOG_MAX 条, 原子写回)。

    调用方必须已持有 file_lock(在 log_fix/log_round 的锁内调用)。
    daemon 日志长期运行会无限增长, 不裁剪最终 OOM。
    """
    if not os.path.exists(LOG_FILE):
        return
    try:
        with open(LOG_FILE, encoding="utf-8") as f:
            lines = f.readlines()
        if len(lines) <= _LOG_MAX:
            return
        keep = lines[-_LOG_MAX:]
        from file_utils import atomic_write
        atomic_write(LOG_FILE, "".join(keep))
    except (IOError, OSError):
        pass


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
    # 排他锁保护追加: daemon 与 CLI/Web 并发写时防行交错
    from base_function import file_lock
    with file_lock(LOG_FILE):
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        _rotate_log()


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
    from base_function import file_lock
    with file_lock(LOG_FILE):
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        _rotate_log()


def clear_log():
    """清空 daemon 修改日志, 返回是否清过(文件是否存在)。"""
    if not os.path.exists(LOG_FILE):
        return False
    os.remove(LOG_FILE)
    return True


def read_log(limit=50):
    """读取最近 limit 条日志(倒序)。

    流式读 + deque 保留最后 limit 行(修复 readlines 全量读 OOM 风险):
    日志为追加型 JSONL, 长期运行可达数百 MB, 而只要尾部 N 条;
    deque(maxlen) 内存恒定, 与全量读+取尾 N 行语义完全等价。
    """
    if not os.path.exists(LOG_FILE):
        return []
    from collections import deque
    tail = deque(maxlen=limit)
    with open(LOG_FILE, encoding="utf-8") as f:
        for line in f:
            tail.append(line)
    result = []
    for line in reversed(tail):
        line = line.strip()
        if not line:
            continue
        try:
            result.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return result
