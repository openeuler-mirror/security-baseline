"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 加固状态追踪: 记录每个加固项的加固历史(何时加固/用了哪个快照),
# 支撑"恢复加固"时知道该恢复什么、恢复到哪。
#
# 状态文件: /etc/security-baseline/state.json
# 结构:
#   {
#     "<item_id>": {
#       "last_fix_at": "2026-12-03 02:00:00",   # 最近一次加固时间
#       "last_snapshot": "20261203-020000",     # 加固前创建的快照 ID
#       "fix_count": 3,                          # 累计加固次数
#       "last_result": "success"                 # 最近一次结果
#     }
#   }
import json
import os
import time

STATE_DIR = "/etc/security-baseline"
STATE_FILE = os.path.join(STATE_DIR, "state.json")


def _ensure_dir():
    os.makedirs(STATE_DIR, exist_ok=True)


def load_state():
    """加载全部加固状态, 返回 {item_id(int): state_dict}。"""
    if not os.path.exists(STATE_FILE):
        return {}
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, IOError, OSError):
        return {}
    if not isinstance(data, dict):
        return {}
    result = {}
    for key, value in data.items():
        try:
            result[int(key)] = value
        except (ValueError, TypeError):
            continue
    return result


def save_state(state):
    """持久化状态(原子写)。key 统一转 str 存储。"""
    _ensure_dir()
    tmp = STATE_FILE + ".tmp"
    serializable = {str(k): v for k, v in state.items()}
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(serializable, f, ensure_ascii=False, indent=2)
    os.replace(tmp, STATE_FILE)


def record_fix(item_id, snapshot_id=None, result="success"):
    """记录一次加固。

    参数:
      item_id      加固项 ID
      snapshot_id  本次加固前创建的快照 ID
      result       success / failed / interrupted

    并发安全(修复读-改-写非原子丢记录):
      daemon + Web + CLI 多进程/多线程并发调用时, load_state -> 修改 ->
      save_state 非原子, A 读旧值 -> B 读旧值 -> A 写 -> B 写覆盖 A 丢记录;
      tmp+os.replace 只保证"写"原子, 不保证"读-改-写"原子。
      用 file_lock 把整个临界区串行化(fcntl.flock 排他锁)。
    """
    from base_function import file_lock
    with file_lock(STATE_FILE):
        state = load_state()
        entry = state.get(item_id, {})
        entry["last_fix_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        entry["last_snapshot"] = snapshot_id
        entry["fix_count"] = entry.get("fix_count", 0) + 1
        entry["last_result"] = result
        state[item_id] = entry
        save_state(state)


def get_item_state(item_id):
    """取单个加固项的状态, 无记录返回 None。"""
    return load_state().get(item_id)


def clear_item_state(item_id):
    """清除单个加固项的状态(还原后调用), 返回是否清过。

    并发安全(与 record_fix 同款): load -> del -> save 是读-改-写,
    无锁时与 record_fix 并发会互相覆盖丢状态; 用 file_lock 串行化。
    """
    from base_function import file_lock
    with file_lock(STATE_FILE):
        state = load_state()
        if item_id not in state:
            return False
        del state[item_id]
        save_state(state)
    return True


def items_needing_restore(item_ids=None):
    """找出"被还原过、可能需要恢复加固"的项。

    判断依据: 有加固记录(last_fix_at 存在)但当前 check 不满足。
    由调用方结合 check 结果过滤, 本函数只提供有记录的 ID 列表。

    参数:
      item_ids  限定范围; None 表示全部有记录的项
    返回:
      list[int] 有加固记录的项 ID 列表
    """
    state = load_state()
    recorded = [iid for iid, e in state.items() if e.get("last_fix_at")]
    if item_ids is None:
        return sorted(recorded)
    return sorted(i for i in recorded if i in item_ids)


def interrupted_items():
    """找出上次加固被中断(Ctrl+C)的项及其快照(中断恢复闭环)。

    返回 list[dict]: [{"id": int, "snapshot": str, "at": str}], 无中断记录返回空列表。
    用于 fix 启动时提示用户上次中断的位置与恢复选项(继续/回滚)。
    """
    state = load_state()
    result = []
    for iid, entry in state.items():
        if entry.get("last_result") == "interrupted":
            result.append({
                "id": iid,
                "snapshot": entry.get("last_snapshot", ""),
                "at": entry.get("last_fix_at", ""),
            })
    return sorted(result, key=lambda x: x["id"])


def clear_interrupted():
    """清除所有中断状态记录(用户确认已处理后调用)。

    返回清除的项数。
    """
    state = load_state()
    cleared = 0
    for iid, entry in list(state.items()):
        if entry.get("last_result") == "interrupted":
            # 不清除整个记录(保留 fix_count 等历史), 只把状态从 interrupted 改回
            entry["last_result"] = "acknowledged"
            cleared += 1
    if cleared:
        save_state(state)
    return cleared
