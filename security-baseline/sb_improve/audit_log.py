"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 加固操作审计日志: 记录每次加固/还原/修复操作的完整审计轨迹。
#
# 与 daemon_log(业务自动加固)和 logging(程序运行)的区别:
#   本模块是**合规审计**视角, 记录"谁在何时对哪些加固项做了什么操作,
#   结果如何", 供安全审计/合规检查追溯。
#
# 审计文件: /var/log/security-baseline/audit.log (JSON 行格式)
# 每条记录:
#   ts        时间戳
#   action    fix / restore / recovery / reset
#   item_id   加固项编号(0 表示批量/全部)
#   operator  操作者(用户名@主机)
#   result    success / failed / dry_run
#   snapshot  相关快照 ID(若有)
#   detail    附加说明
import json
import os
import time
import socket
from config import LOG_DIR as _SB_LOG_DIR

AUDIT_DIR = _SB_LOG_DIR
AUDIT_FILE = os.path.join(AUDIT_DIR, "audit.log")
# 审计日志轮转上限(防长期运行无限增长): 保留最近 N 条
_AUDIT_MAX = 5000


def _ensure_dir():
    os.makedirs(AUDIT_DIR, exist_ok=True)


def _operator():
    """获取操作者标识: 用户名@主机名。"""
    user = os.environ.get("SUDO_USER") or os.environ.get("USER") or "unknown"
    return "%s@%s" % (user, socket.gethostname())


def _rotate_audit_log():
    """轮转审计日志(保留最近 _AUDIT_MAX 条, 原子写回)。

    调用方必须已持有 file_lock(在 record() 的锁内调用), 防轮转竞态。
    审计日志长期运行会无限增长(每次追加+全量读), 不裁剪最终 OOM。
    """
    if not os.path.exists(AUDIT_FILE):
        return
    try:
        with open(AUDIT_FILE, encoding="utf-8") as f:
            lines = f.readlines()
        if len(lines) <= _AUDIT_MAX:
            return
        keep = lines[-_AUDIT_MAX:]
        from file_utils import atomic_write
        atomic_write(AUDIT_FILE, "".join(keep))
    except (IOError, OSError):
        pass


def record(action, item_id=0, result="success", snapshot=None, detail=""):
    """记录一条审计日志。

    参数:
      action    fix / restore / recovery / reset
      item_id   加固项编号, 0 表示批量操作
      result    success / failed / dry_run
      snapshot  相关快照 ID
      detail    附加说明
    """
    try:
        _ensure_dir()
        entry = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "action": action,
            "item_id": item_id,
            "operator": _operator(),
            "result": result,
            "snapshot": snapshot,
            "detail": detail,
        }
        # 排他锁保护追加: 多线程/多进程并发审计时防行交错(半行 JSON 解析失败);
        # 审计日志是合规证据, 行损坏会直接丢失证据链
        from base_function import file_lock
        with file_lock(AUDIT_FILE):
            with open(AUDIT_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            _rotate_audit_log()
    except (IOError, OSError):
        pass  # 审计日志写失败不阻断主流程


def read_log(limit=100, action=None, item_id=None, result=None, operator=None,
             keyword=None, since=None, until=None):
    """读取审计日志, 支持多维度过滤(0.1.1-12 功能拓展: result/operator/keyword/since/until)。

    参数:
      limit    最多返回条数(倒序, 最新在前)
      action   过滤动作类型
      item_id  过滤加固项编号
      result   过滤结果(success/failed/dry_run/pending)
      operator 过滤操作者
      keyword  关键词子串匹配(命中 action/detail/snapshot 任一字段, 大小写不敏感)
      since    起始时间(含, 格式 "YYYY-MM-DD HH:MM:SS" 或 "YYYY-MM-DD", ts 字典序比较)
      until    截止时间(含, 同上; "YYYY-MM-DD" 自动视为当日 23:59:59)
    返回:
      list[dict] 审计记录列表
    """
    if not os.path.exists(AUDIT_FILE):
        return []
    # 时间边界规整(0.1.1-12): ts 为固定格式字符串, 字典序比较即时间比较;
    # 仅传日期时补全为当日起点/终点, 保证“查某天”语义符合直觉
    if since and len(since) == 10:
        since = since + " 00:00:00"
    if until and len(until) == 10:
        until = until + " 23:59:59"
    kw = keyword.strip().lower() if keyword else None
    # 流式读 + deque 保留最近 limit 个匹配项: readlines() 全量加载在
    # 日志长期运行达数百 MB 时有 OOM 风险, 而调用方只要最新 N 条;
    # deque(maxlen) 内存恒定, 语义与全量读+倒序取前 N 完全等价
    from collections import deque
    matches = deque(maxlen=limit)
    with open(AUDIT_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if action and entry.get("action") != action:
                continue
            if item_id is not None and entry.get("item_id") != item_id:
                continue
            if result and entry.get("result") != result:
                continue
            if operator and entry.get("operator") != operator:
                continue
            ts = entry.get("ts", "")
            if since and ts < since:
                continue
            if until and ts > until:
                continue
            if kw:
                hay = "%s %s %s" % (entry.get("action", ""),
                                    entry.get("detail", ""),
                                    entry.get("snapshot", "") or "")
                if kw not in hay.lower():
                    continue
            matches.append(entry)
    return list(reversed(matches))


def log_size():
    """返回审计文件大小(字节), 不存在返回 0。"""
    if not os.path.exists(AUDIT_FILE):
        return 0
    return os.path.getsize(AUDIT_FILE)
