"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 命令执行记录器: 记录每个加固项执行的 shell 命令与逆操作,
# 用于命令级回滚(不依赖文件快照, 直接执行逆命令恢复)。
#
# 与快照/备份体系的关系:
#   快照/备份: 文件级恢复(复制文件回原型), 适合配置文件修改
#   命令回滚: 命令级恢复(执行逆命令), 适合有状态命令(iptables/useradd/semanage)
#
# 记录内容:
#   item_id     加固项 ID
#   command     执行的命令
#   rollback    逆命令(用于回滚)
#   ts          执行时间
#   result      success / failed
import json
import os
import time
from config import LOG_DIR as _SB_LOG_DIR

TRACK_DIR = _SB_LOG_DIR
TRACK_FILE = os.path.join(TRACK_DIR, "commands.log")

# 命令 -> 逆命令映射表(常见有状态命令)
# 用于自动生成逆命令; 无法自动生成的由加固项显式提供
ROLLBACK_RULES = {
    # iptables 插入规则 -> 删除规则
    "iptables -I": lambda cmd: cmd.replace("iptables -I", "iptables -D", 1),
    # useradd -> userdel
    "useradd ": lambda cmd: "userdel " + cmd.split("useradd ", 1)[-1].split()[0],
    # semanage port -a -> semanage port -d
    "semanage port -a": lambda cmd: cmd.replace("semanage port -a", "semanage port -d", 1),
    # systemctl enable -> systemctl disable
    "systemctl enable": lambda cmd: cmd.replace("systemctl enable", "systemctl disable", 1),
    # systemctl start -> systemctl stop
    "systemctl start": lambda cmd: cmd.replace("systemctl start", "systemctl stop", 1),
}


def _ensure_dir():
    os.makedirs(TRACK_DIR, exist_ok=True)


def infer_rollback(command):
    """根据命令推断逆命令, 无法推断返回 None。"""
    for prefix, rule in ROLLBACK_RULES.items():
        if command.startswith(prefix) or prefix in command:
            try:
                return rule(command)
            except Exception:
                return None
    return None


def record_command(item_id, command, rollback=None, result="success"):
    """记录一次命令执行。

    参数:
      item_id   加固项 ID
      command   执行的命令
      rollback  逆命令(缺省时自动推断)
      result    success / failed
    """
    try:
        _ensure_dir()
        if rollback is None:
            rollback = infer_rollback(command)
        entry = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "item_id": item_id,
            "command": command,
            "rollback": rollback,
            "result": result,
        }
        # 排他锁保护追加: web 多线程并发执行加固时防行交错(与 audit_log 同款防护)
        from base_function import file_lock
        with file_lock(TRACK_FILE):
            with open(TRACK_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except (IOError, OSError):
        pass


def get_commands(item_id=None, limit=100):
    """读取命令记录, 支持按 item_id 过滤(倒序, 最新在前)。

    流式读 + deque 保留最近 limit 个匹配项(修复 readlines 全量读 OOM
    风险): 记录文件为追加型 JSONL, 长期运行可积累很大, 而调用方只要
    最新 N 条匹配; deque(maxlen) 内存恒定, 与全量读+倒序取前 N 等价。
    """
    if not os.path.exists(TRACK_FILE):
        return []
    from collections import deque
    matches = deque(maxlen=limit)
    with open(TRACK_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if item_id is not None and entry.get("item_id") != item_id:
                continue
            matches.append(entry)
    return list(reversed(matches))


def rollback_item(item_id, dry_run=False):
    """回滚指定加固项的所有命令(逆序执行逆命令)。

    返回 (rolled_back, failed, messages):
      rolled_back  成功回滚的命令数
      failed       回滚失败的命令数
      messages     每条回滚结果描述
    """
    from do_shell import run_shell
    commands = get_commands(item_id=item_id, limit=1000)
    rolled_back = 0
    failed = 0
    messages = []
    # 逆序回滚(后执行的先回滚)
    for entry in reversed(commands):
        rollback_cmd = entry.get("rollback")
        if not rollback_cmd:
            messages.append("跳过(无逆命令): %s" % entry["command"])
            continue
        if dry_run:
            messages.append("[DRY-RUN] 将执行逆命令: %s" % rollback_cmd)
            rolled_back += 1
            continue
        try:
            run_shell(rollback_cmd, False)
            rolled_back += 1
            messages.append("已回滚: %s -> %s" % (entry["command"], rollback_cmd))
        except Exception as e:
            failed += 1
            messages.append("回滚失败: %s (%s)" % (rollback_cmd, e))
    return rolled_back, failed, messages
