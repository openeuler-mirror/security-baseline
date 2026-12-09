"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 加固结果通知钩子: fix/restore 完成后调用外部通知脚本,
# 把结果摘要传给运维自定义的通知渠道(邮件/IM/webhook)。
#
# 通知方式:
#   1. 配置文件 /etc/security-baseline.conf 中 notify_script = /path/to/script
#   2. 环境变量 SECURITY_BASELINE_NOTIFY_SCRIPT=/path/to/script
#   3. 默认路径 /etc/security-baseline/notify.sh (存在且可执行即调用)
#
# 通知脚本接收一个 JSON 参数(argv[1]), 内容:
#   {"action": "fix", "total": 5, "success": 4, "failed": 1,
#    "items": [{"id": 4, "result": "success"}, ...],
#    "ts": "2026-12-03 02:00:00", "hostname": "host1"}
import json
import os
import subprocess
import time
import socket
from config import CONFIG_DIR

DEFAULT_NOTIFY_SCRIPT = os.path.join(CONFIG_DIR, "notify.sh")


def _get_notify_script():
    """获取通知脚本路径(环境变量优先于默认路径)。"""
    script = os.environ.get("SECURITY_BASELINE_NOTIFY_SCRIPT")
    if script:
        return script
    # 配置文件
    try:
        from conf_loader import load_config
        cfg = load_config()
        if cfg.get("notify_script"):
            return cfg["notify_script"]
    except Exception:
        pass
    if os.path.exists(DEFAULT_NOTIFY_SCRIPT):
        return DEFAULT_NOTIFY_SCRIPT
    return None


def notify(action, items_result, timeout=10):
    """调用通知脚本发送加固结果。

    参数:
      action        动作类型: fix / restore / recovery
      items_result  list[dict]: [{"id": int, "result": "success"/"failed"}]
      timeout       脚本执行超时秒数(防通知脚本卡死阻断主流程)

    返回:
      (sent, message): sent=True 表示成功调用脚本, False 表示无脚本或调用失败
    """
    script = _get_notify_script()
    if not script:
        return False, "无通知脚本(配置 notify_script 或 %s)" % DEFAULT_NOTIFY_SCRIPT
    if not os.path.isfile(script) or not os.access(script, os.X_OK):
        return False, "通知脚本不存在或不可执行: %s" % script

    success_count = sum(1 for r in items_result if r.get("result") == "success")
    failed_count = len(items_result) - success_count
    payload = {
        "action": action,
        "total": len(items_result),
        "success": success_count,
        "failed": failed_count,
        "items": items_result,
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "hostname": socket.gethostname(),
    }
    try:
        proc = subprocess.run(
            [script, json.dumps(payload, ensure_ascii=False)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if proc.returncode == 0:
            return True, "通知脚本已调用: %s" % script
        return False, "通知脚本返回非零(%d): %s" % (proc.returncode, proc.stderr[:100])
    except subprocess.TimeoutExpired:
        return False, "通知脚本执行超时(%ds)" % timeout
    except (OSError, ValueError) as e:
        return False, "通知脚本调用失败: %s" % e


def notify_fix_results(done_ids, failed_items, action="fix"):
    """便捷接口: 从 fix 流程的结果构建 items_result 并通知。

    参数:
      done_ids      成功的加固项 ID 列表
      failed_items  失败的加固项 ID 列表
      action        动作类型
    返回:
      (sent, message)
    """
    items_result = [{"id": i, "result": "success"} for i in done_ids]
    items_result += [{"id": i, "result": "failed"} for i in failed_items]
    return notify(action, items_result)
