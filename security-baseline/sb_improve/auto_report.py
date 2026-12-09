"""基线报告定时自动生成与推送(0.1.1-12 功能拓展, "运维晨报"闭环)。

设计要点:
  - daemon 每轮巡检后调用 maybe_auto_report(): 按 policy report.* 配置
    判断是否到期, 到期自动生成基线报告(HTML)并推送到告警渠道;
  - 惰性间隔判断(状态文件记录上次生成时间戳), 无需独立调度线程;
  - 与告警 digest(告警摘要)互补: digest 讲"最近发生了什么告警",
    本报告讲"当前基线合规全景(哪些项通过/未通过)";
  - 全部失败软降级(生成/推送失败只记日志, 绝不阻断 daemon 巡检主流程);
  - 推送复用 sysadmin 的 _send_alert_to_channel(含网络重试/级别路由)。

policy 配置项(report.* 命名空间):
  report.auto_enabled      开关(默认 False 关闭, 显式开启才生效);
  report.auto_interval_h   生成间隔小时(默认 24, 1~168 钳制);
  report.auto_push         生成后是否推送渠道(默认 True);
  report.auto_format       报告格式(默认 html, 支持 html/json)。
"""
import json
import os
import time

from config import LOG_DIR

_STATE_FILE = os.path.join(LOG_DIR, "auto_report_state.json")
_REPORT_DIR = os.path.join(LOG_DIR, "reports")


def _policy(key, default):
    """读取 policy report.* 配置(软降级: 读取失败回退默认)。"""
    try:
        from policy_config import get_policy
        val = get_policy("report.%s" % key, default)
        return val
    except Exception:
        return default


def _load_state():
    """读取上次自动生成的时间戳(软降级: 文件缺失/损坏返回 0)。"""
    try:
        with open(_STATE_FILE, encoding="utf-8") as f:
            state = json.load(f)
            return int(state.get("last_ts", 0))
    except (OSError, ValueError, json.JSONDecodeError):
        return 0


def _save_state(ts):
    """原子写上次生成时间戳(失败不阻断)。"""
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        tmp = _STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"last_ts": ts}, f)
        os.replace(tmp, _STATE_FILE)
    except OSError:
        pass


def _generate_report(items, check_results, fmt="html"):
    """生成基线报告文件(返回 (success, path_or_error))。

    软降级: 报告生成失败返回 (False, error), 不抛异常。
    """
    try:
        from report import collect_report_data, export_report
        rows = collect_report_data(items, check_results)
        os.makedirs(_REPORT_DIR, exist_ok=True)
        filename = "baseline-report-%s.%s" % (
            time.strftime("%Y%m%d-%H%M%S"), fmt)
        path = os.path.join(_REPORT_DIR, filename)
        title = "安全基线自动巡检报告(%s)" % time.strftime("%Y-%m-%d %H:%M")
        ok, msg = export_report(rows, fmt, path, title=title)
        if ok:
            return True, path
        return False, "导出报告失败: %s" % msg
    except Exception as e:
        return False, "生成报告异常: %s: %s" % (type(e).__name__, e)


def _push_report(path, fmt, passed, total):
    """推送报告到告警渠道(返回 (sent, message))。

    发送报告摘要文本(不是报告文件本身——渠道是文本通知), 附报告路径
    供运维取阅完整报告。软降级: 推送失败返回 (0, error), 不抛异常。
    """
    try:
        import sysadmin
        title = "基线自动巡检报告(通过率 %d/%d)" % (passed, total)
        message = (
            "自动基线巡检报告已生成。\n\n"
            "通过率: %d/%d 项\n"
            "报告文件: %s\n"
            "生成时间: %s\n\n"
            "可在面板\"报告\"页下载完整 %s 报告(含防篡改签名)。"
        ) % (passed, total, path, time.strftime("%Y-%m-%d %H:%M:%S"), fmt.upper())
        result = sysadmin.trigger_alert("security_update", title, message, source="report")
        return result.get("sent", 0), result.get("message", "")
    except Exception as e:
        return 0, "推送异常: %s" % e


def maybe_auto_report(items, check_results):
    """daemon 巡检后调用: 按配置判断是否到期, 到期自动生成报告并推送。

    参数 items: catch_items() 加固项字典;
    参数 check_results: {id: bool} 本轮检测结果。
    返回 {acted: bool, generated: bool, pushed: int, message}:
      acted=True 表示本次执行了生成(到期且开启); 全部失败软降级。
    供 _run_daemon_once 末尾调用(一行接入, 不影响巡检主流程)。
    """
    # 开关未启用直接返回(默认关闭, 显式开启才生效)
    enabled = _policy("auto_enabled", False)
    if isinstance(enabled, str):
        enabled = enabled.lower() in ("1", "true", "on", "yes")
    if not enabled:
        return {"acted": False, "generated": False, "pushed": 0,
                "message": "自动报告未启用(report.auto_enabled=False)"}

    # 间隔判断(惰性, 无需调度线程)
    try:
        interval_h = int(_policy("auto_interval_h", 24))
    except (TypeError, ValueError):
        interval_h = 24
    interval_h = max(1, min(interval_h, 168))
    last_ts = _load_state()
    now = int(time.time())
    if now - last_ts < interval_h * 3600:
        remaining = (interval_h * 3600 - (now - last_ts)) // 60
        return {"acted": False, "generated": False, "pushed": 0,
                "message": "未到生成间隔(剩 %d 分钟)" % remaining}

    # 到期: 生成报告
    fmt = str(_policy("auto_format", "html")).lower()
    if fmt not in ("html", "json"):
        fmt = "html"
    ok, result = _generate_report(items, check_results, fmt)
    if not ok:
        return {"acted": True, "generated": False, "pushed": 0,
                "message": result}
    path = result
    _save_state(now)

    # 统计通过率(供推送摘要)
    total = len(items)
    passed = sum(1 for k in items if check_results.get(k, False))

    # 推送渠道(默认开启)
    push = _policy("auto_push", True)
    if isinstance(push, str):
        push = push.lower() not in ("0", "false", "off", "no")
    pushed = 0
    push_msg = ""
    if push:
        pushed, push_msg = _push_report(path, fmt, passed, total)

    return {"acted": True, "generated": True, "path": path,
            "pushed": pushed, "push_message": push_msg,
            "message": "自动报告已生成: %s(通过率 %d/%d, 推送 %d 渠道)" % (
                path, passed, total, pushed)}
