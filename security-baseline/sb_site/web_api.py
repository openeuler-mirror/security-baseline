"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# Web API 路由: 加固工具全部操作的 REST 接口。
#
# 接口设计:
#   GET  /api/items          加固项列表(含状态/危害/描述)
#   GET  /api/items/{id}     单个加固项详情
#   POST /api/check          执行检测(可指定 ids)
#   POST /api/fix            执行加固(可指定 ids, 自动创建快照)
#   POST /api/restore        还原(快照或滚动备份)
#   GET  /api/snapshots      快照列表
#   GET  /api/status         整体状态统计(满足/未通过/危害分布)
#   GET  /api/schedule       定时任务列表
#   POST /api/schedule       创建定时任务
#   DELETE /api/schedule/{id} 取消定时任务
#
# 所有接口返回 JSON; 错误统一 {error: msg} + 非 200 状态码。
# 危险项黑名单(与 main.py DANGEROUS_ITEMS 保持一致, 避免循环导入)
DANGEROUS_ITEMS = {
    22: "禁止root账户ssh登录",
    23: "openssh端口修改为非22号端口",
}
import json
import os
import time

from config import LOG_DIR
from web_server import route, Response


def _json(data, status=200):
    """构建 JSON 响应。"""
    return Response(status, json.dumps(data, ensure_ascii=False),
                    "application/json; charset=utf-8")


def _error(msg, status=400):
    return _json({"error": msg}, status)


def _get_items():
    """获取加固项字典(带缓存刷新)。"""
    from mapping import catch_items
    return catch_items()


def _parse_ids(request, items):
    """从请求解析目标加固项 ID 列表, 缺省返回全部。"""
    ids_param = request.query_get("ids")
    if not ids_param:
        body = request.json() or {}
        ids_param = body.get("ids")
    if not ids_param:
        return sorted(items.keys())
    if isinstance(ids_param, str):
        try:
            return [int(x.strip()) for x in ids_param.split(",") if x.strip()]
        except ValueError:
            return sorted(items.keys())
    if isinstance(ids_param, list):
        return [int(x) for x in ids_param]
    return sorted(items.keys())


def _safe_check(item, timeout=3):
    """带超时的 check 调用: 超时/异常都降级为 False, 防止单个卡住的项拖死 API。

    用 ThreadPoolExecutor + future.result(timeout) 实现, 不依赖 signal
    (signal.alarm 只在主线程有效, Web 子线程会报错)。
    """
    from concurrent.futures import ThreadPoolExecutor, TimeoutError as _TE
    # 不用 with 语句: with 退出时 shutdown(wait=True) 会等卡住的 worker
    # 结束才返回, 超时保护形同虚设(API 仍被拖住); shutdown(wait=False)
    # 让调用方按时返回, 卡住的 worker 在后台自然结束(泄漏有界)
    pool = ThreadPoolExecutor(max_workers=1)
    try:
        future = pool.submit(item.check)
        return bool(future.result(timeout=timeout))
    except _TE:
        _track_leaked_worker()  # P1-3: 超时 worker 泄漏计数
        return False
    except Exception:
        return False
    finally:
        pool.shutdown(wait=False)


# 并行 check 默认参数(集中管理, 调用方不再硬编码 timeout=3/max_workers=8;
# 103 项每项 3s 最坏串行 309s, 并行 8 workers 最坏 ~40s)
CHECK_TIMEOUT = 3
CHECK_MAX_WORKERS = 8

# P1-3 优化: 超时 worker 泄漏监控(shutdown(wait=False) 后卡住的 worker
# 持有文件句柄/子进程, 长期累积可能耗尽 fd; 加全局计数器, 超阈值记日志告警)
_LEAKED_WORKER_COUNT = {"value": 0}
_LEAKED_WORKER_LOCK = None
_LEAKED_WORKER_WARN_THRESHOLD = 50  # 累积泄漏超 50 个记告警(每次 check 最多 192 项)


def _get_leaked_worker_lock():
    global _LEAKED_WORKER_LOCK
    if _LEAKED_WORKER_LOCK is None:
        import threading
        _LEAKED_WORKER_LOCK = threading.Lock()
    return _LEAKED_WORKER_LOCK


def _track_leaked_worker():
    """记录一个超时泄漏的 worker(shutdown(wait=False) 后未正常结束)。
    累积超阈值时记日志告警(供运维排查 check 卡死的加固项)。"""
    with _get_leaked_worker_lock():
        _LEAKED_WORKER_COUNT["value"] += 1
        count = _LEAKED_WORKER_COUNT["value"]
    if count % _LEAKED_WORKER_WARN_THRESHOLD == 1 and count > 1:
        try:
            from log_setup import get_logger
            get_logger().warning(
                "check 超时泄漏 worker 累积 %d 个(阈值 %d), 可能有加固项 check 卡死, "
                "建议排查具体项或重启服务释放", count, _LEAKED_WORKER_WARN_THRESHOLD)
        except Exception:
            pass


def get_leaked_worker_count():
    """获取当前累积泄漏的 worker 数(供监控/诊断端点查询)。"""
    with _get_leaked_worker_lock():
        return _LEAKED_WORKER_COUNT["value"]


def _safe_check_batch(items, timeout=None, max_workers=None):
    """批量带超时 check: 并行执行多个项的 check, 整体提速。

    每项仍有独立超时保护(timeout 秒), 但并行执行减少总耗时:
    103 项每项 3s 最坏串行 309s, 并行(8 workers)最坏 ~40s。

    参数缺省用模块常量 CHECK_TIMEOUT/CHECK_MAX_WORKERS(调用方不再硬编码,
    后续调整并行口径只改一处)。

    返回 {item_id: bool}: check 结果(True=满足)。
    """
    if timeout is None:
        timeout = CHECK_TIMEOUT
    if max_workers is None:
        max_workers = CHECK_MAX_WORKERS
    from concurrent.futures import ThreadPoolExecutor, TimeoutError as _TE
    results = {}

    def _check_one(fid):
        try:
            return fid, bool(items[fid][0].check())
        except Exception:
            return fid, False

    # 同上: shutdown(wait=False), 超时项的 worker 后台自然结束, 不拖住批量调用
    pool = ThreadPoolExecutor(max_workers=max_workers)
    try:
        futures = {pool.submit(_check_one, fid): fid for fid in items}
        for future in futures:
            fid = futures[future]
            try:
                results[fid] = future.result(timeout=timeout)[1]
            except _TE:
                _track_leaked_worker()  # P1-3: 超时 worker 泄漏计数
                results[fid] = False
            except Exception:
                results[fid] = False
    finally:
        pool.shutdown(wait=False)
    return results


@route("GET", "/api/items")
def api_items(request):
    """加固项列表(含状态/危害/描述/路径)。"""
    items = _get_items()
    result = []
    for fid in sorted(items.keys()):
        item = items[fid][0]
        result.append({
            "id": fid,
            "name": items[fid][1],
            "description": item.description,
            "severity": getattr(item, "severity", "medium"),
            "path": item.path or "(动态)",
            "type": "declarative" if fid >= 100 else "builtin",
        })
    return _json({"items": result, "total": len(result)})


@route("GET", "/api/items/")
def api_item_detail(request):
    """单个加固项详情(路径前缀匹配 /api/items/{id})。"""
    try:
        fid = int(request.path.rsplit("/", 1)[-1])
    except ValueError:
        return _error("无效的加固项 ID", 400)
    items = _get_items()
    if fid not in items:
        return _error("加固项 %d 不存在" % fid, 404)
    item = items[fid][0]
    # 当前状态(带超时保护)
    satisfied = _safe_check(item)
    # 修改计划(将修改哪些配置、具体怎么改)
    change_plan = []
    try:
        fn = getattr(item, "change_plan", None)
        if callable(fn):
            change_plan = fn()
    except Exception:
        pass
    # 参数来源(0.1.1-11 功能优化): 反向查 POLICY_ITEM_BINDING 找出本加固项
    # 消费的 policy 键及当前值, 前端显示"此参数由 policy X 控制, 当前值 Y"
    policy_keys = []
    try:
        from policy_config import POLICY_ITEM_BINDING, get_policy
        for key, binding in POLICY_ITEM_BINDING.items():
            if binding.get("id") == fid:
                policy_keys.append({
                    "key": key,
                    "value": get_policy(key, binding.get("desc", "")),
                    "desc": binding.get("desc", ""),
                    "unit": binding.get("unit", ""),
                    "min": binding.get("min"),
                    "max": binding.get("max"),
                })
    except Exception:
        pass
    # 负面影响提示(0.1.1-12 功能拓展): 修改可能造成的负面影响,
    # 供详情弹窗"⚠️ 潜在影响"折叠区展示, 加固前知晓风险;
    # 软依赖 item_impacts 缺失时返回通用提示(不阻断详情接口)
    impact = ""
    try:
        from item_impacts import get_item_impact
        impact = get_item_impact(fid, item)
    except Exception:
        impact = "修改系统配置可能存在风险, 加固前已自动创建快照可回滚(--mode restore)。"
    return _json({
        "id": fid,
        "name": items[fid][1],
        "description": item.description,
        "severity": getattr(item, "severity", "medium"),
        "suggestion": getattr(item, "suggestion", ""),
        "path": item.path or "(动态)",
        "satisfied": satisfied,
        "current_config": _safe_current_config(item),
        "change_plan": change_plan,
        "policy_keys": policy_keys,
        "impact": impact,
    })


def _safe_current_config(item):
    """安全获取 current_config(异常降级 '-')。"""
    fn = getattr(item, "current_config", None)
    if callable(fn):
        try:
            return fn()
        except Exception:
            return "-"
    return "-"


@route("POST", "/api/check")
def api_check(request):
    """执行检测, 返回每项状态与统计。

    检测后自动失效 /api/status TTL 缓存(数据已变, 下次刷新应拿到最新状态)。
    """
    items = _get_items()
    ids = _parse_ids(request, items)
    targets = {fid: items[fid] for fid in ids if fid in items}
    if not targets:
        return _json({"results": [], "total": 0, "passed": 0, "failed": 0,
                      "ts": time.strftime("%Y-%m-%d %H:%M:%S")})
    check_results = _safe_check_batch(targets)
    results = []
    passed = 0
    failed = 0
    for fid in ids:
        if fid not in items:
            continue
        item = items[fid][0]
        satisfied = check_results.get(fid, False)
        if satisfied:
            passed += 1
        else:
            failed += 1
        results.append({
            "id": fid,
            "description": item.description,
            "severity": getattr(item, "severity", "medium"),
            "satisfied": satisfied,
        })
    # P0-1: 检测执行后失效 status 缓存(前端 runCheck 后 loadStatus 应拿最新数据)
    _invalidate_status_cache()
    return _json({
        "results": results,
        "total": len(results),
        "passed": passed,
        "failed": failed,
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
    })


def _invalidate_status_cache():
    """失效 /api/status TTL 缓存(数据变更后调用, 下次请求强制重新检测)。"""
    with _get_status_cache_lock():
        _STATUS_CACHE["ts_epoch"] = 0
        _STATUS_CACHE["payload"] = None


# /api/status check 结果 TTL 缓存(P0-1 优化): 面板每 30s 自动刷新会触发
# 全量并行 check(192 项最坏 ~40s), 挂着不动也持续占用 CPU/IO 且任务堆积。
# 加 60s TTL 缓存: 刷新间隔内直接返回上次结果, 手动"检测全部"可 ?force=1 绕过。
_STATUS_CACHE = {"ts_epoch": 0, "payload": None}
_STATUS_CACHE_TTL = 60  # 秒
_STATUS_CACHE_LOCK = None  # 延迟初始化 threading.Lock(模块加载时线程环境未就绪)


def _get_status_cache_lock():
    global _STATUS_CACHE_LOCK
    if _STATUS_CACHE_LOCK is None:
        import threading
        _STATUS_CACHE_LOCK = threading.Lock()
    return _STATUS_CACHE_LOCK


@route("GET", "/api/status")
def api_status(request):
    """整体状态统计(满足/未通过/危害分布)。

    并行 check 提速: 103 项每项 3s 超时, 并行(8 workers)整体 ~40s 而非 309s。
    TTL 缓存(60s): 自动刷新读缓存, ?force=1 强制重新检测(手动触发用)。
    """
    force = request.query_get("force", "") in ("1", "true", "yes")
    now = time.time()
    lock = _get_status_cache_lock()

    # 命中缓存且未过期且非强制刷新: 直接返回缓存副本
    with lock:
        cached = _STATUS_CACHE["payload"]
        cache_age = now - _STATUS_CACHE["ts_epoch"]
        if cached is not None and cache_age < _STATUS_CACHE_TTL and not force:
            import copy
            payload = copy.deepcopy(cached)
            payload["cache_hit"] = True
            payload["cache_age"] = int(cache_age)
            return _json(payload)

    # 缓存未命中/过期/强制: 执行全量 check
    items = _get_items()
    from collections import Counter
    check_results = _safe_check_batch(items)
    sev_total = Counter()
    sev_failed = Counter()
    passed = 0
    failed = 0
    for fid, (item, _name) in items.items():
        sev = getattr(item, "severity", "medium")
        sev_total[sev] += 1
        satisfied = check_results.get(fid, False)
        if satisfied:
            passed += 1
        else:
            failed += 1
            sev_failed[sev] += 1
    payload = {
        "total": len(items),
        "passed": passed,
        "failed": failed,
        "by_severity": {
            "high": {"total": sev_total.get("high", 0), "failed": sev_failed.get("high", 0)},
            "medium": {"total": sev_total.get("medium", 0), "failed": sev_failed.get("medium", 0)},
            "low": {"total": sev_total.get("low", 0), "failed": sev_failed.get("low", 0)},
        },
        "lean_mode": _is_lean(),
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "cache_hit": False,
        "cache_age": 0,
    }
    # 更新缓存(深拷贝防调用方后续修改污染缓存)
    with lock:
        import copy
        _STATUS_CACHE["payload"] = copy.deepcopy(payload)
        _STATUS_CACHE["ts_epoch"] = now
    return _json(payload)


def _is_lean():
    """当前是否精简模式(只加载最初 22 个内置加固项)。"""
    try:
        from mapping import is_lean_mode
        return bool(is_lean_mode())
    except Exception:
        return False


@route("GET", "/api/capabilities")
def api_capabilities(request):
    """能力清单: 列出全部 CLI mode 与 Web API 端点(供前端动态生成操作界面)。

    返回 {cli_modes: [...], api_endpoints: [...], dangerous_items: {...}},
    前端可据此渲染模式选择器/操作按钮, 无需硬编码清单。
    """
    # 与 main.py argparse choices 保持一致(动态导入获取, 避免两处硬编码漂移)
    try:
        import main as _main
        import argparse
        # 从 main.py 源码提取 choices(不实例化 parser, 避免副作用)
        import inspect, re
        src = inspect.getsource(_main)
        m = re.search(r'choices=\[([^\]]+)\]', src)
        cli_modes = [s.strip().strip('"').strip("'") for s in m.group(1).split(",")] if m else []
    except Exception:
        cli_modes = []
    # Web 端点从 route 注册表 _ROUTES 读取(模块级字典, 含全部已注册路由)
    try:
        import web_server
        api_endpoints = [
            {"method": method, "path": path}
            for (method, path) in sorted(web_server._ROUTES.keys())
        ]
    except Exception:
        api_endpoints = []
    return _json({
        "cli_modes": cli_modes,
        "cli_mode_count": len(cli_modes),
        "api_endpoints": api_endpoints,
        "api_endpoint_count": len(api_endpoints),
        "dangerous_items": {str(k): v for k, v in DANGEROUS_ITEMS.items()},
        "lean_mode": _is_lean(),
    })


@route("GET", "/api/health")
def api_health(request):
    """轻量健康检查(供负载均衡/监控探活)。

    与 /api/status 的区别: 不执行任何 check(避免 103 项 check 耗时),
    只确认 Web 服务存活 + 关键模块可导入。始终快速返回(<100ms)。
    返回 {status: "ok"/"degraded", checks: {模块: 是否正常}}。
    """
    module_checks = {}
    degraded = False
    for mod_name in ("snapshot", "groups", "state_tracker", "daemon_log",
                     "audit_log", "item_deps", "report", "env_check"):
        try:
            __import__(mod_name)
            module_checks[mod_name] = True
        except ImportError:
            module_checks[mod_name] = False
            degraded = True
    return _json({
        "status": "degraded" if degraded else "ok",
        "checks": module_checks,
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
    }, status=503 if degraded else 200)


@route("GET", "/api/version")
def api_version(request):
    """版本与系统信息(与 CLI --version 配套)。

    返回 {version, items_total, python, platform, uptime_hint}:
    版本号/加固项总数/Python版本/平台信息/服务运行状态。
    """
    try:
        import platform
        import main as _main
        items = _get_items()
        return _json({
            "version": _main.VERSION,
            "items_total": len(items),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "hostname": platform.node(),
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        })
    except Exception as e:
        return _error("获取版本信息失败: %s" % e, 500)


@route("POST", "/api/dry-run")
def api_dry_run(request):
    """加固预演(与 CLI --dry-run 配套): 只列出将执行的计划, 不修改系统。

    请求体与 /api/fix 一致({"ids": [...]} 或 {"group": "ssh"}),
    返回 {plan: [...], total, dangerous}: 每项的 id/description/severity/path/
    当前状态(satisfied), 危险项单独列出(不预演)。
    """
    items = _get_items()
    body = request.json() or {}
    group_name = body.get("group") or request.query_get("group")
    if group_name:
        try:
            import groups as _groups
            group_ids = _groups.group_items(group_name)
            if group_ids is None:
                return _error("分组 '%s' 不存在, 用 --mode groups 查看可用分组" % group_name, 404)
            ids = group_ids
        except Exception as e:
            return _error("解析分组失败: %s" % e, 500)
    else:
        ids = _parse_ids(request, items)
    targets = [fid for fid in ids if fid in items]
    if not targets:
        return _error("无有效加固项", 400)
    dangerous = [fid for fid in targets if fid in DANGEROUS_ITEMS]
    safe_targets = [fid for fid in targets if fid not in DANGEROUS_ITEMS]
    # 并行 check 当前状态(预演展示用, 不修改系统)
    check_results = _safe_check_batch(items)
    plan = []
    for fid in safe_targets:
        item = items[fid][0]
        plan.append({
            "id": fid,
            "description": item.description,
            "severity": getattr(item, "severity", "medium"),
            "path": item.path or "(动态)",
            "currently_satisfied": check_results.get(fid, False),
            "would_fix": not check_results.get(fid, False),
        })
    return _json({
        "plan": plan,
        "total": len(plan),
        "would_fix_count": sum(1 for p in plan if p["would_fix"]),
        "dangerous": [{"id": fid, "reason": DANGEROUS_ITEMS[fid]} for fid in dangerous],
        "dry_run": True,
        "message": "预演完成, 未修改系统; 实际执行: POST /api/fix",
    })


@route("GET", "/api/risk-preview")
def api_risk_preview(request):
    """风险预检(与 CLI fix 前风险确认配套): 执行前预览有风险项。

    查询参数 ?ids=1,2,3 或 ?group=ssh, 返回 {risky_items, risky_count, total_count,
    has_critical}: 供前端在执行加固前展示风险项并要求用户确认(确认一次)。
    前端流程: 先调本接口, 有风险项则弹确认框, 用户确认后带 confirmed=true 调 /api/fix。
    """
    items = _get_items()
    group_name = request.query_get("group")
    if group_name:
        try:
            import groups as _groups
            ids = _groups.group_items(group_name)
            if ids is None:
                return _error("分组 '%s' 不存在" % group_name, 404)
        except Exception as e:
            return _error("解析分组失败: %s" % e, 500)
    else:
        ids = _parse_ids(request, items)
    targets = [fid for fid in ids if fid in items]
    if not targets:
        return _error("无有效加固项", 400)
    try:
        from risk_registry import collect_risky_items
        risky = collect_risky_items(items, targets, DANGEROUS_ITEMS)
        has_critical = any(r["level"] == "critical" for r in risky)
        return _json({
            "risky_items": risky,
            "risky_count": len(risky),
            "total_count": len(targets),
            "has_critical": has_critical,
            "dangerous": [{"id": fid, "reason": DANGEROUS_ITEMS[fid]} for fid in targets if fid in DANGEROUS_ITEMS],
            "message": "本次加固含 %d 个有风险项(共 %d 项)%s" % (
                len(risky), len(targets),
                ", 含管理通道级严重风险" if has_critical else ""),
        })
    except ImportError:
        return _json({"risky_items": [], "risky_count": 0, "total_count": len(targets),
                      "has_critical": False, "dangerous": [],
                      "message": "risk_registry 不可用"})


@route("POST", "/api/fix")
def api_fix(request):
    """执行加固(自动创建快照), 返回执行结果; 支持 parallel=true 并行执行,
    支持 group=<分组名> 按分组加固(如 ssh/nginx/mysql/redis/postgresql)。

    加固完成返回 snapshot_id, 前端可展示还原命令:
      security-baseline --mode restore --snapshot <snapshot_id>
    """
    items = _get_items()
    body = request.json() or {}
    # 按分组解析目标项: group 参数优先于 ids
    group_name = body.get("group") or request.query_get("group")
    if group_name:
        try:
            import groups as _groups
            group_ids = _groups.group_items(group_name)
            if group_ids is None:
                return _error("分组 '%s' 不存在, 用 --mode groups 查看可用分组" % group_name, 404)
            ids = group_ids
        except Exception as e:
            return _error("解析分组失败: %s" % e, 500)
    else:
        ids = _parse_ids(request, items)
    targets = [fid for fid in ids if fid in items]
    if not targets:
        return _error("无有效加固项", 400)
    # 危险项拦截: 22/23 默认不允许通过 API 执行(与 CLI 护栏一致)
    dangerous = [fid for fid in targets if fid in DANGEROUS_ITEMS]
    if dangerous:
        return _error(
            "高危项 %s 不允许通过 API 执行(可能导致SSH中断), 请用 CLI --allow-dangerous" % dangerous,
            403)

    # 风险确认机制(与 CLI fix 一致): 有风险项(改SSH/重启服务/SELinux/密码锁定/
    # 关键内核/挂载/设备禁用/PAM/GRUB等)时, 需 confirmed=true 才执行,
    # 否则返回 409 + 风险项列表供前端展示确认(确认一次覆盖全部风险项)
    confirmed = body.get("confirmed", False) or request.query_get("confirmed") == "true"
    if not confirmed:
        try:
            from risk_registry import collect_risky_items
            risky = collect_risky_items(items, targets, DANGEROUS_ITEMS)
            if risky:
                return _json({
                    "need_confirm": True,
                    "risky_items": risky,
                    "risky_count": len(risky),
                    "total_count": len(targets),
                    "message": "本次加固含 %d 个有风险项(共 %d 项), 可能导致服务中断/管理通道断开, "
                               "请确认后带 confirmed=true 重新提交" % (len(risky), len(targets)),
                }, status=409)
        except ImportError:
            pass  # risk_registry 缺失不影响主流程(向后兼容)

    # 创建快照
    snap_id = None
    try:
        from snapshot import create_snapshot
        snap_id, _ = create_snapshot(items, targets, tags=["pre-fix", "web"])
    except Exception:
        pass

    # 临时设置(0.1.1-11 新功能): temp_duration>0 时, 加固成功后自动排一个
    # cancel(取消加固)定时任务, 到期用快照还原到加固前状态——用于"先临时试用新参数,
    # 确认无问题再转永久"场景(典型: 改 SSH 端口, 先临时生效测试可连, 超时自动回滚防失联)。
    # temp_duration 范围防护(60~86400 秒, 即 1 分钟~24 小时; 0/缺省=永久加固不排回滚)。
    temp_duration = 0
    raw_temp = body.get("temp_duration") or request.query_get("temp_duration")
    if raw_temp is not None:
        try:
            temp_duration = int(raw_temp)
        except (TypeError, ValueError):
            temp_duration = 0
        if temp_duration != 0:
            temp_duration = max(60, min(temp_duration, 86400))

    # 加固成功后若 temp_duration>0, 自动排 cancel 任务(到期用快照还原)
    def _schedule_temp_rollback():
        """临时设置回滚任务: 到期用本次快照还原加固前状态。返回 job_id 或 None。
        依赖快照: snap_id 为 None(快照创建失败)时不排回滚, 返回 None 由调用方告知。"""
        if temp_duration <= 0 or not snap_id:
            return None
        try:
            import schedule_store as store
            job = store.add_job(
                "cancel", targets,
                run_at=time.time() + temp_duration,
                snapshot=snap_id,
            )
            return job.get("job_id")
        except Exception:
            return None

    # 临时设置结果字段: 快照缺失导致无法排回滚时显式标注(防用户误以为有回滚实际没有)
    def _temp_result_fields(rb_job):
        if temp_duration <= 0:
            return {}
        if rb_job:
            return {
                "temp_duration": temp_duration,
                "rollback_job_id": rb_job,
                "rollback_at": time.strftime(
                    "%Y-%m-%d %H:%M:%S", time.localtime(time.time() + temp_duration)),
            }
        # 快照缺失/排任务失败: 明确告知临时设置已生效但无自动回滚(需手动还原)
        return {
            "temp_duration": temp_duration,
            "rollback_job_id": None,
            "warning": "临时设置已生效, 但快照创建失败或无快照, 未排自动回滚任务; "
                       "到期需手动恢复(security-baseline --mode recovery --opt <项>)",
        }

    # 并行执行(parallel=true 时启用)
    body = request.json() or {}
    use_parallel = body.get("parallel", False) or request.query_get("parallel") == "true"
    done = 0
    failed_items = []
    if use_parallel and len(targets) > 1:
        try:
            from parallel_fix import parallel_fix
            # workers 范围防护(1~16, 超范围回退默认 4):
            # 负数/0 会让 ThreadPoolExecutor 直接 ValueError 崩,
            # 超大值(如 1000)会创建过多线程耗尽内存/句柄
            raw_workers = body.get("workers", 4)
            if isinstance(raw_workers, bool) or not isinstance(raw_workers, (int, float)):
                raw_workers = 4
            workers = max(1, min(int(raw_workers), 16))
            pf_result = parallel_fix(items, targets, max_workers=workers)
            done = len(pf_result.done)
            failed_items = [{"id": fid, "error": err} for fid, err, _ in pf_result.failed]
            resp = {
                "done": done,
                "failed": len(failed_items),
                "failed_items": failed_items,
                "snapshot_id": snap_id,
                "parallel": True,
                "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            }
            # 临时设置: 成功项>0 且 temp_duration>0 时排回滚任务(显式告知快照缺失)
            if done > 0 and temp_duration > 0:
                resp.update(_temp_result_fields(_schedule_temp_rollback()))
            return _json(resp)
        except Exception as e:
            # 并行失败回退串行
            pass

    # 串行执行(默认)
    for fid in targets:
        try:
            items[fid][0].run()
            done += 1
        except Exception as e:
            failed_items.append({"id": fid, "error": str(e)})
    resp = {
        "done": done,
        "failed": len(failed_items),
        "failed_items": failed_items,
        "snapshot_id": snap_id,
        "parallel": False,
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    # 临时设置: 成功项>0 且 temp_duration>0 时排回滚任务(显式告知快照缺失)
    if done > 0 and temp_duration > 0:
        resp.update(_temp_result_fields(_schedule_temp_rollback()))
    return _json(resp)


@route("GET", "/api/snapshots")
def api_snapshots(request):
    """快照列表。"""
    try:
        from snapshot import list_snapshots
        snaps = list_snapshots(tag=request.query_get("tag"))
        result = [
            {
                "snapshot_id": s["snapshot_id"],
                "created_at": s["created_at"],
                "hostname": s["hostname"],
                "fix_ids": s["fix_ids"],
                "file_count": len(s.get("files", [])),
                "tags": s.get("tags", []),
                "env_fingerprint": s.get("env_fingerprint", ""),
            }
            for s in snaps
        ]
        return _json({"snapshots": result, "total": len(result)})
    except Exception as e:
        return _error("获取快照失败: %s" % e, 500)


@route("GET", "/api/snapshots/")
def api_snapshot_detail(request):
    """单个快照详情(路径前缀匹配 /api/snapshots/{id})。"""
    snap_id = request.path.rsplit("/", 1)[-1]
    try:
        from snapshot import get_snapshot
        meta = get_snapshot(snap_id)
        if meta is None:
            return _error("快照 '%s' 不存在" % snap_id, 404)
        return _json(meta)
    except Exception as e:
        return _error("获取快照详情失败: %s" % e, 500)


@route("DELETE", "/api/snapshots/")
def api_snapshot_delete(request):
    """删除快照(路径前缀匹配 /api/snapshots/{id})。"""
    snap_id = request.path.rsplit("/", 1)[-1]
    try:
        from snapshot import delete_snapshot
        deleted, gc_removed = delete_snapshot(snap_id)
        if deleted:
            return _json({
                "message": "快照 %s 已删除, 清理孤儿文件 %d 个" % (snap_id, gc_removed),
                "gc_removed": gc_removed,
            })
        return _error("快照 '%s' 不存在" % snap_id, 404)
    except Exception as e:
        return _error("删除快照失败: %s" % e, 500)


@route("POST", "/api/snapshots/meta")
def api_snapshot_meta_update(request):
    """更新快照标签与备注(0.1.1-12 功能拓展, 高危操作记录审计日志)。

    请求体 {"snapshot_id": "...", "tags": [...](可选), "note": "..."(可选)}:
    快照多了分不清用途时标注(哪个是加固前/上线前); 标签影响轮转保留。
    只更新 meta.json 不动备份文件(回滚保障只读)。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    snapshot_id = body.get("snapshot_id")
    if not snapshot_id:
        return _error("缺少必填参数 snapshot_id", 400)
    # snapshot_id 格式校验(与导出/删除端点同款: 仅允许字母数字/横线/下划线/点)
    import re as _re
    if not _re.match(r'^[A-Za-z0-9._-]+$', str(snapshot_id)):
        return _error("非法 snapshot_id: %s" % snapshot_id, 400)
    tags = body.get("tags")  # None = 不修改
    note = body.get("note")  # None = 不修改
    if tags is None and note is None:
        return _error("tags 与 note 至少传一个", 400)
    try:
        from snapshot import update_snapshot_meta
        ok, msg = update_snapshot_meta(snapshot_id, tags=tags, note=note)
        if ok:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("更新快照元数据失败: %s" % e, 500)


@route("GET", "/api/snapshots/export")
def api_snapshot_export(request):
    """导出快照为 tar.gz 附件下载(0.1.1-12, 跨机迁移/离线归档)。

    查询参数: id 快照 ID(必填)
    返回 application/gzip + Content-Disposition 附件下载;
    归档自包含(meta.json + files/*), 导入端不依赖原机任何状态。
    """
    snap_id = request.query_get("id", "").strip()
    if not snap_id:
        return _error("缺少必填参数 id(快照 ID)", 400)
    try:
        import snapshot as snap
        import tempfile
        # 导出到临时文件再读回(export_snapshot 写文件; 内存小机器不宜直接 BytesIO 大归档)
        tmp_dir = tempfile.mkdtemp(prefix="snap-export-")
        dest = os.path.join(tmp_dir, "snapshot-%s.tar.gz" % snap_id)
        ok, path_or_err, fc = snap.export_snapshot(snap_id, dest)
        if not ok:
            status = 404 if "不存在" in path_or_err else 500
            return _error(path_or_err, status)
        with open(dest, "rb") as f:
            payload = f.read()
        try:
            os.remove(dest)
            os.rmdir(tmp_dir)
        except OSError:
            pass
        from web_server import Response
        resp = Response(200, payload, "application/gzip")
        resp.headers["Content-Disposition"] = 'attachment; filename="snapshot-%s.tar.gz"' % snap_id
        return resp
    except Exception as e:
        return _error("导出快照失败: %s" % e, 500)


@route("POST", "/api/snapshots/import")
def api_snapshot_import(request):
    """从 tar.gz 归档导入快照(0.1.1-12, 跨机迁移/离线还原)。

    请求体 JSON: {"data": "<base64 编码的 tar.gz>", "new_id": "可选自定义 ID",
                  "overwrite": false}
    用 base64 而非原始二进制 body: 框架的 request.body 是 utf-8 解码字符串
    (errors=replace), 二进制会被替换字符破坏(实测 gzip 魔数 0x1f 0x8b 里的
    0x8b 不是合法 utf-8 起始字节); base64 仅 ASCII 无损。
    32MB body 上限对应约 24MB 原始归档, 快照通常远小于此。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败", 400)
    data_b64 = body.get("data", "")
    if not data_b64:
        return _error("缺少必填字段 data(base64 编码的 tar.gz)", 400)
    if len(data_b64) > 34 * 1024 * 1024:
        return _error("归档过大(base64 后最大 32MB)", 400)
    import base64
    try:
        payload = base64.b64decode(data_b64, validate=True)
    except (ValueError, TypeError) as e:
        return _error("base64 解码失败: %s" % e, 400)
    try:
        import snapshot as snap
        import tempfile
        # import_snapshot 从文件读; 写临时文件(0600, 用完即删)
        fd, tmp_path = tempfile.mkstemp(prefix="snap-import-", suffix=".tar.gz")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(payload)
            ok, sid_or_err, restored = snap.import_snapshot(
                tmp_path, new_id=body.get("new_id") or None,
                overwrite=bool(body.get("overwrite")))
        finally:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        if ok:
            return _json({"success": True, "snapshot_id": sid_or_err,
                          "restored_files": restored,
                          "message": "快照导入成功: %s (%d 个文件)" % (sid_or_err, restored)})
        status = 400 if any(k in sid_or_err for k in ("非法", "缺少", "解析", "不存在", "穿越", "逃逸")) else 500
        return _error(sid_or_err, status)
    except Exception as e:
        return _error("导入快照失败: %s" % e, 500)


@route("GET", "/api/snapshots/file-content")
def api_snapshot_file_content(request):
    """读取快照中单个文件的备份内容(0.1.1-11 功能优化)。

    查询参数:
      snapshot  快照 ID(必填)
      path      原始文件路径(必填, 如 /etc/ssh/sshd_config)
      max_size  最大返回字节数(缺省 65536, 范围 1024~1048576, 防大文件撑爆响应)
    返回 {content, path, snapshot_file, truncated, size}:
    content 为文件文本内容(UTF-8 解码, 非法字节替换);
    truncated=True 表示文件超 max_size 被截断(仅返回前 max_size 字节)。
    安全: path 必须在快照的 files 列表内(防任意文件读取),
    snapshot_file 必须在快照共享区内(防路径穿越)。
    """
    snap_id = request.query_get("snapshot")
    path = request.query_get("path")
    if not snap_id or not path:
        return _error("缺少必填参数 snapshot(快照ID)与 path(文件路径)", 400)
    max_size = 65536
    raw_size = request.query_get("max_size")
    if raw_size and str(raw_size).isdigit():
        max_size = max(1024, min(int(raw_size), 1048576))
    try:
        from snapshot import get_snapshot
        meta = get_snapshot(snap_id)
        if meta is None:
            return _error("快照 '%s' 不存在" % snap_id, 404)
        # path 必须在快照的 files 列表内(防任意文件读取)
        files = meta.get("files", [])
        target = None
        for f in files:
            if f.get("path") == path:
                target = f
                break
        if target is None:
            return _error("文件 '%s' 不在快照 '%s' 的备份列表内" % (path, snap_id), 404)
        snap_file = target.get("snapshot_file")
        if not snap_file or not os.path.exists(snap_file):
            return _error("快照备份文件不存在(可能已被清理): %s" % snap_file, 404)
        # 路径穿越防护: snapshot_file 必须在快照共享区内
        from snapshot import _shared_dir
        shared_root = os.path.realpath(_shared_dir())
        real_file = os.path.realpath(snap_file)
        if not real_file.startswith(shared_root + os.sep):
            return _error("非法快照文件路径(不在共享区内)", 403)
        # 读取内容(大小限制, 防大文件撑爆响应)
        size = os.path.getsize(real_file)
        truncated = size > max_size
        with open(real_file, "rb") as f:
            raw = f.read(max_size)
        content = raw.decode("utf-8", errors="replace")
        return _json({
            "content": content,
            "path": path,
            "snapshot": snap_id,
            "snapshot_file": snap_file,
            "size": size,
            "truncated": truncated,
            "returned_bytes": len(raw),
        })
    except Exception as e:
        return _error("读取快照文件内容失败: %s" % e, 500)


@route("GET", "/api/snapshots-diff")
def api_snapshots_diff(request):
    """两个快照间 diff 对比。"""
    sid_a = request.query_get("a")
    sid_b = request.query_get("b")
    if not sid_a or not sid_b:
        return _error("需要 a 和 b 两个快照 ID 参数", 400)
    try:
        from snapshot import diff_snapshots
        entries = diff_snapshots(sid_a, sid_b)
        if entries is None:
            return _error("快照 '%s' 或 '%s' 不存在" % (sid_a, sid_b), 404)
        return _json({"a": sid_a, "b": sid_b, "entries": entries})
    except Exception as e:
        return _error("对比失败: %s" % e, 500)


@route("POST", "/api/mark-baseline")
def api_mark_baseline(request):
    """标记/取消基线快照(与 CLI --mode mark-baseline 配套)。

    请求体 {"snapshot": "<id>", "unmark": false}: snapshot 缺省最近快照,
    unmark=True 取消基线标签(恢复参与轮转)。基线快照轮转时保留不删。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    from snapshot import mark_baseline, unmark_baseline, list_snapshots
    snap_id = body.get("snapshot")
    unmark = bool(body.get("unmark", False))
    if not snap_id:
        snaps = list_snapshots()
        if not snaps:
            return _error("无快照可标记, 先执行 fix 创建快照", 400)
        snap_id = snaps[0]["snapshot_id"]  # 倒序第一个是最新
    if unmark:
        ok, msg = unmark_baseline(snap_id)
    else:
        ok, msg = mark_baseline(snap_id)
    if ok:
        return _json({"success": True, "snapshot": snap_id,
                      "unmark": unmark, "message": msg})
    return _error(msg, 404)


@route("POST", "/api/restore")
def api_restore(request):
    """还原快照。"""
    body = request.json() or {}
    snap_id = body.get("snapshot_id") or request.query_get("snapshot_id") or "latest"
    # 快照 ID 格式校验(仅允许 latest 或字母数字/横线/下划线, 防路径遍历或注入)
    if snap_id != "latest":
        import re
        if not re.match(r'^[a-zA-Z0-9_-]+$', str(snap_id)):
            return _error("非法快照 ID: %s(仅允许字母数字/横线/下划线或 latest)" % snap_id, 400)
        # 快照 ID 长度防护(防过长 ID 导致缓冲区溢出)
        if len(str(snap_id)) > 128:
            return _error("快照 ID 过长(最大 128 字符)", 400)
    try:
        from snapshot import restore_snapshot
        restored, skipped, meta = restore_snapshot(snap_id)
        if meta is None:
            return _error("快照 '%s' 不存在" % snap_id, 404)
        return _json({
            "restored": restored,
            "skipped": skipped,
            "snapshot_id": meta["snapshot_id"],
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        })
    except Exception as e:
        return _error("还原失败: %s" % e, 500)


@route("POST", "/api/recovery")
def api_recovery(request):
    """单项/多项回滚(与 CLI --mode recovery 配套): 执行 recovery() 还原加固项。

    请求体 {"ids": [1,2,3]}: ids 必填(防全量回滚误操作)。
    返回 {done, failed, results}: 每项 recovery 执行结果与当前状态。
    与 restore(快照还原)区别: recovery 是逐项调用加固项的 recovery() 方法,
    restore 是按快照整体还原文件; recovery 更细粒度(单项可回滚)。
    """
    items = _get_items()
    body = request.json() or {}
    ids = body.get("ids")
    # 回滚是破坏性操作, 缺 ids 时必须显式指定(不走 _parse_ids 全量缺省,
    # 防误操作全量回滚; 与 verify-rollback 一致要求显式 ids)
    if not ids or not isinstance(ids, list):
        return _error("缺少必填参数 ids(数组), 如 [1,2,3]; 回滚为破坏性操作, 防全量回滚误操作", 400)
    targets = [fid for fid in ids if fid in items]
    if not targets:
        return _error("无有效加固项(ids 均不存在)", 400)
    # 危险项拦截: 22/23 不允许通过 API 回滚(与 CLI 护栏一致)
    dangerous = [fid for fid in targets if fid in DANGEROUS_ITEMS]
    if dangerous:
        return _error("高危项 %s 不允许通过 API 回滚, 请用 CLI" % dangerous, 403)
    results = []
    done = 0
    failed = 0
    for fid in targets:
        item = items[fid][0]
        try:
            item.recovery()
            # 回滚后重新 check 验证状态
            try:
                satisfied = bool(item.check())
            except Exception:
                satisfied = None
            results.append({"id": fid, "result": "success", "satisfied_after": satisfied})
            done += 1
        except Exception as e:
            results.append({"id": fid, "result": "failed", "error": str(e)[:100]})
            failed += 1
    return _json({
        "done": done,
        "failed": failed,
        "results": results,
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
    })


@route("POST", "/api/backup")
def api_backup(request):
    """单项/多项备份(与 CLI --mode backup 配套): 备份加固项涉及的配置文件。

    请求体 {"ids": [1,2,3]}: ids 必填。
    返回 {backed, results}: 每项备份结果与备份文件路径。
    """
    items = _get_items()
    body = request.json() or {}
    ids = body.get("ids")
    # 备份是批量操作, 缺 ids 时必须显式指定(不走 _parse_ids 全量缺省,
    # 防误操作全量备份占用磁盘; 与 recovery 一致要求显式 ids)
    if not ids or not isinstance(ids, list):
        return _error("缺少必填参数 ids(数组), 如 [1,2,3]; 防全量备份误操作", 400)
    targets = [fid for fid in ids if fid in items]
    if not targets:
        return _error("无有效加固项(ids 均不存在)", 400)
    from base_function import backup_file
    from config import fixed_config
    initial_dir = fixed_config().Initial_dir
    results = []
    backed = 0
    for fid in targets:
        item = items[fid][0]
        path = getattr(item, "path", "")
        if not path:
            results.append({"id": fid, "result": "skipped", "reason": "无固定配置文件"})
            continue
        if not os.path.exists(path):
            results.append({"id": fid, "result": "skipped", "reason": "文件不存在: %s" % path})
            continue
        try:
            backup_file(initial_dir, path)
            bak_file = os.path.join(initial_dir, os.path.basename(path) + "_initialbak")
            results.append({"id": fid, "result": "success", "backup_file": bak_file})
            backed += 1
        except Exception as e:
            results.append({"id": fid, "result": "failed", "error": str(e)[:100]})
    return _json({
        "backed": backed,
        "results": results,
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
    })


@route("POST", "/api/restore-fix")
def api_restore_fix(request):
    """恢复加固(单项或多项): 重新执行 run() 恢复加固, 成功后清除状态记录。"""
    items = _get_items()
    body = request.json() or {}
    ids = body.get("ids") or _parse_ids(request, items)
    targets = [fid for fid in ids if fid in items]
    if not targets:
        return _error("无有效加固项", 400)

    import state_tracker
    results = []
    done = 0
    failed = 0
    for fid in targets:
        item = items[fid][0]
        # 当前已满足则直接清除状态记录
        try:
            if item.check():
                state_tracker.clear_item_state(fid)
                results.append({"id": fid, "status": "already_satisfied", "message": "已满足, 清除状态记录"})
                continue
        except Exception:
            pass
        # 恢复加固
        try:
            item.run()
            state_tracker.clear_item_state(fid)
            done += 1
            results.append({"id": fid, "status": "success", "message": "恢复加固完成"})
        except Exception as e:
            failed += 1
            results.append({"id": fid, "status": "failed", "message": str(e)})

    return _json({
        "done": done,
        "failed": failed,
        "results": results,
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
    })


@route("GET", "/api/fix-progress")
def api_fix_progress(request):
    """查询最近一次并行执行的实时进度。"""
    try:
        from parallel_fix import get_last_progress
        progress = get_last_progress()
        if progress is None:
            return _json({"running": False, "message": "无并行执行记录"})
        data = progress.to_dict()
        data["running"] = progress.finished_at is None
        return _json(data)
    except Exception as e:
        return _error("查询进度失败: %s" % e, 500)


@route("GET", "/api/logs")
def api_logs(request):
    """加固日志统一查询: daemon 自动加固/audit 审计/command 命令追踪 三类日志。

    查询参数:
      type     日志类型: daemon(自动加固) / audit(审计) / command(命令追踪), 默认 daemon
      item_id  按加固项 ID 过滤
      limit    最多返回条数, 默认 50
    """
    log_type = request.query_get("type", "daemon")
    item_id = request.query_get("item_id")
    limit = int(request.query_get("limit", "50") or 50)
    if item_id:
        try:
            item_id = int(item_id)
        except ValueError:
            item_id = None

    try:
        if log_type == "daemon":
            import daemon_log
            entries = daemon_log.read_log(limit=limit)
            if item_id is not None:
                entries = [e for e in entries if e.get("item_id") == item_id]
            return _json({"type": "daemon", "entries": entries, "total": len(entries)})
        elif log_type == "audit":
            import audit_log
            entries = audit_log.read_log(limit=limit, item_id=item_id)
            return _json({"type": "audit", "entries": entries, "total": len(entries)})
        elif log_type == "command":
            import command_tracker
            entries = command_tracker.get_commands(item_id=item_id, limit=limit)
            return _json({"type": "command", "entries": entries, "total": len(entries)})
        else:
            return _error("未知日志类型: %s (支持 daemon/audit/command)" % log_type, 400)
    except Exception as e:
        return _error("查询日志失败: %s" % e, 500)


@route("GET", "/api/timeline")
def api_timeline(request):
    """统一操作时间线: 合并 audit/daemon/alert 三源, 按时间倒序统一展示。

    可用性增强 #3: 用户此前要在加固日志(daemon)/审计日志(audit)/告警历史
    (alert) 三个入口来回切换才能看清"最近发生了什么"; 此端点合并三源,
    统一 {ts, ts_epoch, type, source, title, detail, level, result, item_id}
    结构, 按 ts_epoch 倒序, 支持 type/source 过滤。

    查询参数:
      limit   返回条数(默认 100, 上限 300 防响应过大)
      type    按类型过滤(auto_fix/fix/run/alert/... 可选)
      source  按来源过滤(audit/daemon/alert, 可选)
    """
    try:
        limit = max(1, min(int(request.query_get("limit", "100") or 100), 300))
    except ValueError:
        limit = 100
    type_filter = request.query_get("type") or None
    source_filter = request.query_get("source") or None

    import audit_log
    import daemon_log
    import sysadmin
    from base_function import get_current_time

    entries = []

    # 源 1: 审计日志(手动操作: 登录/检测/加固/快照/策略 等)
    if not source_filter or source_filter == "audit":
        try:
            for e in audit_log.read_log(limit=limit):
                action = e.get("action", "")
                entries.append({
                    "ts": e.get("ts", ""),
                    "ts_epoch": e.get("ts_epoch", 0),
                    "type": action,
                    "source": "audit",
                    "title": _timeline_audit_title(action, e),
                    "detail": e.get("detail", ""),
                    "level": "info",
                    "result": e.get("result", ""),
                    "item_id": e.get("item_id"),
                    "operator": e.get("operator", ""),
                    "snapshot": e.get("snapshot", ""),
                })
        except Exception:
            pass  # 单源失败不阻塞其他源(与时间线降级语义一致)

    # 源 2: 守护进程日志(自动加固/轮次汇总)
    if not source_filter or source_filter == "daemon":
        try:
            for e in daemon_log.read_log(limit=limit):
                etype = e.get("type", "")
                if etype == "round_summary":
                    title = "定时巡检: 检测 %d 项, 自动加固 %d 项, 失败 %d 项" % (
                        e.get("checked", 0), e.get("fixed", 0), e.get("failed", 0))
                else:
                    title = e.get("description", "") or "自动加固项 %s" % e.get("item_id", "?")
                entries.append({
                    "ts": e.get("ts", ""),
                    "ts_epoch": e.get("ts_epoch", 0),
                    "type": etype,
                    "source": "daemon",
                    "title": title,
                    "detail": e.get("detail", ""),
                    "level": "info" if e.get("result") == "success" else "warning",
                    "result": e.get("result", ""),
                    "item_id": e.get("item_id"),
                })
        except Exception:
            pass

    # 源 3: 告警历史(文件完整性/证书/安全更新 等触发的告警)
    if not source_filter or source_filter == "alert":
        try:
            for e in sysadmin.get_alert_history(limit=limit).get("history", []):
                entries.append({
                    "ts": e.get("ts", ""),
                    "ts_epoch": e.get("ts_epoch", 0),
                    "type": "alert",
                    "source": "alert",
                    "title": e.get("title", ""),
                    "detail": e.get("message", ""),
                    "level": e.get("level", "info"),
                    "result": "sent" if e.get("sent") else "pending",
                    "channels": e.get("channels", []),
                })
        except Exception:
            pass

    # 统一按 ts_epoch 倒序(最新在前); ts_epoch 缺失的补 0 排最后
    entries.sort(key=lambda x: x.get("ts_epoch", 0), reverse=True)

    # type 过滤(在合并后过滤, 保证 limit 语义作用于过滤后结果)
    if type_filter:
        entries = [e for e in entries if e.get("type") == type_filter]

    entries = entries[:limit]
    return _json({
        "entries": entries,
        "total": len(entries),
        "sources": {"audit": "审计日志", "daemon": "自动加固", "alert": "告警历史"},
    })


def _timeline_audit_title(action, entry):
    """审计日志动作类型 → 人类可读标题(时间线展示用)。"""
    titles = {
        "login": "登录系统",
        "logout": "登出系统",
        "login_failed": "登录失败",
        "run_check": "检测加固项",
        "run_fix": "加固项 %s" % entry.get("item_id", "?"),
        "snapshot_create": "创建快照 %s" % entry.get("snapshot", ""),
        "snapshot_restore": "还原快照 %s" % entry.get("snapshot", ""),
        "snapshot_delete": "删除快照 %s" % entry.get("snapshot", ""),
        "policy_change": "修改策略配置",
        "report_download": "下载报告",
        "alert_check": "一键巡检",
        "service_control": "服务管理",
        "process_kill": "终止进程",
        "user_create": "创建用户",
        "user_delete": "删除用户",
        "schedule_add": "添加定时任务",
        "schedule_delete": "删除定时任务",
    }
    return titles.get(action, action or "未知操作")


@route("GET", "/api/sandbox")
def api_sandbox_list(request):
    """列出活跃隔离环境。"""
    try:
        import web_sandbox
        return _json({"sandboxes": web_sandbox.list_sandboxes()})
    except Exception as e:
        return _error("查询隔离环境失败: %s" % e, 500)


@route("POST", "/api/sandbox")
def api_sandbox_create(request):
    """创建隔离环境(临时生成, 默认 30 分钟自动销毁)。"""
    body = request.json() or {}
    ttl = body.get("ttl", 30 * 60)
    try:
        import web_sandbox
        sandbox_id, root = web_sandbox.create_sandbox(ttl=ttl)
        return _json({
            "sandbox_id": sandbox_id,
            "root": root,
            "ttl": ttl,
            "message": "隔离环境已创建, %d 分钟后自动销毁" % (ttl // 60),
        }, 201)
    except Exception as e:
        return _error("创建隔离环境失败: %s" % e, 500)


@route("POST", "/api/sandbox/exec")
def api_sandbox_exec(request):
    """在隔离环境执行命令。"""
    body = request.json() or {}
    sandbox_id = body.get("sandbox_id")
    command = body.get("command")
    if not sandbox_id or not command:
        return _error("需要 sandbox_id 和 command 参数", 400)
    try:
        import web_sandbox
        code, stdout, stderr = web_sandbox.exec_command(
            sandbox_id, command, timeout=body.get("timeout", 30))
        return _json({
            "sandbox_id": sandbox_id,
            "command": command,
            "exit_code": code,
            "stdout": stdout,
            "stderr": stderr,
        })
    except web_sandbox.SandboxError as e:
        return _error(str(e), 404)
    except Exception as e:
        return _error("执行命令失败: %s" % e, 500)


@route("GET", "/api/sandbox/file")
def api_sandbox_read_file(request):
    """读取隔离环境内文件。"""
    sandbox_id = request.query_get("sandbox_id")
    path = request.query_get("path")
    if not sandbox_id or not path:
        return _error("需要 sandbox_id 和 path 参数", 400)
    try:
        import web_sandbox
        content = web_sandbox.read_file(sandbox_id, path)
        return _json({"sandbox_id": sandbox_id, "path": path, "content": content})
    except web_sandbox.SandboxError as e:
        return _error(str(e), 404)
    except Exception as e:
        return _error("读取文件失败: %s" % e, 500)


@route("POST", "/api/sandbox/file")
def api_sandbox_write_file(request):
    """写入隔离环境内文件。"""
    body = request.json() or {}
    sandbox_id = body.get("sandbox_id")
    path = body.get("path")
    content = body.get("content", "")
    if not sandbox_id or not path:
        return _error("需要 sandbox_id 和 path 参数", 400)
    try:
        import web_sandbox
        abs_path = web_sandbox.write_file(sandbox_id, path, content)
        return _json({
            "sandbox_id": sandbox_id,
            "path": path,
            "message": "文件已写入 %s" % abs_path,
        })
    except web_sandbox.SandboxError as e:
        return _error(str(e), 404)
    except Exception as e:
        return _error("写入文件失败: %s" % e, 500)


@route("DELETE", "/api/sandbox")
def api_sandbox_destroy(request):
    """销毁隔离环境。"""
    sandbox_id = request.query_get("sandbox_id")
    if not sandbox_id:
        body = request.json() or {}
        sandbox_id = body.get("sandbox_id")
    if not sandbox_id:
        return _error("需要 sandbox_id 参数", 400)
    try:
        import web_sandbox
        destroyed = web_sandbox.destroy_sandbox(sandbox_id)
        if destroyed:
            return _json({"message": "隔离环境 %s 已销毁" % sandbox_id})
        return _error("隔离环境 '%s' 不存在" % sandbox_id, 404)
    except Exception as e:
        return _error("销毁隔离环境失败: %s" % e, 500)


@route("GET", "/api/auth/authorize")
def api_auth_authorize(request):
    """浏览器授权验证(0.1.1-12 功能拓展, 学 openclaw 免密授权)。

    Query 参数 code=xxx(CLI --authorize 生成的一次性授权码, 5 分钟有效, 用过即焚):
    验证一次性码 → 签发长期 token(30 天滑动过期, 持久化, 重启不失效)。
    返回 {success, token, username, expires_days};
    前端拿到 token 后存 localStorage, 后续请求带 Authorization: *** <token>,
    不再依赖密码登录(授权码泄露也只能用一次, 长期 token 可随时在用户管理页吊销)。
    """
    code = None
    if hasattr(request, "query_get"):
        code = request.query_get("code")
    if not code:
        return _error("缺少授权码参数 code", 400)
    try:
        import auth
        username = auth.consume_auth_code(code)
        if not username:
            return _error("授权码无效/已过期/已使用(一次性授权码 5 分钟有效, 用过即焚)", 401)
        token = auth.create_long_token(username)
        # 审计日志(授权是高危操作, 记录谁被授权)
        try:
            import audit_log
            audit_log.record("browser_authorize", 0, "success",
                             detail="浏览器授权登录: %s" % username)
        except Exception:
            pass
        return _json({
            "success": True,
            "token": token,
            "username": username,
            "expires_days": 30,
            "message": "授权成功, 已登录为 %s(30 天内免登录, 滑动续期)" % username,
        })
    except Exception as e:
        return _error("授权验证失败: %s" % e, 500)


@route("POST", "/api/login")
def api_login(request):
    """管理员登录(认证白名单, 无需登录)。

    请求体 {"username": "admin", "password": "xxx"}:
    成功返回 {success, token, username, must_change_password} 并设置
    HttpOnly Cookie(sb_token, 8h 滑动过期); 失败返回 401 + 限流提示。
    登录失败限流: 同 IP 连续 5 次失败锁定 5 分钟(防暴力破解)。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    if not username or not password:
        return _error("缺少必填参数 username/password", 400)
    try:
        import auth
        from web_server import Response
        client_ip = request.client_ip()
        ok, msg, must_change = auth.verify_login(username, password, client_ip)
        if not ok:
            return _error(msg, 401)
        token = auth.create_session(username)
        # 同时签发 30 天长期 token(0.1.1-12 浏览器授权): 密码登录也享"后续免登录";
        # 前端存 localStorage, 后续请求带 Authorization: Bearer, 不再依赖 8h session;
        # 长期 token 签发失败不影响本次登录(8h session 仍可用, 软降级)
        long_token = None
        try:
            long_token = auth.create_long_token(username)
        except Exception:
            pass
        resp = Response(200, json.dumps({
            "success": True,
            "token": token,
            "long_token": long_token,
            "username": username,
            "must_change_password": must_change,
            "message": msg,
        }, ensure_ascii=False), "application/json; charset=utf-8")
        # HttpOnly Cookie(防 XSS 窃取), 8h 与 session TTL 一致;
        # 条件 Secure: 面板经反向代理以 HTTPS 暴露时(X-Forwarded-Proto: https)
        # 附加 Secure 属性(仅 HTTPS 传输, 防中间人窃取会话 token);
        # 纯 HTTP 部署(默认绑 127.0.0.1)不加, 否则浏览器拒绝存储 cookie
        forwarded_proto = ""
        if hasattr(request, "headers") and request.headers:
            forwarded_proto = (request.headers.get("X-Forwarded-Proto") or "").strip().lower()
        resp.set_cookie("sb_token", token, max_age=8 * 3600, http_only=True,
                        secure=(forwarded_proto == "https"))
        return resp
    except Exception as e:
        return _error("登录失败: %s" % e, 500)


@route("POST", "/api/logout")
def api_logout(request):
    """登出(注销会话)。

    注销当前 token 会话并清除 Cookie(Max-Age=0 立即过期)。
    """
    try:
        import auth
        from web_server import Response
        token = request.get_token()
        if token:
            auth.revoke_session(token)
            # 同时吊销长期 token(0.1.1-12 浏览器授权): 登出必须让免登录凭证失效,
            # 否则吊销了 8h session 但 30 天长期 token 仍可用(违背登出语义)
            if hasattr(auth, "revoke_long_token"):
                auth.revoke_long_token(token)
        resp = Response(200, json.dumps({"success": True, "message": "已登出"},
                        ensure_ascii=False), "application/json; charset=utf-8")
        resp.delete_cookie("sb_token")
        return resp
    except Exception as e:
        return _error("登出失败: %s" % e, 500)


@route("GET", "/api/current-user")
def api_current_user(request):
    """当前登录用户信息(需登录, 由登录守卫保证)。

    返回 {username, role}: 供前端显示当前登录账户与权限。
    """
    username = getattr(request, "auth_user", None)
    if not username:
        return _error("未登录", 401)
    return _json({"username": username, "role": "admin"})


@route("GET", "/api/users")
def api_users_list(request):
    """用户列表(需登录, 系统管理员管理用户)。

    返回 {users: [{username, role, created_at, must_change_password}]}。
    不含密码哈希(安全)。
    """
    try:
        import auth
        return _json({"users": auth.list_users(), "total": auth.user_count()})
    except Exception as e:
        return _error("获取用户列表失败: %s" % e, 500)


@route("POST", "/api/users")
def api_users_create(request):
    """创建用户(需登录, 系统管理员)。

    请求体 {"username": "xxx", "password": "xxx", "role": "admin"}:
    用户名仅字母数字下划线连字符, 密码至少 8 位。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    role = body.get("role") or "admin"
    try:
        import auth
        ok, msg = auth.create_user(username, password, role)
        if ok:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("创建用户失败: %s" % e, 500)


@route("POST", "/api/users/change-password")
def api_users_change_password(request):
    """修改密码(需登录)。

    请求体 {"username": "xxx", "old_password": "xxx", "new_password": "xxx"}:
    需验证旧密码; 新密码至少 8 位; 修改后注销该用户所有会话(强制重新登录)。
    普通用户只能改自己, 管理员可改任意(当前实现均验证旧密码)。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    username = (body.get("username") or "").strip()
    old_password = body.get("old_password") or ""
    new_password = body.get("new_password") or ""
    if not username or not old_password or not new_password:
        return _error("缺少必填参数 username/old_password/new_password", 400)
    try:
        import auth
        ok, msg = auth.change_password(username, old_password, new_password)
        if ok:
            # 吊销该用户全部长期 token(0.1.1-12 浏览器授权): 改密码后旧免登录凭证
            # 必须全失效强制重新登录, 否则旧密码对应的长期 token 仍可用(安全漏洞)
            if hasattr(auth, "revoke_user_long_tokens"):
                auth.revoke_user_long_tokens(username)
            return _json({"success": True, "message": msg + "(请重新登录)"})
        return _error(msg, 400)
    except Exception as e:
        return _error("修改密码失败: %s" % e, 500)


@route("DELETE", "/api/users/")
def api_users_delete(request):
    """删除用户(需登录, 路径前缀匹配 /api/users/{username})。

    不能删除最后一个管理员账户(防把自己锁死)。
    删除后注销该用户所有会话。
    """
    username = request.path.rstrip("/").split("/")[-1]
    if not username:
        return _error("缺少用户名参数", 400)
    try:
        import auth
        ok, msg = auth.delete_user(username)
        if ok:
            # 吊销该用户全部长期 token(0.1.1-12 浏览器授权): 删除用户后其免登录
            # 凭证必须全失效, 否则被删用户的长期 token 仍能调用 API(安全漏洞)
            if hasattr(auth, "revoke_user_long_tokens"):
                auth.revoke_user_long_tokens(username)
            # 高危操作告警(0.1.1-12 功能拓展): 用户被删除(移除系统访问账户)立即通知运维;
            # 告警失败不阻断删除结果(删除已完成); 软依赖 sysadmin 缺失时不告警
            try:
                import sysadmin
                sysadmin.trigger_alert("user_change",
                                       "用户已删除: %s" % username,
                                       "Web 面板用户 %s 已被删除(所有会话已注销)。\n\n用户账户是系统访问凭证, 删除后该账户无法再登录。若非本人操作请立即排查。" % username,
                                       source="user")
            except Exception:
                pass
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("删除用户失败: %s" % e, 500)


@route("GET", "/api/check-state")
def api_check_state(request):
    """读取最近 check 保存的状态(--save-state), 供外部监控系统接入。

    路径与 CLI --save-state 一致, 支持 SECURITY_BASELINE_STATE_FILE 覆盖。
    文件不存在返回 404 且给提示(引导先执行 check --save-state)。
    """
    state_file = os.environ.get(
        "SECURITY_BASELINE_STATE_FILE",
        os.path.join(LOG_DIR, "check_state.json"),
    )
    if not os.path.exists(state_file):
        return _error("无已保存状态, 先执行: --mode check --save-state", 404)
    try:
        with open(state_file, encoding="utf-8") as f:
            state = json.load(f)
        state["state_file"] = state_file
        return _json(state)
    except (json.JSONDecodeError, IOError, OSError) as e:
        return _error("读取状态失败: %s" % e, 500)


@route("GET", "/api/templates")
def api_templates(request):
    """声明式模板列表(items.d 目录下的所有 JSON 模板)。"""
    try:
        from item_template import load_templates
        templates, errors = load_templates()
        result = []
        for tpl in templates:
            data = tpl.get("data", {})
            result.append({
                "name": tpl.get("name", ""),
                "file": tpl.get("path", ""),
                "id": data.get("id"),
                "description": data.get("description", ""),
                "severity": data.get("severity", "medium"),
                "path": data.get("path", ""),
                "action_count": len(data.get("actions", [])),
                "check_count": len(data.get("checks", [])),
            })
        return _json({"templates": result, "total": len(result),
                      "load_errors": errors})
    except Exception as e:
        return _error("获取模板列表失败: %s" % e, 500)


@route("GET", "/api/templates/custom")
def api_templates_custom(request):
    """内置+自定义加固项模板列表(0.1.1-12 功能拓展, 供模板管理弹窗)。

    返回 {templates: [{name, description, items, builtin}], total}:
    内置模板(minimal/standard/strict) builtin=True 不可删; 自定义模板
    builtin=False 可编辑/删除; items 为加固项 ID 列表(危险项已剔除)。
    与 /api/templates(声明式 JSON 模板)是两套: 本端点返回 ID 列表模板。
    """
    try:
        from templates import all_templates, TEMPLATES
        merged = all_templates()
        result = []
        for name, tpl in merged.items():
            ids = [i for i in tpl.get("items", []) if isinstance(i, int) and i > 0]
            result.append({
                "name": name,
                "description": tpl.get("description", ""),
                "items": ids,
                "item_count": len(ids),
                "builtin": name in TEMPLATES,
            })
        # 内置在前, 自定义在后, 各自按名称排序(稳定展示)
        result.sort(key=lambda t: (not t["builtin"], t["name"]))
        return _json({"templates": result, "total": len(result)})
    except Exception as e:
        return _error("获取模板列表失败: %s" % e, 500)


@route("POST", "/api/templates/save")
def api_templates_save(request):
    """保存自定义加固模板(0.1.1-12 功能拓展, 高危操作记录审计日志)。

    请求体 {"name": "我的模板", "description": "说明", "items": [1,2,3]}:
    勾选加固项组成自定义模板(危险项 22/23 由 save_template 自动剔除)。
    items 必须是正整数列表(至少 1 项); 已存在同名模板时覆盖(视为编辑)。
    返回 {success, message, removed}。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    name = (body.get("name") or "").strip()
    description = (body.get("description") or "").strip()
    items = body.get("items")
    if not name:
        return _error("缺少必填参数 name(模板名)", 400)
    # 模板名格式校验(仅允许中英文/数字/横线/下划线/空格, ≤64 字符, 防路径注入)
    import re as _re
    if len(name) > 64 or not _re.match(r'^[\u4e00-\u9fa5A-Za-z0-9_\- ]+$', name):
        return _error("非法模板名: %s(仅允许中英文/数字/横线/下划线/空格, ≤64 字符)" % name, 400)
    if description and len(description) > 200:
        return _error("模板说明过长(最大 200 字符)", 400)
    if not isinstance(items, list) or not items:
        return _error("items 必须是非空加固项 ID 列表", 400)
    # items 元素必须是正整数(剔除非法值并报告)
    clean = [i for i in items if not isinstance(i, bool) and isinstance(i, int) and i > 0]
    if not clean:
        return _error("items 中无有效的正整数加固项 ID", 400)
    try:
        from templates import save_template
        ok, msg = save_template(name, clean, description=description)
        if ok:
            # 审计日志(save_template 内部不记, 这里补记高危操作)
            try:
                import audit_log
                audit_log.record("save_template", 0, "success",
                                 detail="保存自定义模板: %s(%d 项)" % (name, len(clean)))
            except Exception:
                pass
            return _json({"success": True, "message": msg,
                          "removed": len(items) - len(clean)})
        return _error(msg, 400)
    except Exception as e:
        return _error("保存模板失败: %s" % e, 500)


@route("POST", "/api/templates/delete")
def api_templates_delete(request):
    """删除自定义加固模板(0.1.1-12 功能拓展, 高危操作记录审计日志)。

    请求体 {"name": "模板名"}: 删除自定义模板(内置模板不可删, 返回明确错误)。
    返回 {success, message}。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    name = (body.get("name") or "").strip()
    if not name:
        return _error("缺少必填参数 name(模板名)", 400)
    try:
        from templates import delete_template
        ok, msg = delete_template(name)
        if ok:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("删除模板失败: %s" % e, 500)


@route("POST", "/api/import-items")
def api_import_items(request):
    """批量导入声明式模板到 items.d(与 CLI import-items 配套)。

    请求体 {"src_dir": "/path/to/templates"}: src_dir 必填。
    返回 {imported, skipped, errors, dest_dir}; 目录不存在/无合法模板返回 400。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    src_dir = body.get("src_dir")
    if not src_dir:
        return _error("缺少必填参数 src_dir(模板源目录)")
    try:
        from main import import_items_from_dir
        imported, skipped, errors, dest_dir = import_items_from_dir(src_dir)
        if dest_dir is None:
            return _error(errors[0] if errors else "导入失败", 400)
        return _json({
            "imported": imported,
            "skipped": skipped,
            "errors": errors,
            "dest_dir": dest_dir,
            "message": "用 GET /api/templates 查看, 用 POST /api/check|fix 执行",
        })
    except (OSError, IOError) as e:
        return _error("导入失败(items.d 不可写): %s" % e, 500)


@route("POST", "/api/export-items")
def api_export_items(request):
    """批量导出内置加固项为声明式 JSON 模板(与 CLI export-items 配套)。

    请求体 {"ids": [1,2,3], "out_dir": "/tmp/export"}: ids 缺省全部内置项,
    out_dir 缺省 /tmp/security-baseline-export。返回 {exported, skipped, files}。
    声明式项与无静态计划的内置项自动跳过(无法精确导出)。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    items = _get_items()
    ids = body.get("ids") or list(items.keys())
    valid_ids = [fid for fid in ids if fid in items]
    out_dir = body.get("out_dir") or "/tmp/security-baseline-export"
    try:
        from main import export_items_to_dir
        exported, skipped, files = export_items_to_dir(items, valid_ids, out_dir)
        return _json({
            "exported": exported,
            "skipped": skipped,
            "files": files,
            "out_dir": out_dir,
            "message": "导入方式: 复制到 /etc/security-baseline/items.d/ 即可作为声明式项加载",
        })
    except (OSError, IOError) as e:
        return _error("导出失败(目录不可写): %s" % e, 500)


@route("POST", "/api/verify-rollback")
def api_verify_rollback(request):
    """回滚完整性验证(与 CLI --mode verify-rollback 配套)。

    请求体 {"ids": [1,2,3], "dry_run": false}: ids 必填(防全量执行超时),
    dry_run=True 时只列出将验证的项不真正执行。
    返回 {rows, passed, failed, total}: 每项 fix->check->recovery->check 结果。

    警告: 该接口会真实执行 fix 和 recovery, 影响系统配置; 与 CLI 一样
    仅验证 recovery 是否完整还原, 不同文件项串行验证避免状态竞争。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    ids = body.get("ids") or []
    if not ids or not isinstance(ids, list):
        return _error("缺少必填参数 ids(数组), 防全量执行超时; 如 [1,2,3]")
    dry_run = bool(body.get("dry_run", False))
    items = _get_items()
    # 过滤不存在的项与危险项
    valid_ids = []
    skipped = []
    for fid in ids:
        if fid not in items:
            skipped.append({"id": fid, "reason": "项不存在"})
            continue
        if fid in DANGEROUS_ITEMS:
            skipped.append({"id": fid, "reason": "危险项不验证: " + DANGEROUS_ITEMS[fid]})
            continue
        valid_ids.append(fid)
    if not valid_ids and not dry_run:
        return _json({"rows": [], "passed": 0, "failed": 0, "total": 0,
                      "skipped": skipped, "message": "无可验证项"})
    from main import verify_rollback_items
    target = {k: v for k, v in items.items() if k in valid_ids}
    rows, passed, failed = verify_rollback_items(target, valid_ids, dry_run=dry_run)
    return _json({
        "rows": [{"id": r[0], "description": r[1], "result": r[2],
                  "detail": r[3], "note": r[4]} for r in rows],
        "passed": passed,
        "failed": failed,
        "total": len(rows),
        "dry_run": dry_run,
        "skipped": skipped,
    })


@route("GET", "/api/audit")
def api_audit(request):
    """操作审计日志(与 CLI --mode audit 配套, 0.1.1-12 功能拓展多维度过滤)。

    查询参数(全部可选):
      limit=N       最多返回条数(缺省 100 最大 1000)
      action=       按动作过滤(fix/restore/import_alert_config/...)
      item_id=      按加固项编号过滤
      result=       按结果过滤(success/failed/dry_run/pending)
      operator=     按操作者过滤
      keyword=      关键词子串匹配(action/detail/snapshot, 大小写不敏感)
      since=        起始时间(YYYY-MM-DD 或 YYYY-MM-DD HH:MM:SS)
      until=        截止时间(同上)
    返回 {entries, total, log_size}。
    """
    try:
        import audit_log
        limit = 100
        action = None
        item_id = None
        result = None
        operator = None
        keyword = None
        since = None
        until = None
        if hasattr(request, "query_get"):
            raw = request.query_get("limit")
            if raw and str(raw).isdigit():
                # limit 范围防护(1~1000, 0 或负数回退默认 100)
                limit = max(1, min(int(raw), 1000))
            action = request.query_get("action")
            # action 长度防护(防过长过滤条件导致缓冲区溢出)
            if action and len(str(action)) > 128:
                return _error("action 过长(最大 128 字符)", 400)
            # action 格式校验(仅允许字母数字/下划线/横线, 防注入)
            if action:
                import re
                if not re.match(r'^[a-zA-Z0-9_-]+$', str(action)):
                    return _error("非法 action 值: %s(仅允许字母数字/下划线/横线)" % action, 400)
            raw_id = request.query_get("item_id")
            if raw_id and str(raw_id).isdigit():
                # item_id 范围防护(1~999999, 0 或负数回退 None 不过滤)
                item_id = max(1, min(int(raw_id), 999999))
            result = request.query_get("result")
            # result 枚举校验(防无效值导致过滤全空)
            if result and result not in ("success", "failed", "dry_run", "pending"):
                return _error("非法 result 值: %s(支持 success/failed/dry_run/pending)" % result, 400)
            operator = request.query_get("operator")
            if operator and len(str(operator)) > 128:
                return _error("operator 过长(最大 128 字符)", 400)
            keyword = request.query_get("keyword")
            if keyword and len(str(keyword)) > 256:
                return _error("keyword 过长(最大 256 字符)", 400)
            since = request.query_get("since")
            until = request.query_get("until")
            # 时间格式校验(防错误格式导致字典序比较语义错乱)
            import re as _re
            ts_pat = _re.compile(r'^\d{4}-\d{2}-\d{2}( \d{2}:\d{2}:\d{2})?$')
            if since and not ts_pat.match(str(since)):
                return _error("非法 since 格式: %s(支持 YYYY-MM-DD 或 YYYY-MM-DD HH:MM:SS)" % since, 400)
            if until and not ts_pat.match(str(until)):
                return _error("非法 until 格式: %s(支持 YYYY-MM-DD 或 YYYY-MM-DD HH:MM:SS)" % until, 400)
        entries = audit_log.read_log(limit=limit, action=action, item_id=item_id,
                                     result=result, operator=operator, keyword=keyword,
                                     since=since, until=until)
        return _json({"entries": entries, "total": len(entries),
                      "log_size": os.path.getsize(audit_log.AUDIT_FILE) if os.path.exists(audit_log.AUDIT_FILE) else 0})
    except Exception as e:
        return _error("读取审计日志失败: %s" % e, 500)


def _audit_export_csv(entries):
    """审计日志 CSV 组装(0.1.1-12 功能拓展, 与告警/变更历史导出同款模式)。

    返回带 UTF-8 BOM 的 CSV 字符串(Excel 兼容中文), 列: 时间/动作/加固项/
    结果/操作者/快照/详情。stdlib csv 自动转义逗号/引号/换行。
    """
    import csv as _csv
    import io
    buf = io.StringIO()
    writer = _csv.writer(buf)
    writer.writerow(["时间", "动作", "加固项", "结果", "操作者", "快照", "详情"])
    for e in entries:
        writer.writerow([
            e.get("ts", ""),
            e.get("action", ""),
            e.get("item_id", ""),
            e.get("result", ""),
            e.get("operator", ""),
            e.get("snapshot") or "",
            e.get("detail", ""),
        ])
    return "\ufeff" + buf.getvalue()


@route("GET", "/api/audit/export")
def api_audit_export(request):
    """审计日志 CSV 导出(0.1.1-12 功能拓展, 合规留存, 高危操作记录审计日志)。

    查询参数与 /api/audit 完全同款(limit/action/item_id/result/operator/keyword/
    since/until, limit 上限 5000 供导出更全量), 服务端按相同校验与过滤后导出。
    返回 text/csv + Content-Disposition 附件下载, UTF-8 BOM 兼容 Excel 中文。
    供合规审计导出操作证据链(谁/何时/做了什么/结果)。
    """
    try:
        import audit_log
        limit = 1000
        action = None
        item_id = None
        result = None
        operator = None
        keyword = None
        since = None
        until = None
        if hasattr(request, "query_get"):
            raw = request.query_get("limit")
            if raw and str(raw).isdigit():
                limit = max(1, min(int(raw), 5000))
            action = request.query_get("action")
            if action and len(str(action)) > 128:
                return _error("action 过长(最大 128 字符)", 400)
            if action:
                import re
                if not re.match(r'^[a-zA-Z0-9_-]+$', str(action)):
                    return _error("非法 action 值: %s(仅允许字母数字/下划线/横线)" % action, 400)
            raw_id = request.query_get("item_id")
            if raw_id and str(raw_id).isdigit():
                item_id = max(1, min(int(raw_id), 999999))
            result = request.query_get("result")
            if result and result not in ("success", "failed", "dry_run", "pending"):
                return _error("非法 result 值: %s(支持 success/failed/dry_run/pending)" % result, 400)
            operator = request.query_get("operator")
            if operator and len(str(operator)) > 128:
                return _error("operator 过长(最大 128 字符)", 400)
            keyword = request.query_get("keyword")
            if keyword and len(str(keyword)) > 256:
                return _error("keyword 过长(最大 256 字符)", 400)
            since = request.query_get("since")
            until = request.query_get("until")
            import re as _re
            ts_pat = _re.compile(r'^\d{4}-\d{2}-\d{2}( \d{2}:\d{2}:\d{2})?$')
            if since and not ts_pat.match(str(since)):
                return _error("非法 since 格式: %s(支持 YYYY-MM-DD 或 YYYY-MM-DD HH:MM:SS)" % since, 400)
            if until and not ts_pat.match(str(until)):
                return _error("非法 until 格式: %s(支持 YYYY-MM-DD 或 YYYY-MM-DD HH:MM:SS)" % until, 400)
        entries = audit_log.read_log(limit=limit, action=action, item_id=item_id,
                                     result=result, operator=operator, keyword=keyword,
                                     since=since, until=until)
        content = _audit_export_csv(entries)
        import time as _time
        filename = "audit-log-%s.csv" % _time.strftime("%Y%m%d-%H%M%S")
        # 审计(数据导出敏感操作, 记录条数与过滤条件, 失败不阻断)
        try:
            filters = []
            if action:
                filters.append("action=%s" % action)
            if result:
                filters.append("result=%s" % result)
            if operator:
                filters.append("operator=%s" % operator)
            if keyword:
                filters.append("keyword=%s" % keyword[:20])
            audit_log.record("export_audit_log", 0, "success",
                             detail="导出审计日志 %d 条%s" % (len(entries),
                                 "(%s)" % ", ".join(filters) if filters else ""))
        except Exception:
            pass
        from web_server import Response
        resp = Response(200, content, "text/csv; charset=utf-8")
        resp.headers["Content-Disposition"] = 'attachment; filename="%s"' % filename
        return resp
    except Exception as e:
        return _error("导出审计日志失败: %s" % e, 500)
        return _json({
            "entries": entries,
            "total": len(entries),
            "log_size": audit_log.log_size(),
        })
    except Exception as e:
        return _error("读取审计日志失败: %s" % e, 500)


@route("GET", "/api/daemon-log")
def api_daemon_log(request):
    """daemon 模式修改日志(与 CLI --mode daemon-log 配套)。

    查询参数 ?limit=N(缺省 100, 最大 1000)。
    返回 {entries, total, state}: entries 为日志条目(auto_fix/round_summary),
    state 为 daemon 当前状态(最近一轮 checked/fixed/failed)。
    """
    try:
        import daemon_log
        limit = 100
        if hasattr(request, "query_get"):
            raw = request.query_get("limit")
            if raw and str(raw).isdigit():
                # limit 范围防护(1~1000, 0 或负数回退默认 100)
                limit = max(1, min(int(raw), 1000))
        entries = daemon_log.read_log(limit=limit)
        state = daemon_log.read_state()
        return _json({
            "entries": entries,
            "total": len(entries),
            "state": state,
        })
    except Exception as e:
        return _error("读取 daemon 日志失败: %s" % e, 500)


@route("GET", "/api/fix-history-diff")
def api_fix_history_diff(request):
    """加固项执行历史对比(与 CLI --mode fix-history-diff 配套)。

    查询参数 ?snapshot=<id>&baseline=<id>: snapshot 缺省最近一次快照,
    baseline 缺省该快照前一个。返回 {entries, baseline, snapshot} 差异对比。
    快照不足 2 个或不存在返回 400/404。
    """
    try:
        import fix_history as fh
        import snapshot as ss
        snap_id = request.query_get("snapshot") if hasattr(request, "query_get") else None
        baseline_id = request.query_get("baseline") if hasattr(request, "query_get") else None
        if not snap_id:
            snaps = ss.list_snapshots()
            if len(snaps) < 2:
                return _error("至少需要 2 个快照才能对比, 先执行 fix 创建快照", 400)
            # list_snapshots() 按时间倒序(最新在前): [0] 最近(加固后), [1] 前一个(基线)
            snap_id = snaps[0]["snapshot_id"]
            baseline_id = baseline_id or snaps[1]["snapshot_id"]
        entries, baseline_meta, snapshot_meta = fh.diff_fix_with_baseline(snap_id, baseline_id)
        if entries is None:
            return _error("快照 '%s' 或基线 '%s' 不存在" % (snap_id, baseline_id), 404)
        # entries 序列化: 实际结构 {path, status, diff[list[str]]}
        # diff 行数太多时截断(防响应体过大), 并附截断标记
        serializable = []
        max_diff_lines = 200
        for e in entries:
            diff_lines = e.get("diff", [])
            serializable.append({
                "path": e.get("path", ""),
                "status": e.get("status", ""),
                "diff": diff_lines[:max_diff_lines],
                "diff_total": len(diff_lines),
                "diff_truncated": len(diff_lines) > max_diff_lines,
            })
        return _json({
            "entries": serializable,
            "baseline": {"snapshot_id": baseline_meta["snapshot_id"],
                         "created_at": baseline_meta.get("created_at", "")},
            "snapshot": {"snapshot_id": snapshot_meta["snapshot_id"],
                         "created_at": snapshot_meta.get("created_at", "")},
            "changed_files": len(serializable),
        })
    except Exception as e:
        return _error("生成历史对比失败: %s" % e, 500)


@route("GET", "/api/preview")
def api_preview(request):
    """加固改动预览(与 CLI --mode preview 配套, 只读不修改系统)。

    返回 {items: [...], total}: 每项的 id/description/severity/path/
    kind(builtin/declarative)/action_desc/操作原语明细(声明式项)。
    支持 ?ids=1,2,3 限定范围, 缺省全部项。
    """
    try:
        from declarative_item import DeclarativeFix
        items = _get_items()
        ids_param = request.query_get("ids", "") if hasattr(request, "query_get") else ""
        if ids_param:
            target_ids = {int(p.strip()) for p in ids_param.split(",") if p.strip().isdigit()}
            items = {k: v for k, v in items.items() if k in target_ids}
        result = []
        for fid in sorted(items.keys()):
            item = items[fid][0]
            entry = {
                "id": fid,
                "description": item.description,
                "severity": getattr(item, "severity", "medium"),
                "path": item.path or "(动态)",
            }
            if isinstance(item, DeclarativeFix):
                entry["kind"] = "declarative"
                entry["action_desc"] = "%d 个操作原语" % len(item._actions)
                entry["actions"] = [
                    {"type": a.get("type"),
                     "params": {k: v for k, v in a.items() if k != "type"}}
                    for a in item._actions
                ]
            else:
                entry["kind"] = "builtin"
                entry["action_desc"] = "内置加固逻辑"
            result.append(entry)
        return _json({"items": result, "total": len(result)})
    except Exception as e:
        return _error("生成预览失败: %s" % e, 500)


@route("GET", "/api/baseline-report")
def api_baseline_report(request):
    """基线报告数据(与 CLI --mode baseline-report 配套)。

    返回 {rows: [...], summary: {...}}: 每项的 id/name/description/path/
    satisfied/severity/current_config/suggestion/command; summary 为汇总统计。
    支持 ?ids=1,2,3 限定范围, 缺省全部项。并行 check 提速。
    """
    try:
        from report import collect_report_data, _summary
        items = _get_items()
        # 支持 ?ids=1,2,3 限定范围(query 是 {key: [values]} 结构)
        ids_param = request.query_get("ids", "") if hasattr(request, "query_get") else ""
        if ids_param:
            target_ids = set()
            for part in ids_param.split(","):
                part = part.strip()
                if part.isdigit():
                    target_ids.add(int(part))
            items = {k: v for k, v in items.items() if k in target_ids}
        if not items:
            return _json({"rows": [], "summary": {"total": 0, "passed": 0, "failed": 0, "high_risk": 0}})
        check_results = _safe_check_batch(items)
        rows = collect_report_data(items, check_results)
        return _json({"rows": rows, "summary": _summary(rows)})
    except Exception as e:
        return _error("生成基线报告失败: %s" % e, 500)


@route("GET", "/api/report/download")
def api_report_download(request):
    """基线扫描报告下载(带防篡改签名, Content-Disposition 附件下载)。

    查询参数 ?fmt=html|json(缺省 html) & ?ids=1,2,3(限定范围):
    生成报告 + 自动嵌入 HMAC-SHA256 防篡改签名(report_sign),
    返回文件内容 + Content-Disposition 头(浏览器触发下载);
    响应头 X-Report-Signed: true 标记已签名, X-Report-Signature 签名前缀(展示用)。
    """
    try:
        from report import collect_report_data, render_html, render_json, _summary
        import report_sign
        fmt = request.query_get("fmt", "html") if hasattr(request, "query_get") else "html"
        if fmt not in ("html", "json"):
            return _error("不支持的格式: %s(支持 html/json)" % fmt, 400)
        items = _get_items()
        ids_param = request.query_get("ids", "") if hasattr(request, "query_get") else ""
        if ids_param:
            target_ids = {int(p.strip()) for p in ids_param.split(",") if p.strip().isdigit()}
            items = {k: v for k, v in items.items() if k in target_ids}
        if not items:
            return _error("无有效加固项", 400)
        check_results = _safe_check_batch(items)
        rows = collect_report_data(items, check_results)
        import time as _time
        ts = _time.strftime("%Y-%m-%d %H:%M:%S")
        if fmt == "html":
            content = render_html(rows, title="安全基线扫描报告")
            content = report_sign.sign_report(content, ts=ts, fmt="html")
            content_type = "text/html; charset=utf-8"
            filename = "security-baseline-report-%s.html" % ts.replace(" ", "_").replace(":", "")
        else:
            content = render_json(rows, title="安全基线扫描报告")
            content = report_sign.sign_report(content, ts=ts, fmt="json")
            content_type = "application/json; charset=utf-8"
            filename = "security-baseline-report-%s.json" % ts.replace(" ", "_").replace(":", "")
        # 签名信息(供前端展示"报告已签名防篡改"标记)
        sign_info = report_sign.get_report_info(content, fmt=fmt)
        from web_server import Response
        resp = Response(200, content, content_type)
        resp.headers["Content-Disposition"] = 'attachment; filename="%s"' % filename
        resp.headers["X-Report-Signed"] = "true" if sign_info["has_signature"] else "false"
        resp.headers["X-Report-Signature"] = sign_info["signature_prefix"]
        resp.headers["X-Report-Signature-Ts"] = sign_info["ts"]
        resp.headers["X-Report-Signature-Hostname"] = sign_info["hostname"]
        return resp
    except Exception as e:
        return _error("生成报告下载失败: %s" % e, 500)


@route("POST", "/api/report/verify")
def api_report_verify(request):
    """验证基线扫描报告防篡改签名(完整性校验)。

    请求体 {"content": "<报告内容>", "fmt": "html|json"}:
    上传/粘贴报告内容, 验证 HMAC-SHA256 签名是否匹配(报告未被篡改);
    返回 {valid, message, signature_prefix, ts, hostname}:
      valid=True 签名匹配(报告未被篡改); False 签名不匹配(被篡改)或无签名。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    content = body.get("content") or ""
    fmt = body.get("fmt") or "html"
    if not content:
        return _error("缺少必填参数 content(报告内容)", 400)
    # content 大小防护(防超大报告 DoS): json.loads/HMAC 计算/签名提取
    # 都与内容大小成正比, 数百 MB 输入会耗内存和 CPU; 报告实际最大
    # 几 MB(千项基线 + 配置详情), 10MB 上限远大于正常需求
    if len(content) > 10 * 1024 * 1024:
        return _error("报告内容过大(最大 10MB, 实际 %d 字符)" % len(content), 400)
    if fmt not in ("html", "json"):
        return _error("不支持的格式: %s(支持 html/json)" % fmt, 400)
    try:
        import report_sign
        valid, msg, signature = report_sign.verify_report(content, fmt=fmt)
        sign_info = report_sign.get_report_info(content, fmt=fmt)
        return _json({
            "valid": valid,
            "message": msg,
            "signature_prefix": sign_info["signature_prefix"],
            "ts": sign_info["ts"],
            "hostname": sign_info["hostname"],
        })
    except Exception as e:
        return _error("验证报告失败: %s" % e, 500)


@route("GET", "/api/system/info")
def api_system_info(request):
    """系统综合信息(与 CLI --mode env-check 配套的增强版)。

    返回 {hostname, kernel, os, uptime, load, cpu: {model, cores, usage_percent},
    memory: {total_mb, used_mb, available_mb, usage_percent},
    disk: [{mount, fs_type, total_mb, used_mb, free_mb, usage_percent}], ts}:
    供前端系统状态卡片展示(内存占用/CPU 占用/磁盘使用率/负载)。
    """
    try:
        import sysadmin
        info = sysadmin.get_system_info()
        return _json(info)
    except Exception as e:
        return _error("获取系统信息失败: %s" % e, 500)


@route("GET", "/api/system/services")
def api_system_services(request):
    """系统服务列表(systemd unit 及状态)。

    查询参数 ?limit=N(缺省 200 最大 500) & ?status=active|inactive|failed(过滤)。
    返回 {services: [{name, status, enabled, description}], total}。
    """
    try:
        import sysadmin
        limit = 200
        if hasattr(request, "query_get"):
            raw = request.query_get("limit")
            if raw and str(raw).isdigit():
                limit = min(int(raw), 500)
        services = sysadmin.list_services(limit=limit)
        # 状态过滤
        status_filter = request.query_get("status") if hasattr(request, "query_get") else None
        if status_filter:
            services = [s for s in services if s.get("status") == status_filter or s.get("sub") == status_filter]
        return _json({"services": services, "total": len(services)})
    except Exception as e:
        return _error("获取服务列表失败: %s" % e, 500)


@route("GET", "/api/system/services/")
def api_system_service_detail(request):
    """单个服务详细状态(路径前缀匹配 /api/system/services/{name})。

    返回 {name, status, enabled, pid, memory_mb, started_at, description, logs}。
    """
    name = request.path.rstrip("/").split("/")[-1]
    if not name:
        return _error("缺少服务名参数", 400)
    try:
        import sysadmin
        result = sysadmin.get_service_status(name)
        if "error" in result:
            return _error(result["error"], 400)
        return _json(result)
    except Exception as e:
        return _error("获取服务状态失败: %s" % e, 500)


@route("POST", "/api/system/services/action")
def api_system_service_action(request):
    """服务操作(start/stop/restart/reload/enable/disable, 高危操作记录审计日志)。

    请求体 {"name": "xxx", "action": "start|stop|restart|reload|enable|disable"}:
    关键服务(sshd/dbus/systemd-logind)禁止 stop/restart(防锁死管理通道)。
    操作结果记录审计日志(谁/何时/对哪个服务/什么操作/结果)。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    name = (body.get("name") or "").strip()
    action = (body.get("action") or "").strip()
    if not name or not action:
        return _error("缺少必填参数 name/action", 400)
    # action 白名单校验(防无效 action 值传入 sysadmin 层, 快速失败)
    if action not in ("start", "stop", "restart", "reload", "enable", "disable", "status"):
        return _error("非法 action 值: %s(支持 start/stop/restart/reload/enable/disable/status)" % action, 400)
    # 服务名格式校验(仅允许字母数字/下划线/点/横线/@, 防命令注入)
    import re
    if not re.match(r'^[a-zA-Z0-9_.@-]+$', name):
        return _error("非法服务名: %s(仅允许字母数字/下划线/点/横线/@)" % name, 400)
    # 服务名长度防护(防过长服务名导致缓冲区溢出)
    if len(name) > 256:
        return _error("服务名过长(最大 256 字符)", 400)
    try:
        import sysadmin
        success, msg = sysadmin.service_action(name, action)
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("服务操作失败: %s" % e, 500)


@route("POST", "/api/system/services/batch-action")
def api_system_services_batch_action(request):
    """批量服务操作(0.1.1-12 功能拓展, 高危操作记录审计日志)。

    请求体 {"names": ["sshd", "rsyslog"], "action": "restart"}:
    变更后批量重启多服务(如改完 PAM 重启相关服务), 逐个返回结果。
    安全约束: 每个服务名白名单正则校验(任一非法整批拒绝), 批量上限 20,
    action 限 start/stop/restart/reload, 危险服务保护(sshd/dbus 停不了)。
    返回 {success, done, failed, results: [{name, success, message}], message}。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    names = body.get("names")
    action = body.get("action")
    if not names:
        return _error("缺少必填参数 names(服务名列表)", 400)
    if not action:
        return _error("缺少必填参数 action(start/stop/restart/reload)", 400)
    try:
        import sysadmin
        result = sysadmin.batch_service_action(names, action)
        if result.get("error"):
            return _error(result["error"], 400)
        return _json(result)
    except Exception as e:
        return _error("批量服务操作失败: %s" % e, 500)
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("服务操作失败: %s" % e, 500)


@route("GET", "/api/system/network")
def api_system_network(request):
    """网络信息(接口/IP 地址/路由/DNS)。

    返回 {interfaces: [{name, state, mac, ips}], routes: [...], dns: [...]}:
    供前端网络状态展示(接口状态/IP 地址/路由表/DNS 服务器)。
    """
    try:
        import sysadmin
        info = sysadmin.get_network_info()
        return _json(info)
    except Exception as e:
        return _error("获取网络信息失败: %s" % e, 500)


@route("GET", "/api/system/network/connections")
def api_system_network_connections(request):
    """网络连接统计(监听端口/ESTABLISHED 连接)。

    查询参数 ?limit=N(缺省 100 最大 500)。
    返回 {listening: [{proto, local, state, process}], established: [...],
    established_count}: 供前端网络状况展示(监听端口/活动连接)。
    """
    try:
        import sysadmin
        limit = 100
        if hasattr(request, "query_get"):
            raw = request.query_get("limit")
            if raw and str(raw).isdigit():
                # limit 范围防护(1~500, 0 或负数回退默认 100)
                limit = max(1, min(int(raw), 500))
        result = sysadmin.get_network_connections(limit=limit)
        return _json(result)
    except Exception as e:
        return _error("获取网络连接失败: %s" % e, 500)


@route("GET", "/api/system/packages")
def api_system_packages(request):
    """已安装软件包列表(rpm -qa 或 dpkg -l)。

    查询参数 ?limit=N(缺省 200 最大 1000) & ?filter=名称子串(过滤)。
    返回 {packages: [{name, version, arch}], total, package_manager}。
    """
    try:
        import sysadmin
        limit = 200
        name_filter = None
        if hasattr(request, "query_get"):
            raw = request.query_get("limit")
            if raw and str(raw).isdigit():
                # limit 范围防护(1~1000, 0 或负数回退默认 200)
                limit = max(1, min(int(raw), 1000))
            name_filter = request.query_get("filter")
            # name_filter 长度防护(防过长过滤条件导致缓冲区溢出)
            if name_filter and len(str(name_filter)) > 128:
                return _error("filter 过长(最大 128 字符)", 400)
            # name_filter 格式校验(仅允许字母数字/横线/下划线/点/加号, 防注入)
            if name_filter:
                import re
                if not re.match(r'^[a-zA-Z0-9._+-]+$', str(name_filter)):
                    return _error("非法 filter 值: %s(仅允许字母数字/横线/下划线/点/加号)" % name_filter, 400)
        packages = sysadmin.list_packages(name_filter=name_filter, limit=limit)
        # 包管理器类型(rpm/dpkg)
        import shutil
        pm = "rpm" if shutil.which("rpm") else ("dpkg" if shutil.which("dpkg") else "unknown")
        return _json({"packages": packages, "total": len(packages), "package_manager": pm})
    except Exception as e:
        return _error("获取软件包列表失败: %s" % e, 500)


@route("GET", "/api/system/packages/")
def api_system_package_detail(request):
    """单个软件包详情(路径前缀匹配 /api/system/packages/{name})。

    返回 {name, version, description, install_date, size_mb, files_count}。
    """
    name = request.path.rstrip("/").split("/")[-1]
    if not name:
        return _error("缺少包名参数", 400)
    # 包名格式校验(仅允许字母数字/横线/下划线/点/加号, 防注入或路径遍历)
    import re
    if not re.match(r'^[a-zA-Z0-9._+-]+$', name):
        return _error("非法包名: %s(仅允许字母数字/横线/下划线/点/加号)" % name, 400)
    # 包名长度防护(防过长包名导致缓冲区溢出)
    if len(name) > 256:
        return _error("包名过长(最大 256 字符)", 400)
    try:
        import sysadmin
        result = sysadmin.query_package(name)
        if "error" in result:
            return _error(result["error"], 400)
        return _json(result)
    except Exception as e:
        return _error("查询软件包失败: %s" % e, 500)


@route("GET", "/api/system/logs")
def api_system_logs(request):
    """系统日志查看(journalctl / /var/log/messages / dmesg)。

    查询参数 ?source=journal|file|dmesg(缺省 journal) & ?lines=N(缺省 100 最大 1000)
    & ?unit=服务名(过滤) & ?priority=err|warning|info(过滤)。
    返回 {source, lines, logs: [...]}: 供前端日志查看器展示。
    """
    try:
        import sysadmin
        source = request.query_get("source", "journal") if hasattr(request, "query_get") else "journal"
        # source 白名单校验(防无效 source 导致命令注入或意外行为)
        if source not in ("journal", "file", "dmesg"):
            return _error("非法 source 值: %s(支持 journal/file/dmesg)" % source, 400)
        lines = 100
        unit = None
        priority = None
        if hasattr(request, "query_get"):
            raw = request.query_get("lines")
            if raw and str(raw).isdigit():
                # lines 范围防护(1~1000, 0 或负数回退默认 100)
                lines = max(1, min(int(raw), 1000))
            unit = request.query_get("unit")
            priority = request.query_get("priority")
            # priority 白名单校验(防无效 priority 导致过滤失败)
            if priority and priority not in ("err", "warning", "info", "debug", "crit", "alert", "emerg"):
                return _error("非法 priority 值: %s(支持 err/warning/info/debug/crit/alert/emerg)" % priority, 400)
            # unit 长度防护(防过长 unit 名导致命令注入)
            if unit and len(str(unit)) > 256:
                return _error("unit 名过长(最大 256 字符)", 400)
        result = sysadmin.get_system_logs(source=source, lines=lines, unit=unit, priority=priority)
        if "error" in result:
            return _error(result["error"], 400)
        return _json(result)
    except Exception as e:
        return _error("获取系统日志失败: %s" % e, 500)


@route("POST", "/api/system/terminal")
def api_system_terminal(request):
    """模拟终端执行受限命令(安全校验后执行)。

    请求体 {"cmd": "ls /etc", "cwd": "/etc"}:
    危险命令(rm -rf/mkfs/dd/shutdown 等)直接拒绝;
    仅允许只读系统管理命令白名单; cwd 白名单(/root /etc /var/log /tmp /home)。
    返回 {cmd, cwd, returncode, output, success, error}。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    cmd = (body.get("cmd") or "").strip()
    cwd = (body.get("cwd") or "/root").strip()
    if not cmd:
        return _error("缺少必填参数 cmd(命令)", 400)
    # 参数长度防护(防过长 cmd 导致命令注入或缓冲区溢出)
    if len(cmd) > 500:
        return _error("cmd 过长(最大 500 字符)", 400)
    if len(cwd) > 256:
        return _error("cwd 过长(最大 256 字符)", 400)
    # cwd 路径合法性校验(必须是绝对路径, 防路径遍历攻击)
    if not cwd.startswith("/"):
        return _error("cwd 必须是绝对路径(以 / 开头)", 400)
    # cwd 路径规范化(防 ../ 路径遍历)
    cwd = os.path.normpath(cwd)
    if ".." in cwd.split(os.sep):
        return _error("cwd 不允许包含 ..(路径遍历攻击)", 400)
    try:
        import sysadmin
        result = sysadmin.exec_terminal(cmd, cwd=cwd)
        # 终端操作记录审计日志(仅记录命令, 不记录输出防敏感信息泄露)
        try:
            import audit_log
            audit_log.record("terminal", 0,
                             "success" if result.get("success") else "failed",
                             detail="命令: %s (cwd: %s)" % (cmd[:100], result.get("cwd", "")))
        except Exception:
            pass
        return _json(result)
    except Exception as e:
        return _error("终端执行失败: %s" % e, 500)


@route("GET", "/api/system/network/config")
def api_system_network_config(request):
    """当前网络配置(主机名/DNS/hosts/resolv.conf 只读展示)。

    返回 {hostname, dns: [...], hosts: [...], resolv_conf: [...]}:
    供前端网络配置查看(主机名/DNS 服务器/hosts 映射)。
    """
    try:
        import sysadmin
        result = sysadmin.get_network_config()
        return _json(result)
    except Exception as e:
        return _error("获取网络配置失败: %s" % e, 500)


@route("POST", "/api/system/network/hostname")
def api_system_set_hostname(request):
    """设置主机名(hostnamectl set-hostname, 高危操作记录审计日志)。

    请求体 {"hostname": "new-host"}:
    主机名校验(合法主机名字符, ≤63 字符)。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    hostname = (body.get("hostname") or "").strip()
    if not hostname:
        return _error("缺少必填参数 hostname", 400)
    try:
        import sysadmin
        success, msg = sysadmin.set_hostname(hostname)
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("设置主机名失败: %s" % e, 500)


@route("GET", "/api/system/processes")
def api_system_processes(request):
    """系统进程列表(ps aux 解析, 按 CPU/内存/PID 排序)。

    查询参数 ?sort=cpu|mem|pid(缺省 cpu) & ?limit=N(缺省 100 最大 500):
    返回 {processes: [{pid, user, cpu_percent, mem_percent, vsz_mb, rss_mb,
    tty, stat, start, command}], total, sort_by}。
    """
    try:
        import sysadmin
        sort_by = request.query_get("sort", "cpu") if hasattr(request, "query_get") else "cpu"
        limit = 100
        if hasattr(request, "query_get"):
            raw = request.query_get("limit")
            if raw and str(raw).isdigit():
                limit = min(int(raw), 500)
        if sort_by not in ("cpu", "mem", "pid"):
            sort_by = "cpu"
        processes = sysadmin.list_processes(sort_by=sort_by, limit=limit)
        return _json({"processes": processes, "total": len(processes), "sort_by": sort_by})
    except Exception as e:
        return _error("获取进程列表失败: %s" % e, 500)


@route("GET", "/api/system/processes/")
def api_system_process_detail(request):
    """单个进程详情(路径前缀匹配 /api/system/processes/{pid})。

    返回 {pid, name, state, ppid, user, cpu_percent, mem_percent, rss_mb,
    threads, started_at, cmdline, cwd, exe}。
    """
    pid_str = request.path.rstrip("/").split("/")[-1]
    if not pid_str or not pid_str.isdigit():
        return _error("非法 PID 参数", 400)
    try:
        import sysadmin
        result = sysadmin.get_process_detail(int(pid_str))
        if "error" in result:
            return _error(result["error"], 404)
        return _json(result)
    except Exception as e:
        return _error("获取进程详情失败: %s" % e, 500)


@route("GET", "/api/system/processes/tree")
def api_system_process_tree(request):
    """进程树(祖先链 + 子进程, 路径参数 ?pid=N)。

    返回 {pid, tree: [{pid, name} 从根到当前], children: [{pid, name}]}。
    """
    pid_str = request.query_get("pid") if hasattr(request, "query_get") else None
    if not pid_str or not str(pid_str).isdigit():
        return _error("缺少必填参数 pid", 400)
    try:
        import sysadmin
        result = sysadmin.get_process_tree(int(pid_str))
        if "error" in result:
            return _error(result["error"], 404)
        return _json(result)
    except Exception as e:
        return _error("获取进程树失败: %s" % e, 500)


@route("GET", "/api/system/processes/top")
def api_system_processes_top(request):
    """资源占用最高的 N 个进程(运维快速定位高负载)。

    查询参数 ?n=N(缺省 10 最大 50) & ?sort=cpu|mem(缺省 cpu):
    返回 {processes: [{pid, user, cpu_percent, mem_percent, rss_mb, command}],
    sort_by}。
    """
    try:
        import sysadmin
        n = 10
        sort_by = request.query_get("sort", "cpu") if hasattr(request, "query_get") else "cpu"
        if hasattr(request, "query_get"):
            raw = request.query_get("n")
            if raw and str(raw).isdigit():
                n = min(int(raw), 50)
        if sort_by not in ("cpu", "mem"):
            sort_by = "cpu"
        processes = sysadmin.get_top_processes(n=n, sort_by=sort_by)
        return _json({"processes": processes, "sort_by": sort_by, "n": len(processes)})
    except Exception as e:
        return _error("获取 TOP 进程失败: %s" % e, 500)


@route("POST", "/api/system/processes/kill")
def api_system_process_kill(request):
    """结束进程(kill, 高危操作记录审计日志)。

    请求体 {"pid": 1234, "signal": 15|9, "force": false}:
    signal=15(SIGTERM 优雅停止, 默认) / 9(SIGKILL 强制); force=true 强制 SIGKILL。
    安全保护: PID 1(init/systemd)与自身进程禁止杀死(防系统故障/面板中断)。
    操作结果记录审计日志(谁/何时/对哪个进程/什么信号/结果)。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    pid = body.get("pid")
    signal_num = body.get("signal", 15)
    force = bool(body.get("force", False))
    if not pid or not str(pid).isdigit():
        return _error("缺少必填参数 pid(数字)", 400)
    # signal 白名单校验(仅允许 15/SIGTERM 和 9/SIGKILL, 防任意信号注入)
    try:
        signal_num = int(signal_num)
    except (TypeError, ValueError):
        return _error("非法 signal 值: %s(支持 15/SIGTERM 或 9/SIGKILL)" % signal_num, 400)
    if signal_num not in (15, 9):
        return _error("非法 signal 值: %d(支持 15/SIGTERM 或 9/SIGKILL)" % signal_num, 400)
    # force=true 时强制 SIGKILL(与 signal=9 一致, 优先级更高)
    if force:
        signal_num = 9
    try:
        import sysadmin
        success, msg = sysadmin.kill_process(int(pid), signal_num=signal_num, force=force)
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("结束进程失败: %s" % e, 500)


@route("GET", "/api/system/cron")
def api_system_cron_list(request):
    """计划任务列表(crontab -l 用户任务 + /etc/cron.d 系统任务 + 特殊目录统计)。

    查询参数 ?user=用户名(缺省当前用户):
    返回 {user_crontab: [{schedule, command, comment, enabled, source}],
    system_cron_d: [{file, schedule, user, command}],
    special: {daily, weekly, monthly, hourly} 特殊目录任务数}。
    """
    try:
        import sysadmin
        user = request.query_get("user") if hasattr(request, "query_get") else None
        result = sysadmin.list_cron_jobs(user=user)
        return _json(result)
    except Exception as e:
        return _error("获取计划任务列表失败: %s" % e, 500)


@route("POST", "/api/system/cron")
def api_system_cron_add(request):
    """添加计划任务(crontab 追加, 高危操作记录审计日志)。

    请求体 {"schedule": "0 2 * * *", "command": "/path/to/script.sh",
    "user": "root", "comment": "每日备份"}:
    schedule 为 5 字段 cron 表达式或宏(@daily/@weekly 等);
    命令注入防护(无换行/无命令替换); 幂等去重(相同任务跳过)。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    schedule = (body.get("schedule") or "").strip()
    command = (body.get("command") or "").strip()
    user = (body.get("user") or "").strip() or None
    comment = (body.get("comment") or "").strip()
    if not schedule or not command:
        return _error("缺少必填参数 schedule/command", 400)
    # 参数长度防护(防过长 schedule/command 导致缓冲区溢出或命令注入)
    if len(schedule) > 100:
        return _error("schedule 过长(最大 100 字符)", 400)
    if len(command) > 1000:
        return _error("command 过长(最大 1000 字符)", 400)
    if user and len(user) > 32:
        return _error("user 过长(最大 32 字符)", 400)
    if comment and len(comment) > 200:
        return _error("comment 过长(最大 200 字符)", 400)
    try:
        import sysadmin
        success, msg = sysadmin.add_cron_job(schedule, command, user=user, comment=comment)
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("添加计划任务失败: %s" % e, 500)


@route("POST", "/api/system/cron/delete")
def api_system_cron_delete(request):
    """删除计划任务(crontab 移除匹配行, 高危操作记录审计日志)。

    请求体 {"schedule": "0 2 * * *", "command": "/path/to/script.sh", "user": "root"}:
    按 schedule + command 精确匹配删除; 返回删除结果。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    schedule = (body.get("schedule") or "").strip()
    command = (body.get("command") or "").strip()
    user = (body.get("user") or "").strip() or None
    if not schedule or not command:
        return _error("缺少必填参数 schedule/command", 400)
    try:
        import sysadmin
        success, msg = sysadmin.delete_cron_job(schedule, command, user=user)
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 404)
    except Exception as e:
        return _error("删除计划任务失败: %s" % e, 500)


@route("GET", "/api/system/cron/next-runs")
def api_system_cron_next_runs(request):
    """计算 cron 表达式的下 N 次执行时间(运维预览任务调度)。

    查询参数 ?schedule=<cron表达式> & ?count=N(缺省 5 最大 20):
    返回 {schedule, next_runs: [ISO 时间字符串], valid}:
    支持 5 字段表达式与宏(@daily/@weekly/@reboot 等);
    @reboot 返回'(重启时执行)'提示。
    """
    schedule = request.query_get("schedule") if hasattr(request, "query_get") else None
    count = 5
    if hasattr(request, "query_get"):
        raw = request.query_get("count")
        if raw and str(raw).isdigit():
            count = min(int(raw), 20)
    if not schedule:
        return _error("缺少必填参数 schedule(cron 表达式)", 400)
    try:
        import sysadmin
        result = sysadmin.get_cron_next_runs(schedule, count=count)
        if not result.get("valid"):
            return _error(result.get("error", "非法表达式"), 400)
        return _json(result)
    except Exception as e:
        return _error("计算下次执行时间失败: %s" % e, 500)


@route("GET", "/api/system/firewall")
def api_system_firewall(request):
    """防火墙状态(firewalld 运行状态 + iptables 规则摘要 + nftables)。

    返回 {firewalld: {active, enabled, default_zone, zones, services, ports},
    iptables: {rules_count, chains: [{chain, policy, rules_count}]},
    nftables: {active, tables_count, tables}}:
    供前端防火墙状态展示(运行状态/放行策略/规则数)。
    """
    try:
        import sysadmin
        result = sysadmin.get_firewall_status()
        return _json(result)
    except Exception as e:
        return _error("获取防火墙状态失败: %s" % e, 500)


@route("GET", "/api/system/firewall/summary")
def api_system_firewall_summary(request):
    """防火墙规则人类可读摘要(运维快速了解当前放行策略)。

    返回 {summary: [规则摘要字符串], total_rules, default_policy}:
    汇总 firewalld services/ports 与 iptables 各 chain 规则数与默认策略。
    """
    try:
        import sysadmin
        result = sysadmin.get_firewall_rules_summary()
        return _json(result)
    except Exception as e:
        return _error("获取防火墙规则摘要失败: %s" % e, 500)


@route("GET", "/api/system/selinux")
def api_system_selinux(request):
    """SELinux 状态(getenforce/sestatus/布尔值摘要)。

    返回 {mode: enforcing|permissive|disabled, enabled, policy,
    booleans: [{name, value}]}:
    供前端 SELinux 状态展示(强制模式/策略类型/关键布尔值)。
    """
    try:
        import sysadmin
        result = sysadmin.get_selinux_status()
        return _json(result)
    except Exception as e:
        return _error("获取 SELinux 状态失败: %s" % e, 500)


@route("POST", "/api/system/selinux/mode")
def api_system_selinux_mode(request):
    """设置 SELinux 模式(setenforce 1/0, 高危操作记录审计日志)。

    请求体 {"mode": "enforcing|permissive"}:
    仅临时生效(重启恢复), 永久生效需改 /etc/selinux/config;
    降低 SELinux 强制级别可能降低系统安全性(高危操作)。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    mode = (body.get("mode") or "").strip().lower()
    if not mode:
        return _error("缺少必填参数 mode(enforcing/permissive)", 400)
    # mode 白名单校验(防无效 mode 值传入 sysadmin 层, 快速失败)
    if mode not in ("enforcing", "permissive"):
        return _error("非法 mode 值: %s(支持 enforcing/permissive)" % mode, 400)
    try:
        import sysadmin
        success, msg = sysadmin.set_selinux_mode(mode)
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("设置 SELinux 模式失败: %s" % e, 500)


@route("GET", "/api/system/updates")
def api_system_updates(request):
    """可更新软件包列表(yum/apt)。

    查询参数 ?limit=N(缺省 100 最大 500) & ?security_only=true(仅安全更新):
    返回 {updates: [{name, version, repo, security}], total, package_manager,
    security_count}: 供前端系统更新检查展示(可更新包/安全更新标记)。
    """
    try:
        import sysadmin
        limit = 100
        security_only = False
        if hasattr(request, "query_get"):
            raw = request.query_get("limit")
            if raw and str(raw).isdigit():
                # limit 范围防护(1~500, 0 或负数回退默认 100)
                limit = max(1, min(int(raw), 500))
            security_only = request.query_get("security_only", "").lower() in ("true", "1", "yes")
        result = sysadmin.list_updates(limit=limit, security_only=security_only)
        if "error" in result:
            return _error(result["error"], 400)
        return _json(result)
    except Exception as e:
        return _error("获取可更新包列表失败: %s" % e, 500)


@route("GET", "/api/system/updates/security")
def api_system_updates_security(request):
    """安全更新检查(仅安全相关的可更新包, 运维优先处理)。

    返回 {updates: [{name, version, repo}], count, has_critical, package_manager}:
    has_critical 标记是否有安全更新(需优先处理)。
    """
    try:
        import sysadmin
        result = sysadmin.check_security_updates()
        if "error" in result:
            return _error(result["error"], 400)
        return _json(result)
    except Exception as e:
        return _error("检查安全更新失败: %s" % e, 500)


@route("GET", "/api/system/updates/history")
def api_system_updates_history(request):
    """更新历史(yum history / apt 日志解析, 运维追溯更新记录)。

    查询参数 ?limit=N(缺省 50 最大 200):
    返回 {history: [{date, action, packages, user}], total, source}:
    供前端更新历史展示(更新记录/操作类型/包数/用户)。
    """
    try:
        import sysadmin
        limit = 50
        if hasattr(request, "query_get"):
            raw = request.query_get("limit")
            if raw and str(raw).isdigit():
                limit = min(int(raw), 200)
        result = sysadmin.get_update_history(limit=limit)
        if "error" in result:
            return _error(result["error"], 404)
        return _json(result)
    except Exception as e:
        return _error("获取更新历史失败: %s" % e, 500)


@route("GET", "/api/system/certificates")
def api_system_certificates(request):
    """SSL 证书列表(有效期/颁发者/到期提醒)。

    查询参数 ?warn_days=N(缺省 30 天内到期标警告):
    返回 {certificates: [{path, subject, issuer, not_before, not_after,
    days_left, status, fingerprint}], total, expiring_soon, expired}:
    status: valid/expiring/expired/invalid; 按剩余天数升序(即将到期在前)。
    """
    try:
        import sysadmin
        warn_days = 30
        if hasattr(request, "query_get"):
            raw = request.query_get("warn_days")
            if raw and str(raw).isdigit():
                # warn_days 范围防护(1~3650, 0 或负数回退默认 30)
                warn_days = max(1, min(int(raw), 3650))
        result = sysadmin.list_certificates(warn_days=warn_days)
        return _json(result)
    except Exception as e:
        return _error("获取证书列表失败: %s" % e, 500)


@route("GET", "/api/system/certificates/expiry")
def api_system_certificates_expiry(request):
    """即将到期证书检查(运维安全提醒, 优先处理)。

    查询参数 ?warn_days=N(缺省 30):
    返回 {expiring: [{path, subject, not_after, days_left}],
    expired: [{path, subject, not_after, days_left}],
    expiring_count, expired_count, has_critical}:
    has_critical 标记是否有即将到期或已过期证书(需优先处理)。
    """
    try:
        import sysadmin
        warn_days = 30
        if hasattr(request, "query_get"):
            raw = request.query_get("warn_days")
            if raw and str(raw).isdigit():
                # warn_days 范围防护(1~3650, 0 或负数回退默认 30)
                warn_days = max(1, min(int(raw), 3650))
        result = sysadmin.check_certificates_expiry(warn_days=warn_days)
        return _json(result)
    except Exception as e:
        return _error("检查证书到期失败: %s" % e, 500)


@route("GET", "/api/system/certificates/detail")
def api_system_certificate_detail(request):
    """单个证书详情(完整 subject/issuer/有效期/指纹/签名算法)。

    查询参数 ?path=<证书文件路径>(必填):
    返回 {path, subject, issuer, not_before, not_after, days_left, status,
    fingerprint, serial, signature_algorithm, public_key_type}。
    """
    cert_path = request.query_get("path") if hasattr(request, "query_get") else None
    if not cert_path:
        return _error("缺少必填参数 path(证书文件路径)", 400)
    try:
        import sysadmin
        result = sysadmin.get_certificate_detail(cert_path)
        if "error" in result:
            return _error(result["error"], 404)
        return _json(result)
    except Exception as e:
        return _error("获取证书详情失败: %s" % e, 500)


@route("GET", "/api/system/integrity")
def api_system_integrity(request):
    """文件完整性变更检测(与基线比对, 发现新增/删除/修改/权限变更)。

    查询参数 ?files=/etc/passwd,/etc/shadow(逗号分隔, 缺省默认 12 个关键文件):
    返回 {changes: [{path, change_type, detail, severity}],
    total_changes, has_critical, baseline_ts, checked_files}:
    change_type: modified/deleted/created/mode_changed/missing;
    severity: critical/high/medium(critical 在前)。
    """
    try:
        import sysadmin
        watch_files = None
        files_param = request.query_get("files") if hasattr(request, "query_get") else None
        if files_param:
            watch_files = [f.strip() for f in files_param.split(",") if f.strip()]
        result = sysadmin.check_integrity(watch_files=watch_files)
        if "error" in result:
            return _error(result["error"], 400)
        return _json(result)
    except Exception as e:
        return _error("检测文件完整性失败: %s" % e, 500)


@route("POST", "/api/system/integrity/baseline")
def api_system_integrity_baseline(request):
    """建立文件完整性基线(记录关键文件当前状态, 供后续变更检测)。

    请求体 {"files": ["/etc/passwd", "/etc/shadow"]}(可选, 缺省默认 12 个):
    返回 {created, total, updated, baseline_file, ts, files}:
    created 为新建/更新状态, total 为记录文件数。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        body = {}
    watch_files = body.get("files") if isinstance(body, dict) else None
    try:
        import sysadmin
        result = sysadmin.build_integrity_baseline(watch_files=watch_files)
        if not result.get("created"):
            return _error(result.get("message", "建立基线失败"), 500)
        return _json(result)
    except Exception as e:
        return _error("建立完整性基线失败: %s" % e, 500)


@route("GET", "/api/system/integrity/watch-files")
def api_system_integrity_watch_files(request):
    """列出当前监控的文件列表(基线中的文件及其状态)。

    返回 {files: [{path, exists, md5_prefix, size, mode, checked_at, custom}],
    total, baseline_file, baseline_ts}:
    custom 标记自定义添加的监控文件(区别于默认列表)。
    """
    try:
        import sysadmin
        result = sysadmin.list_watch_files()
        return _json(result)
    except Exception as e:
        return _error("获取监控文件列表失败: %s" % e, 500)


@route("POST", "/api/system/integrity/watch-files")
def api_system_integrity_add_watch(request):
    """添加监控文件到基线(自定义监控文件, 高危操作记录审计日志)。

    请求体 {"path": "/etc/custom.conf"}: 必须是绝对路径。
    返回添加结果; 下次 check_integrity 将检测此文件变更。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    path = (body.get("path") or "").strip()
    if not path:
        return _error("缺少必填参数 path(绝对路径)", 400)
    try:
        import sysadmin
        success, msg = sysadmin.add_watch_file(path)
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("添加监控文件失败: %s" % e, 500)


@route("DELETE", "/api/system/integrity/watch-files")
def api_system_integrity_remove_watch(request):
    """从基线移除监控文件(停止监控, 高危操作记录审计日志)。

    查询参数 ?path=<文件路径>(必填): 返回移除结果。
    """
    path = request.query_get("path") if hasattr(request, "query_get") else None
    if not path:
        return _error("缺少必填参数 path(文件路径)", 400)
    try:
        import sysadmin
        success, msg = sysadmin.remove_watch_file(path)
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 404)
    except Exception as e:
        return _error("移除监控文件失败: %s" % e, 500)


@route("GET", "/api/system/disk-io")
def api_system_disk_io(request):
    """磁盘 IO 统计(/proc/diskstats 累计值, 读写 MB/IO 次数/延迟)。

    返回 {disks: [{name, reads, writes, read_mb, write_mb, read_ms, write_ms,
    io_in_progress, io_ms}], total_reads, total_writes, total_read_mb,
    total_write_mb, ts}: 供前端磁盘 IO 统计展示(累计读写量/IO 次数)。
    """
    try:
        import sysadmin
        result = sysadmin.get_disk_io_stats()
        if "error" in result:
            return _error(result["error"], 500)
        return _json(result)
    except Exception as e:
        return _error("获取磁盘 IO 统计失败: %s" % e, 500)


@route("GET", "/api/system/disk-io/rates")
def api_system_disk_io_rates(request):
    """磁盘 IO 实时速率(两次采样差值, 读写 MB/s 与 IO/s)。

    查询参数 ?interval=N(采样间隔毫秒, 缺省 500, 范围 100~5000):
    返回 {disks: [{name, read_mb_s, write_mb_s, read_iops, write_iops}],
    total_read_mb_s, total_write_mb_s, total_read_iops, total_write_iops,
    interval_ms, ts}: 供前端磁盘 IO 速率展示(实时读写速率/IO 瓶颈)。
    """
    try:
        import sysadmin
        interval_ms = 500
        if hasattr(request, "query_get"):
            raw = request.query_get("interval")
            if raw and str(raw).isdigit():
                interval_ms = max(100, min(int(raw), 5000))
        result = sysadmin.get_disk_io_rates(interval_ms=interval_ms)
        if "error" in result:
            return _error(result["error"], 500)
        return _json(result)
    except Exception as e:
        return _error("获取磁盘 IO 速率失败: %s" % e, 500)


@route("GET", "/api/system/sysctl")
def api_system_sysctl_params(request):
    """内核参数列表(sysctl -a 全部参数, 支持前缀过滤)。

    查询参数 ?prefix=net.ipv4|kernel|vm|fs(前缀过滤) & ?limit=N(缺省 100 最大 500):
    返回 {params: [{name, value}], total, filtered_by, source}:
    供前端内核参数查看(全部参数/按前缀过滤)。
    """
    try:
        import sysadmin
        filter_prefix = request.query_get("prefix") if hasattr(request, "query_get") else None
        # filter_prefix 格式校验(仅允许字母数字/点/下划线, 防命令注入)
        if filter_prefix:
            import re
            if not re.match(r'^[a-zA-Z0-9._]+$', filter_prefix):
                return _error("非法 prefix 值: %s(仅允许字母数字/点/下划线)" % filter_prefix, 400)
            if len(filter_prefix) > 128:
                return _error("prefix 过长(最大 128 字符)", 400)
        limit = 100
        if hasattr(request, "query_get"):
            raw = request.query_get("limit")
            if raw and str(raw).isdigit():
                # limit 范围防护(1~500, 0 或负数回退默认 100)
                limit = max(1, min(int(raw), 500))
        result = sysadmin.get_sysctl_params(filter_prefix=filter_prefix, limit=limit)
        if "error" in result:
            return _error(result["error"], 500)
        return _json(result)
    except Exception as e:
        return _error("获取内核参数失败: %s" % e, 500)


@route("GET", "/api/system/sysctl/param")
def api_system_sysctl_param(request):
    """单个内核参数值(sysctl -n 或 /proc/sys 读取)。

    查询参数 ?name=<参数名>(必填, 如 net.ipv4.ip_forward):
    返回 {name, value, exists}: 参数不存在时 exists=False。
    """
    name = request.query_get("name") if hasattr(request, "query_get") else None
    if not name:
        return _error("缺少必填参数 name(内核参数名)", 400)
    # name 格式校验(仅允许字母数字/点/下划线/横线, 防路径遍历或命令注入)
    import re
    if not re.match(r'^[a-zA-Z0-9._-]+$', name):
        return _error("非法 name 值: %s(仅允许字母数字/点/下划线/横线)" % name, 400)
    # name 长度防护(防过长参数名导致缓冲区溢出)
    if len(name) > 256:
        return _error("name 过长(最大 256 字符)", 400)
    try:
        import sysadmin
        result = sysadmin.get_sysctl_param(name)
        if "error" in result:
            return _error(result["error"], 400)
        return _json(result)
    except Exception as e:
        return _error("获取内核参数失败: %s" % e, 500)


@route("GET", "/api/system/sysctl/security")
def api_system_sysctl_security(request):
    """安全相关内核参数摘要(等保2.0/安全基线对照, 合规标记)。

    返回 {params: [{name, value, expected, compliant, description}],
    total, compliant_count, non_compliant_count}:
    对照等保2.0/安全基线预期值, 标记合规/不合规;
    供前端安全内核参数合规检查展示。
    """
    try:
        import sysadmin
        result = sysadmin.get_sysctl_security_params()
        return _json(result)
    except Exception as e:
        return _error("获取安全内核参数失败: %s" % e, 500)


@route("GET", "/api/system/auditd/config")
def api_system_auditd_config(request):
    """读取 auditd 审计策略配置(0.1.1-11 功能扩充 B)。

    返回 {config: {key: value}, file_exists, service_active, conf_path,
          editable: {key: {type, range, desc, current}}}:
    editable 含各可编辑键的类型/范围/说明/当前值, 供前端渲染策略配置表单。
    """
    try:
        import sysadmin
        return _json(sysadmin.get_auditd_config())
    except Exception as e:
        return _error("获取 auditd 配置失败: %s" % e, 500)


@route("POST", "/api/system/auditd/config")
def api_system_auditd_config_set(request):
    """修改 auditd 审计策略配置项(白名单校验, 高危操作记录审计日志)。

    请求体 {"key": "num_logs", "value": 180}:
    key 必须在白名单(max_log_file/num_logs/space_left_action/flush 等),
    value 按类型/范围校验(int 钳制, enum 枚举校验, bool 转 yes/no);
    写入前自动备份 auditd.conf.bak, 写入后尝试重启 auditd 生效。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败", 400)
    key = (body.get("key") or "").strip()
    if not key:
        return _error("缺少必填参数 key(auditd 配置键)", 400)
    # key 格式校验(防路径注入/非法字符, auditd 键仅字母数字下划线)
    import re
    if not re.match(r'^[a-zA-Z0-9_]+$', key) or len(key) > 64:
        return _error("非法 key 值: %s(仅允许字母数字下划线, 最长 64)" % key, 400)
    if "value" not in body:
        return _error("缺少必填参数 value", 400)
    try:
        import sysadmin
        success, msg = sysadmin.set_auditd_config(key, body["value"])
        if success:
            return _json({"success": True, "key": key, "value": body["value"], "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("设置 auditd 配置失败: %s" % e, 500)


@route("POST", "/api/system/sysctl/param")
def api_system_sysctl_param_set(request):
    """设置内核参数(0.1.1-11 功能扩充 C, 白名单校验, 高危操作记录审计日志)。

    请求体 {"key": "net.ipv4.ip_forward", "value": 0, "persist": true}:
    key 必须在安全基线白名单(ip_forward/tcp_syncookies/rp_filter/kexec_load_disabled 等);
    persist=true 持久化到 /etc/sysctl.d/99-security-baseline.conf(重启保留),
    persist=false 仅运行时生效(临时调整, 重启失效, 适合临时试用)。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败", 400)
    key = (body.get("key") or "").strip()
    if not key:
        return _error("缺少必填参数 key(内核参数名)", 400)
    # key 格式校验(防注入: 内核参数名仅字母数字点下划线)
    import re
    if not re.match(r'^[a-zA-Z0-9._]+$', key) or len(key) > 128:
        return _error("非法 key 值: %s(仅允许字母数字点下划线)" % key, 400)
    if "value" not in body:
        return _error("缺少必填参数 value", 400)
    persist = body.get("persist", True)
    if isinstance(persist, str):
        persist = persist.strip().lower() in ("1", "true", "yes")
    else:
        persist = bool(persist)
    try:
        import sysadmin
        success, msg = sysadmin.set_sysctl_param(key, body["value"], persist=persist)
        if success:
            return _json({"success": True, "key": key, "value": body["value"],
                          "persist": persist, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("设置内核参数失败: %s" % e, 500)


@route("GET", "/api/system/auditd/log")
def api_system_auditd_log(request):
    """读取系统审计日志并按类型统计(0.1.1-11 功能扩充 D)。

    查询参数:
      hours  统计最近 N 小时事件(默认 24, 范围 1~168)
      limit  明细最大条数(默认 500, 范围 10~2000)
    返回 {file_exists, total_parsed, type_stats: [{type, name, count}],
          recent: [{ts, type, name, summary}], hours, note}:
    type_stats 按事件类型分组统计(供图表); recent 最近事件明细(供列表)。
    file_exists=False 时提示 auditd 未安装/未启用。
    """
    hours = 24
    limit = 500
    if hasattr(request, "query_get"):
        raw_hours = request.query_get("hours")
        if raw_hours and str(raw_hours).isdigit():
            hours = max(1, min(int(raw_hours), 168))
        raw_limit = request.query_get("limit")
        if raw_limit and str(raw_limit).isdigit():
            limit = max(10, min(int(raw_limit), 2000))
    try:
        import sysadmin
        return _json(sysadmin.get_audit_log_stats(hours=hours, limit=limit))
    except Exception as e:
        return _error("读取审计日志失败: %s" % e, 500)


@route("POST", "/api/system/sysctl/restore-baseline")
def api_system_sysctl_restore_baseline(request):
    """批量恢复内核参数到安全基线目标值(0.1.1-11 功能优化)。

    请求体 {"keys": ["net.ipv4.ip_forward", ...], "persist": true}(均可选):
    keys 缺省恢复全部基线参数; persist=true 持久化到 /etc/sysctl.d/。
    逐参数尝试, 单参数失败不影响其余, 返回 {success, restored: [...],
    restored_count, total}。高危操作记录审计日志。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        body = {}
    keys = body.get("keys") if isinstance(body.get("keys"), list) else None
    # keys 元素格式校验(防注入)
    import re
    if keys is not None:
        keys = [k for k in keys if isinstance(k, str) and re.match(r'^[a-zA-Z0-9._]+$', k) and len(k) <= 128]
        if not keys:
            keys = None  # 全部过滤掉则回退全部基线参数
    persist = body.get("persist", True)
    if isinstance(persist, str):
        persist = persist.strip().lower() in ("1", "true", "yes")
    else:
        persist = bool(persist)
    try:
        import sysadmin
        result = sysadmin.restore_sysctl_baseline(keys=keys, persist=persist)
        return _json(result)
    except Exception as e:
        return _error("恢复内核参数基线失败: %s" % e, 500)


@route("POST", "/api/system/alerts/restore-backup")
def api_system_alerts_restore_backup(request):
    """恢复告警配置的上次备份(0.1.1-11 功能优化)。

    _save_alert_config 写入前自动备份 .bak, 此端点一键回滚到上次修改前
    状态(改错 webhook URL/脚本路径导致告警失联时救命)。高危操作记录审计日志。
    """
    try:
        import sysadmin
        success, msg = sysadmin.restore_alert_config_backup()
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("恢复告警配置备份失败: %s" % e, 500)


@route("POST", "/api/system/auditd/restore-backup")
def api_system_auditd_restore_backup(request):
    """恢复 auditd.conf 的上次备份(0.1.1-11 功能优化)。

    set_auditd_config 写入前自动创建 .bak 备份, 此端点一键回滚到
    上次修改前的状态(改错 auditd 配置导致审计丢失时救命)。
    高危操作记录审计日志。
    """
    try:
        import sysadmin
        success, msg = sysadmin.restore_auditd_backup()
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("恢复 auditd 备份失败: %s" % e, 500)


@route("GET", "/api/system/perf/history")
def api_system_perf_history(request):
    """性能监控历史(最近 N 小时的采样点, 供趋势图展示)。

    查询参数 ?hours=N(缺省 1 小时, 最大 72) & ?limit=N(缺省 200 最大 1000):
    返回 {samples: [{ts, cpu_percent, mem_percent, mem_used_mb, mem_total_mb,
    load_1m, disk_read_mb_s, disk_write_mb_s}], total, hours, oldest_ts,
    newest_ts}: 按时间升序(最老在前, 供趋势图从左到右绘制)。
    """
    try:
        import sysadmin
        hours = 1
        limit = 200
        if hasattr(request, "query_get"):
            raw_hours = request.query_get("hours")
            if raw_hours and str(raw_hours).isdigit():
                # hours 范围防护(1~72, 0 或负数回退默认 1)
                hours = max(1, min(int(raw_hours), 72))
            raw_limit = request.query_get("limit")
            if raw_limit and str(raw_limit).isdigit():
                # limit 范围防护(1~1000, 0 或负数回退默认 200)
                limit = max(1, min(int(raw_limit), 1000))
        result = sysadmin.get_perf_history(hours=hours, limit=limit)
        return _json(result)
    except Exception as e:
        return _error("获取性能历史失败: %s" % e, 500)


@route("GET", "/api/system/perf/history/export")
def api_system_perf_history_export(request):
    """性能历史 CSV 导出(0.1.1-12 功能拓展, 容量规划/复盘留存, 审计日志)。

    查询参数 hours(缺省 24, 上限 720) & limit(缺省 2000, 上限 5000):
    返回 text/csv + Content-Disposition 附件下载, UTF-8 BOM 兼容 Excel 中文。
    列: 时间/CPU%/内存%/负载 1m/磁盘读 MB/s/磁盘写 MB/s。
    看板只能看不能存, 导出供容量规划趋势分析与故障复盘数据支撑。
    """
    try:
        import sysadmin
        hours = 24
        limit = 2000
        if hasattr(request, "query_get"):
            raw = request.query_get("hours")
            if raw and str(raw).isdigit():
                hours = max(1, min(int(raw), 720))
            raw = request.query_get("limit")
            if raw and str(raw).isdigit():
                limit = max(1, min(int(raw), 5000))
        result = sysadmin.get_perf_history(hours=hours, limit=limit)
        samples = result.get("samples", [])
        import csv as _csv
        import io
        buf = io.StringIO()
        writer = _csv.writer(buf)
        writer.writerow(["时间", "CPU 使用率%", "内存使用率%", "负载 1m",
                         "磁盘读 MB/s", "磁盘写 MB/s"])
        for s in samples:
            writer.writerow([
                s.get("ts", ""),
                s.get("cpu_percent", ""),
                s.get("mem_percent", ""),
                s.get("load_1m", ""),
                s.get("disk_read_mb_s", ""),
                s.get("disk_write_mb_s", ""),
            ])
        content = "\ufeff" + buf.getvalue()  # UTF-8 BOM 兼容 Excel 中文
        import time as _time
        filename = "perf-history-%dh-%s.csv" % (hours, _time.strftime("%Y%m%d-%H%M%S"))
        # 审计(数据导出敏感操作, 失败不阻断)
        try:
            import audit_log
            audit_log.record("export_perf_history", 0, "success",
                             detail="导出性能历史 %d 条(最近 %d 小时)" % (len(samples), hours))
        except Exception:
            pass
        from web_server import Response
        resp = Response(200, content, "text/csv; charset=utf-8")
        resp.headers["Content-Disposition"] = 'attachment; filename="%s"' % filename
        return resp
    except Exception as e:
        return _error("导出性能历史失败: %s" % e, 500)


@route("GET", "/api/system/perf/summary")
def api_system_perf_summary(request):
    """性能历史统计摘要(最近 N 小时的平均/峰值, 运维趋势分析)。

    查询参数 ?hours=N(缺省 1 小时):
    返回 {hours, samples_count, cpu: {avg, max, min}, memory: {avg, max, min},
    load: {avg, max}, disk_read: {avg, max}, disk_write: {avg, max},
    oldest_ts, newest_ts}: 供前端性能趋势卡片展示(平均/峰值对比)。
    """
    try:
        import sysadmin
        hours = 1
        if hasattr(request, "query_get"):
            raw = request.query_get("hours")
            if raw and str(raw).isdigit():
                hours = min(int(raw), 72)
        result = sysadmin.get_perf_summary(hours=hours)
        if "error" in result:
            return _json(result)  # 无历史数据时返回提示而非错误(前端可正常展示空态)
        return _json(result)
    except Exception as e:
        return _error("获取性能统计摘要失败: %s" % e, 500)


@route("POST", "/api/system/perf/collect")
def api_system_perf_collect(request):
    """采集当前性能采样点(CPU/内存/负载/磁盘 IO 速率)并追加到历史。

    供 daemon/cron 定期采集(如每 5 分钟一次)形成趋势历史;
    也可手动触采集(运维即时记录性能基线)。
    返回采样点 {ts, cpu_percent, mem_percent, load_1m, disk_read_mb_s,
    disk_write_mb_s, mem_used_mb, mem_total_mb}。
    """
    try:
        import sysadmin
        sample = sysadmin.collect_perf_sample()
        return _json({"success": True, "sample": sample})
    except Exception as e:
        return _error("采集性能采样点失败: %s" % e, 500)


@route("POST", "/api/system/perf/clear")
def api_system_perf_clear(request):
    """清空性能监控历史(重置采集, 高危操作记录审计日志)。

    返回 (success, message)。
    """
    try:
        import sysadmin
        success, msg = sysadmin.clear_perf_history()
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 500)
    except Exception as e:
        return _error("清空性能历史失败: %s" % e, 500)


@route("GET", "/api/system/alerts/config")
def api_system_alerts_config(request):
    """告警通知配置(通知渠道与告警规则, 供前端展示)。

    返回 {channels: {wecom: {enabled, webhook_keys}, webhook: {enabled, url},
    script: {enabled, path}}, rules: {rule_name: {enabled, level, description}}}:
    供前端告警配置展示与编辑。
    """
    try:
        import sysadmin
        result = sysadmin.get_alert_config()
        return _json(result)
    except Exception as e:
        return _error("获取告警配置失败: %s" % e, 500)


@route("POST", "/api/system/alerts/channel")
def api_system_alerts_channel(request):
    """更新通知渠道配置(wecom/webhook/script, 高危操作记录审计日志)。

    请求体 {"channel": "wecom", "settings": {"enabled": true, "webhook_keys": ["key1"]}}:
    channel 为 wecom/webhook/script; settings 仅允许已知字段(防注入)。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    channel = (body.get("channel") or "").strip()
    settings = body.get("settings")
    # 参数校验: settings 必须是 dict 且至少有一个字段(空 dict 视为缺少参数,
    # 否则更新渠道时无任何字段被修改, 属无效请求应 400 提示)
    if not channel or not isinstance(settings, dict) or not settings:
        return _error("缺少必填参数 channel(渠道名)与 settings(配置 dict, 至少一个字段)", 400)
    # channel 白名单校验(防无效 channel 值传入 sysadmin 层, 快速失败)
    if channel not in ("wecom", "webhook", "script"):
        return _error("非法 channel 值: %s(支持 wecom/webhook/script)" % channel, 400)
    try:
        import sysadmin
        success, msg = sysadmin.update_alert_channel(channel, settings)
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("更新通知渠道失败: %s" % e, 500)


@route("POST", "/api/system/alerts/rule")
def api_system_alerts_rule(request):
    """更新告警规则配置(启用/级别, 高危操作记录审计日志)。

    请求体 {"rule": "integrity_change", "settings": {"enabled": true, "level": "high"}}:
    rule 为规则名; settings 仅允许 enabled/level(防注入)。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    rule_name = (body.get("rule") or "").strip()
    settings = body.get("settings")
    # 参数校验: settings 必须是 dict 且至少有一个字段(空 dict 视为缺少参数)
    if not rule_name or not isinstance(settings, dict) or not settings:
        return _error("缺少必填参数 rule(规则名)与 settings(配置 dict, 至少一个字段)", 400)
    # rule 白名单校验(防无效规则名传入 sysadmin 层, 快速失败)
    VALID_RULES = ("fix_failed", "check_failed_high", "integrity_change",
                   "cert_expiring", "security_update", "disk_full", "inode_full", "service_failed",
                   "cpu_high", "mem_high", "snapshot_change", "user_change", "terminal_danger",
                   "rule_toggled")
    if rule_name not in VALID_RULES:
        return _error("非法 rule 值: %s(支持 %s)" % (rule_name, "/".join(VALID_RULES)), 400)
    try:
        import sysadmin
        success, msg = sysadmin.update_alert_rule(rule_name, settings)
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("更新告警规则失败: %s" % e, 500)


@route("GET", "/api/system/alerts/maintenance")
def api_system_alerts_maintenance_status(request):
    """查询告警维护窗口状态(0.1.1-12 功能拓展)。

    返回 {active: bool, until: 时间戳, remaining_seconds: int, until_str: str}:
    active=True 表示维护窗口生效中(所有告警被抑制仅记录历史); 过期自动失效。
    供前端告警页展示维护窗口横幅与剩余时间。
    """
    try:
        import sysadmin
        return _json(sysadmin.get_maintenance_status())
    except Exception as e:
        return _error("查询维护窗口状态失败: %s" % e, 500)


@route("POST", "/api/system/alerts/maintenance")
def api_system_alerts_maintenance_set(request):
    """设置告警维护窗口(0.1.1-12 功能拓展, 高危操作记录审计日志)。

    请求体 {"duration_minutes": 30}: 开启指定分钟数的维护窗口(1~1440),
    期间所有告警仅记录历史不发送; 传 0 立即关闭维护窗口。
    运维变更/批量加固前开启防预期内告警风暴, 到期自动失效(无需手动关)。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    duration = body.get("duration_minutes")
    if duration is None:
        return _error("缺少必填参数 duration_minutes(分钟, 0=关闭, 1~1440)", 400)
    try:
        import sysadmin
        success, msg, until_ts = sysadmin.set_maintenance_window(duration)
        if success:
            return _json({"success": True, "message": msg, "until": until_ts})
        return _error(msg, 400)
    except Exception as e:
        return _error("设置维护窗口失败: %s" % e, 500)


@route("GET", "/api/system/alerts/silence")
def api_system_alerts_silence_status(request):
    """查询告警规则静默状态(0.1.1-12 功能拓展)。

    Query 参数 rule: 指定规则名时只查该规则; 缺省返回全部静默中的规则清单。
    返回 {silenced: [{rule, until, until_str, remaining_seconds}], count}。
    供前端告警页在规则行展示静默徽章与剩余时间。
    """
    try:
        import sysadmin
        qs = getattr(request, "query", {}) or {}
        rule = qs.get("rule")
        return _json(sysadmin.get_alert_silence_status(rule))
    except Exception as e:
        return _error("查询告警静默状态失败: %s" % e, 500)


@route("POST", "/api/system/alerts/silence")
def api_system_alerts_silence_set(request):
    """设置告警规则静默(0.1.1-12 功能拓展, 高危操作记录审计日志)。

    请求体 {"rule": "disk_full", "duration_minutes": 60}: 静默该规则指定分钟数
    (1~10080, 即 7 天), 期间该规则告警仅记录历史不发送; duration_minutes 传 0
    立即取消静默。与维护窗口(全停)/规则禁用(永久)互补, 用于单规则误报降噪。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    rule = body.get("rule")
    if not rule:
        return _error("缺少必填参数 rule(告警规则名)", 400)
    duration = body.get("duration_minutes")
    if duration is None:
        return _error("缺少必填参数 duration_minutes(分钟, 0=取消, 1~10080)", 400)
    try:
        import sysadmin
        success, msg, until_ts = sysadmin.silence_alert_rule(rule, duration)
        if success:
            return _json({"success": True, "message": msg, "until": until_ts})
        return _error(msg, 400)
    except Exception as e:
        return _error("设置告警静默失败: %s" % e, 500)


@route("GET", "/api/system/alerts/escalation")
def api_system_alerts_escalation_status(request):
    """查询告警升级计数状态(0.1.1-12 升级策略)。

    返回 {escalations: [{rule, count, last_ts, last_str}], count}:
    只含当前处于持续触发状态(计数>0 且未过 24h 惰性恢复期)的规则。
    供前端规则表显示升级计数徽章与一键重置入口。
    """
    try:
        import sysadmin
        return _json(sysadmin.get_alert_escalation_status())
    except Exception as e:
        return _error("查询升级计数状态失败: %s" % e, 500)


@route("POST", "/api/system/alerts/escalation/reset")
def api_system_alerts_escalation_reset(request):
    """重置告警升级计数(0.1.1-12 升级策略, 高危操作记录审计日志)。

    请求体 {"rule": "disk_full"}: 只重置该规则的连续触发计数;
    传 {"rule": null} 或不传 rule: 清空全部规则的升级计数。
    运维处理完久拖告警(已升级的)后调用, 让规则回到基础级别重新计数。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    rule = body.get("rule")  # None = 全部重置
    try:
        import sysadmin
        success, msg = sysadmin.reset_alert_escalation(rule)
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("重置升级计数失败: %s" % e, 500)


@route("GET", "/api/system/alerts/stats")
def api_system_alerts_stats(request):
    """告警统计看板数据(0.1.1-12 功能拓展)。

    Query 参数 hours: 统计时间窗(小时, 默认 24, 1~720 钳制)。
    返回 {total, by_level, by_source, sent, suppressed, send_rate, hourly}:
    供前端告警页顶部渲染态势卡片(级别分布/来源分布/发送率/小时趋势)。
    纯读取聚合, 历史缺失返回全零结构(软降级不阻断页面)。
    """
    try:
        qs = getattr(request, "query", {}) or {}
        hours = qs.get("hours", 24)
        import sysadmin
        return _json(sysadmin.get_alert_stats(hours))
    except Exception as e:
        return _error("统计告警数据失败: %s" % e, 500)


@route("GET", "/api/system/alerts/digest")
def api_system_alerts_digest_preview(request):
    """预览告警摘要(0.1.1-12 功能拓展)。

    Query 参数 hours: 统计时间窗(小时, 默认 24, 1~720)。
    返回 {hours, total, digest_text, empty}: 供前端弹窗预览摘要内容
    后再决定是否发送(避免盲发大段文本到渠道)。
    """
    try:
        qs = getattr(request, "query", {}) or {}
        hours = qs.get("hours", 24)
        import sysadmin
        return _json(sysadmin.build_alert_digest(hours))
    except Exception as e:
        return _error("生成告警摘要失败: %s" % e, 500)


@route("POST", "/api/system/alerts/digest")
def api_system_alerts_digest_send(request):
    """发送告警摘要到通知渠道(0.1.1-12 功能拓展, 高危操作记录审计日志)。

    请求体 {"hours": 24, "channel": "wecom"(可选, 缺省全部启用)}。
    摘要直发不受冷却/静默/升级影响(运维主动汇总, 非规则告警)。
    供每日/每周定时巡检后自动推送或运维手动发送复盘摘要。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    hours = body.get("hours", 24)
    channel = body.get("channel")  # None = 全部启用
    try:
        import sysadmin
        result = sysadmin.send_alert_digest(hours, channel)
        if result.get("success") or "error" not in result:
            return _json(result)
        return _error(result.get("error", "发送摘要失败"), 400)
    except Exception as e:
        return _error("发送告警摘要失败: %s" % e, 500)


@route("POST", "/api/system/alerts/resend")
def api_system_alerts_resend(request):
    """一键重发未送达的历史告警(0.1.1-12 功能拓展, 高危操作记录审计日志)。

    请求体 {"limit": 10, "hours": 24, "channel": "wecom"(可选)}:
    补发最近 N 小时内 sent=False 且非有意抑制(冷却/维护/静默/级别过滤)
    的告警到启用渠道。渠道临时故障恢复后补发丢失告警用, 标题带 [补发] 标注。
    返回 {success, resent, attempted, skipped, message}。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    limit = body.get("limit", 10)
    hours = body.get("hours", 24)
    channel = body.get("channel")
    try:
        import sysadmin
        result = sysadmin.resend_failed_alerts(limit=limit, hours=hours, channel=channel)
        if result.get("success") or "error" not in result:
            return _json(result)
        return _error(result.get("error", "补发失败"), 400)
    except Exception as e:
        return _error("补发告警失败: %s" % e, 500)


@route("POST", "/api/system/alerts/rule/test")
def api_system_alerts_rule_test(request):
    """试运行单条告警规则(0.1.1-12 功能拓展, 检测不真发)。

    请求体 {"rule": "disk_full"}: 立即执行该规则的检测逻辑(真实读当前系统状态),
    拦截实际发送, 返回 {rule, triggered, would_alert, detail, message}。
    triggered=True 表示当前状态下会触发(并说明拦截了几条渠道发送)。
    供运维改完规则配置(阈值/级别)后即时验证, 不用等巡检周期。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    rule = body.get("rule")
    if not rule:
        return _error("缺少必填参数 rule(告警规则名)", 400)
    try:
        import sysadmin
        result = sysadmin.test_alert_rule(rule)
        if result.get("error"):
            return _error(result["error"], 400)
        return _json(result)
    except Exception as e:
        return _error("试运行规则失败: %s" % e, 500)


@route("GET", "/api/system/alerts/config/history")
def api_system_alerts_config_history(request):
    """告警配置变更历史(0.1.1-12 功能拓展)。

    Query 参数 limit(缺省 50, 上限 200)。
    返回 {history: [{ts, operator, changes: [{path, old, new}], change_count}], total}:
    字段级 diff 记录"谁改了什么"(如 channels.webhook.url 从 A 改为 B),
    供运维追溯配置错误(如 webhook URL 被改错导致告警失联时定位变更者与原值)。
    历史缺失返回空列表(软降级)。
    """
    try:
        qs = getattr(request, "query", {}) or {}
        limit = 50
        raw = qs.get("limit")
        if raw and str(raw).isdigit():
            limit = min(int(raw), 200)
        import sysadmin
        return _json(sysadmin.get_alert_config_history(limit=limit))
    except Exception as e:
        return _error("查询配置变更历史失败: %s" % e, 500)


@route("GET", "/api/system/alerts/config/history/export")
def api_system_alerts_config_history_export(request):
    """告警配置变更历史 CSV 导出(0.1.1-12 功能拓展, 审计留存)。

    返回 text/csv + Content-Disposition 附件下载, UTF-8 BOM 兼容 Excel 中文。
    列: 时间/操作者/变更数/字段路径/旧值/新值(每个字段变更一行, 一次保存可展开多行)。
    供合规审计导出配置变更证据链(谁/何时/改了什么/原值新值)。
    """
    try:
        import sysadmin
        result = sysadmin.get_alert_config_history(limit=200)
        rows = result.get("history", [])
        import csv as _csv
        import io
        buf = io.StringIO()
        writer = _csv.writer(buf)
        writer.writerow(["时间", "操作者", "变更数", "字段路径", "旧值", "新值"])
        for rec in rows:
            for c in rec.get("changes", []):
                writer.writerow([
                    rec.get("ts", ""),
                    rec.get("operator", ""),
                    rec.get("change_count", 0),
                    c.get("path", ""),
                    c.get("old", ""),
                    c.get("new", ""),
                ])
        content = "\ufeff" + buf.getvalue()  # UTF-8 BOM 兼容 Excel 中文
        import time as _time
        filename = "alert-config-history-%s.csv" % _time.strftime("%Y%m%d-%H%M%S")
        # 审计(数据导出敏感操作)
        try:
            import audit_log
            audit_log.record("export_alert_config_history", 0, "success",
                             detail="导出配置变更历史 %d 条" % len(rows))
        except Exception:
            pass
        from web_server import Response
        resp = Response(200, content, "text/csv; charset=utf-8")
        resp.headers["Content-Disposition"] = 'attachment; filename="%s"' % filename
        return resp
    except Exception as e:
        return _error("导出配置变更历史失败: %s" % e, 500)


@route("POST", "/api/system/alerts/rules/test-all")
def api_system_alerts_rules_test_all(request):
    """批量试运行全部告警规则(0.1.1-12 功能拓展, 检测不真发)。

    一次返回所有 8 个巡检规则"会/不会触发"的汇总, 拦截实际发送。
    供运维改完整体告警配置(阈值/渠道/启停)后一键批量验证。
    返回 {rules: {name: {triggered, would_alert, detail}}, triggered_count, message}。
    """
    try:
        import sysadmin
        return _json(sysadmin.test_all_alert_rules())
    except Exception as e:
        return _error("批量试运行规则失败: %s" % e, 500)


@route("GET", "/api/system/alerts/config/export")
def api_system_alerts_config_export(request):
    """导出告警配置为 JSON 附件(多机同步/备份, 0.1.1-12 功能拓展)。

    返回 application/json + Content-Disposition 附件下载,
    含 _meta 元信息(版本/导出时间/主机名); 不含冷却/维护等运行时状态。
    """
    try:
        import sysadmin
        ok, payload = sysadmin.export_alert_config()
        if not ok:
            return _error(payload, 500)
        import time as _time
        filename = "alert-config-%s.json" % _time.strftime("%Y%m%d-%H%M%S")
        from web_server import Response
        resp = Response(200, payload, "application/json; charset=utf-8")
        resp.headers["Content-Disposition"] = 'attachment; filename="%s"' % filename
        return resp
    except Exception as e:
        return _error("导出告警配置失败: %s" % e, 500)


@route("POST", "/api/system/alerts/config/import")
def api_system_alerts_config_import(request):
    """导入告警配置 JSON(多机同步/还原, 0.1.1-12 功能拓展, 高危操作审计)。

    请求体 {"config": "<JSON 字符串>"} 或直接 POST 导出文件的原始 JSON 文本。
    导入前自动备份(.bak), 渠道/规则字段白名单 + 启用格式校验, 失败拒绝不入库。
    返回 {success, message(含变更项摘要)}。
    """
    body_raw = request.body or ""
    try:
        body = json.loads(body_raw) if body_raw else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败", 400)
    # 兼容两种提交方式: {"config": "..."} 包装 或 直接提交导出文件内容
    if isinstance(body, dict) and "config" in body:
        config_str = body["config"]
    else:
        config_str = body_raw  # 直接提交的导出文件内容(整个 body 就是配置 JSON)
    if not config_str or not str(config_str).strip():
        return _error("缺少配置内容(config 字段或原始 JSON 请求体)", 400)
    try:
        import sysadmin
        success, msg = sysadmin.import_alert_config(config_str)
        if success:
            return _json({"success": True, "message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("导入告警配置失败: %s" % e, 500)


@route("GET", "/api/system/alerts/history")
def api_system_alerts_history(request):
    """告警历史(最近 N 条, 按时间倒序最新在前)。

    查询参数 ?limit=N(缺省 100 最大 500) & ?level=critical|high|medium|low(过滤):
    返回 {history: [{ts, level, title, message, source, sent, channels}],
    total, level_count: {critical, high, medium, low}}。
    """
    try:
        import sysadmin
        limit = 100
        level = None
        source = None
        if hasattr(request, "query_get"):
            raw = request.query_get("limit")
            if raw and str(raw).isdigit():
                limit = min(int(raw), 500)
            level = request.query_get("level")
            # level 白名单校验(防无效 level 值导致过滤失败或注入)
            if level and level not in ("critical", "high", "medium", "low"):
                return _error("非法 level 值: %s(支持 critical/high/medium/low)" % level, 400)
            # source 来源过滤(0.1.1-12 功能拓展): 长度+字符白名单(防注入/超大值)
            source = request.query_get("source")
            if source:
                if len(source) > 32:
                    return _error("source 过长(最大 32 字符)", 400)
                import re as _re
                if not _re.match(r"^[A-Za-z0-9_-]+$", source):
                    return _error("非法 source 值: %s(仅允许字母数字/下划线/横线)" % source, 400)
        result = sysadmin.get_alert_history(limit=limit, level=level, source=source)
        return _json(result)
    except Exception as e:
        return _error("获取告警历史失败: %s" % e, 500)


@route("GET", "/api/system/alerts/history/export")
def api_system_alerts_history_export(request):
    """告警历史 CSV 导出(运维汇报/留存, 0.1.1-12 功能拓展)。

    查询参数 ?limit=N(缺省 500 最大 5000, 导出上限高于展示) & ?level=...(过滤, 同历史接口):
    返回 text/csv + Content-Disposition 附件下载, UTF-8 BOM 头兼容 Excel 中文。
    列: 时间/级别/标题/消息/来源/已发送/渠道/详情。
    """
    try:
        import sysadmin
        limit = 500
        level = None
        source = None
        if hasattr(request, "query_get"):
            raw = request.query_get("limit")
            if raw and str(raw).isdigit():
                limit = min(int(raw), 5000)
            level = request.query_get("level")
            if level and level not in ("critical", "high", "medium", "low"):
                return _error("非法 level 值: %s(支持 critical/high/medium/low)" % level, 400)
            # source 来源过滤(0.1.1-12 功能拓展, 与历史接口同款校验)
            source = request.query_get("source")
            if source:
                if len(source) > 32:
                    return _error("source 过长(最大 32 字符)", 400)
                import re as _re
                if not _re.match(r"^[A-Za-z0-9_-]+$", source):
                    return _error("非法 source 值: %s(仅允许字母数字/下划线/横线)" % source, 400)
        result = sysadmin.get_alert_history(limit=limit, level=level, source=source)
        rows = result.get("history", [])
        # CSV 组装(标准库 csv + StringIO, 自动转义逗号/引号/换行)
        import csv as _csv
        import io
        buf = io.StringIO()
        writer = _csv.writer(buf)
        writer.writerow(["时间", "级别", "标题", "消息", "来源", "已发送", "渠道", "详情"])
        for r in rows:
            writer.writerow([
                r.get("ts", ""),
                r.get("level", ""),
                r.get("title", ""),
                r.get("message", ""),
                r.get("source", ""),
                "是" if r.get("sent") else "否",
                "|".join(r.get("channels", []) or []),
                r.get("detail", ""),
            ])
        content = "\ufeff" + buf.getvalue()  # UTF-8 BOM 兼容 Excel 中文识别
        import time as _time
        filename = "alert-history-%s.csv" % _time.strftime("%Y%m%d-%H%M%S")
        # 审计(数据导出敏感操作, 记录条数与过滤, 失败不阻断)
        try:
            import audit_log
            audit_log.record("export_alert_history", 0, "success",
                             detail="导出 %d 条(level=%s, source=%s)" % (len(rows), level or "全部", source or "全部"))
        except Exception:
            pass
        from web_server import Response
        resp = Response(200, content, "text/csv; charset=utf-8")
        resp.headers["Content-Disposition"] = 'attachment; filename="%s"' % filename
        return resp
    except Exception as e:
        return _error("导出告警历史失败: %s" % e, 500)


@route("POST", "/api/system/alerts/test")
def api_system_alerts_test(request):
    """发送测试告警(验证通知渠道配置是否正常, 高危操作记录审计日志)。

    请求体 {"channel": "wecom", "title": "测试告警", "message": "测试消息"}:
    channel 可选(缺省所有启用的渠道都发); 返回每渠道发送结果。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        body = {}
    channel = body.get("channel") if isinstance(body, dict) else None
    title = (body.get("title") or "测试告警") if isinstance(body, dict) else "测试告警"
    message = (body.get("message") or "这是一条测试告警消息") if isinstance(body, dict) else "这是一条测试告警消息"
    # channel 白名单校验(防无效 channel 值传入 sysadmin 层, 快速失败)
    if channel and channel not in ("wecom", "webhook", "script"):
        return _error("非法 channel 值: %s(支持 wecom/webhook/script)" % channel, 400)
    # title 长度防护(防过长标题导致存储问题)
    if title and len(str(title)) > 200:
        return _error("title 过长(最大 200 字符)", 400)
    # message 长度防护(防过长消息导致存储问题)
    if message and len(str(message)) > 2000:
        return _error("message 过长(最大 2000 字符)", 400)
    try:
        import sysadmin
        result = sysadmin.send_test_alert(channel=channel, title=title, message=message)
        return _json(result)
    except Exception as e:
        return _error("发送测试告警失败: %s" % e, 500)


@route("POST", "/api/system/alerts/check")
def api_system_alerts_check(request):
    """一键巡检全部告警检查(文件完整性/证书/安全更新/关键服务)。

    返回 {integrity: {...}, cert: {...}, update: {...}, service: {...},
    total_alerts, total_sent, ts}: 各告警触发结果汇总;
    供前端一键巡检按钮与 daemon 定期巡检调用。
    """
    try:
        import sysadmin
        result = sysadmin.run_all_alert_checks()
        return _json(result)
    except Exception as e:
        return _error("一键巡检告警失败: %s" % e, 500)


@route("GET", "/api/system/alerts/check/history")
def api_system_alerts_check_history(request):
    """最近几次一键巡检结果(0.1.1-12 功能拓展)。

    Query 参数 limit(缺省 5, 上限 20)。
    返回 {history: [{ts, total_alerts, total_sent, checks}], total}:
    供前端在告警页显示"上次巡检: X 分钟前, 触发 N 条"与历史巡检回顾,
    解决巡检结果只在弹窗显示刷新即丢的问题。
    """
    try:
        qs = getattr(request, "query", {}) or {}
        limit = 5
        raw = qs.get("limit")
        if raw and str(raw).isdigit():
            limit = min(int(raw), 20)
        import sysadmin
        return _json(sysadmin.get_alert_check_history(limit=limit))
    except Exception as e:
        return _error("查询巡检历史失败: %s" % e, 500)


@route("POST", "/api/system/alerts/check/integrity")
def api_system_alerts_check_integrity(request):
    """文件完整性告警检查(检测变更并按规则触发告警)。

    返回 {changes, alerted, sent, channels, message}:
    changes 为检测到的变更数, alerted=True 表示已触发告警(critical 变更时)。
    """
    try:
        import sysadmin
        result = sysadmin.check_and_alert_integrity()
        return _json(result)
    except Exception as e:
        return _error("文件完整性告警检查失败: %s" % e, 500)


@route("POST", "/api/system/alerts/check/cert")
def api_system_alerts_check_cert(request):
    """证书到期告警检查(检测即将到期/已过期证书并按规则触发告警)。

    请求体 {"warn_days": 30}(可选, 默认 30 天内到期提醒):
    返回 {expiring, expired, alerted, sent, channels, message}。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        body = {}
    warn_days = 30
    if isinstance(body, dict):
        raw = body.get("warn_days")
        # warn_days 范围防护(1~3650, 超范围回退默认 30)
        if raw and isinstance(raw, int) and raw > 0:
            warn_days = min(raw, 3650)
    try:
        import sysadmin
        result = sysadmin.check_and_alert_cert_expiry(warn_days=warn_days)
        return _json(result)
    except Exception as e:
        return _error("证书到期告警检查失败: %s" % e, 500)


@route("POST", "/api/system/alerts/check/update")
def api_system_alerts_check_update(request):
    """安全更新告警检查(检测安全更新并按规则触发告警)。

    返回 {count, alerted, sent, channels, message}:
    count 为安全更新数, alerted=True 表示已触发告警(有安全更新时)。
    """
    try:
        import sysadmin
        result = sysadmin.check_and_alert_security_update()
        return _json(result)
    except Exception as e:
        return _error("安全更新告警检查失败: %s" % e, 500)


@route("POST", "/api/system/alerts/check/service")
def api_system_alerts_check_service(request):
    """关键服务失败告警检查(检测关键服务失败并按规则触发告警)。

    请求体 {"services": ["sshd.service", "rsyslog.service"]}(可选,
    缺省 sshd/rsyslog/crond/auditd/firewalld):
    返回 {failed, alerted, sent, channels, message}。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        body = {}
    critical_services = None
    if isinstance(body, dict):
        services = body.get("services")
        if isinstance(services, list) and services:
            # 服务名白名单校验(防注入)
            import re
            critical_services = [re.sub(r"[^a-zA-Z0-9_.@-]", "", str(s)) for s in services if s]
            critical_services = [s for s in critical_services if s]
            if not critical_services:
                critical_services = None
    try:
        import sysadmin
        result = sysadmin.check_and_alert_service_failed(critical_services=critical_services)
        return _json(result)
    except Exception as e:
        return _error("关键服务失败告警检查失败: %s" % e, 500)


@route("GET", "/api/system/status-summary")
def api_system_status_summary(request):
    """系统状态摘要(系统信息 + 关键服务状态 + 网络摘要, 一页看板)。

    返回 {system: {...}, services: {active, inactive, failed, total},
    network: {interfaces, listening_ports}, ts}:
    供前端系统管理首页看板(系统状态/服务健康/网络概况)。
    """
    try:
        import sysadmin
        # 单项数据源容错(修复一路异常崩掉整个看板): 系统信息/服务/网络/
        # 连接四路独立容错, 一路失败只标记该路 error, 其余正常展示
        # (与 run_all_alert_checks 单项容错同口径)
        errors = {}
        try:
            info = sysadmin.get_system_info()
        except Exception as e:
            info = {}
            errors["system"] = str(e)[:80]
        try:
            services = sysadmin.list_services(limit=500)
        except Exception as e:
            services = []
            errors["services"] = str(e)[:80]
        svc_stat = {"active": 0, "inactive": 0, "failed": 0, "total": len(services)}
        for s in services:
            st = s.get("status", "")
            if st == "active":
                svc_stat["active"] += 1
            elif st == "failed":
                svc_stat["failed"] += 1
            else:
                svc_stat["inactive"] += 1
        try:
            net = sysadmin.get_network_info()
        except Exception as e:
            net = {}
            errors["network"] = str(e)[:80]
        try:
            conn = sysadmin.get_network_connections(limit=200)
        except Exception as e:
            conn = {}
            errors["connections"] = str(e)[:80]
        result = {
            "system": {
                "hostname": info.get("hostname", ""),
                "os": info.get("os", ""),
                "kernel": info.get("kernel", ""),
                "uptime": info.get("uptime", ""),
                "load": info.get("load", ""),
                "cpu": info.get("cpu", {}),
                "memory": info.get("memory", {}),
                "disk": info.get("disk", []),
            },
            "services": svc_stat,
            "network": {
                "interfaces": len(net.get("interfaces", [])),
                "listening_ports": len(conn.get("listening", [])),
                "established": conn.get("established_count", 0),
            },
            "ts": info.get("ts", ""),
        }
        if errors:
            result["partial_errors"] = errors
        return _json(result)
    except Exception as e:
        return _error("获取系统状态摘要失败: %s" % e, 500)


@route("GET", "/api/policy")
def api_policy_list(request):
    """策略配置列表(与 CLI --mode policy --policy-action list 配套)。

    返回 {policy: {section: {key: value}}, defaults: {...}, changed: [keys],
          bindings: {点路径: {id, name, desc, unit, min, max, type}}}:
    policy 当前值, defaults 默认值, changed 已修改的点路径列表;
    bindings 为策略键→加固项绑定元数据(0.1.1-11 起), 前端据此展示
    "此参数属于哪个加固项"并对数值做范围校验提示。
    """
    try:
        import policy_config as pc
        policy = pc.load_policy()
        changed = []
        for section, kv in policy.items():
            if not isinstance(kv, dict):
                continue
            for k, v in kv.items():
                dv = pc.DEFAULT_POLICY.get(section, {}).get(k, None)
                if v != dv:
                    changed.append("%s.%s" % (section, k))
        # 策略键→加固项绑定(前端展示"哪个加固项的参数"+范围校验)
        bindings = getattr(pc, "POLICY_ITEM_BINDING", {})
        return _json({
            "policy": policy,
            "defaults": pc.DEFAULT_POLICY,
            "changed": changed,
            "bindings": bindings,
            "policy_file": pc.POLICY_FILE,
        })
    except Exception as e:
        return _error("获取策略配置失败: %s" % e, 500)


@route("POST", "/api/policy")
def api_policy_set(request):
    """设置策略值(与 CLI --mode policy --policy-action set 配套)。

    请求体 {"key": "password.min_length", "value": 12}:
    key 点路径, value 任意 JSON 值(数字/布尔/字符串)。
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败")
    key = body.get("key")
    if not key or "." not in str(key):
        return _error("缺少必填参数 key(点路径, 如 password.min_length)")
    # key 格式校验(仅允许字母数字/点/下划线/横线, 防注入或非法路径)
    import re
    if not re.match(r'^[a-zA-Z0-9._-]+$', str(key)):
        return _error("非法 key 值: %s(仅允许字母数字/点/下划线/横线)" % key, 400)
    # key 长度防护(防过长 key 导致缓冲区溢出或存储问题)
    if len(str(key)) > 128:
        return _error("key 过长(最大 128 字符)", 400)
    # key 点路径深度防护(防过深路径导致解析问题, 最多 5 层)
    if str(key).count(".") > 4:
        return _error("key 点路径过深(最多 5 层, 如 a.b.c.d.e)", 400)
    if "value" not in body:
        return _error("缺少必填参数 value")
    try:
        import policy_config as pc
        # 变更前值(供审计日志对比, 0.1.1-11 功能优化: 策略变更追溯)
        old_value = pc.get_policy(key, None)
        ok, msg = pc.set_policy(key, body["value"])
        if ok:
            # 策略变更审计日志(0.1.1-11 功能优化: 变更前后值对比, 供追溯)
            try:
                import audit_log
                audit_log.record("policy_change", 0, "success",
                                 detail="策略 %s: %s → %s" % (key, old_value, body["value"]))
            except Exception:
                pass
            return _json({"success": True, "key": key, "value": body["value"], "message": msg})
        # REST 语义修复: set_policy 的类型/输入校验失败("需要 X 类型"/"非法")
        # 是客户端输入错误应 400, 不是服务器内部错误 500;
        # 仅 "保存失败"(IO/权限) 才是服务器错误
        if msg.startswith(("策略 ", "非法")) or "需要" in msg:
            return _error(msg, 400)
        return _error(msg, 500)
    except Exception as e:
        return _error("设置策略失败: %s" % e, 500)


@route("POST", "/api/policy/reset")
def api_policy_reset(request):
    """重置策略为默认(与 CLI --mode policy --policy-action reset 配套)。"""
    try:
        import policy_config as pc
        ok, msg = pc.reset_policy()
        if ok:
            return _json({"success": True, "message": msg})
        return _error(msg, 500)
    except Exception as e:
        return _error("重置策略失败: %s" % e, 500)


@route("GET", "/api/config-export")
def api_config_export(request):
    """配置包导出(可用性 #14): 打包策略/告警渠道/定时任务配置为单个 JSON,
    供跨环境迁移(新机器导入后一键复刻当前配置, 无需逐项重配)。

    返回 {format, exported_at, policy, alert_config, schedule_jobs}:
      format        固定 "security-baseline-config", 导入时校验
      policy        /etc/security-baseline/policy.json 全量策略
      alert_config  告警渠道+规则配置(敏感字段如 webhook URL 原样导出,
                    属同一管理员的配置迁移, 不额外脱敏)
      schedule_jobs 定时任务列表(不含运行历史)
    """
    try:
        import policy_config as pc
        import sysadmin
        import schedule_store as store
        pkg = {
            "format": "security-baseline-config",
            "format_version": 1,
            "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "policy": pc.load_policy(),
            "alert_config": sysadmin._load_alert_config(),
            "schedule_jobs": store.load_jobs(),
        }
        try:
            import audit_log
            audit_log.record("config_export", 0, "success",
                             detail="导出配置包(策略/告警/定时任务)")
        except Exception:
            pass
        return _json(pkg)
    except Exception as e:
        return _error("导出配置包失败: %s" % e, 500)


@route("POST", "/api/config-import")
def api_config_import(request):
    """配置包导入(可用性 #14): 从导出的 JSON 还原策略/告警/定时任务配置。

    请求体为 /api/config-export 的完整输出。逐项写入并复用各自的类型
    校验与持久化逻辑(set_policy 类型校验 / save_alert_config / save_jobs),
    任一环节失败不影响其他环节(尽力导入, 返回各项成败明细)。

    查询参数:
      sections  逗号分隔, 只导入指定部分(policy/alert/schedule), 默认全部
    """
    try:
        body = json.loads(request.body) if request.body else {}
    except json.JSONDecodeError:
        return _error("请求体 JSON 解析失败", 400)
    if not isinstance(body, dict) or body.get("format") != "security-baseline-config":
        return _error("非法配置包: 缺少 format=security-baseline-config 标识", 400)

    sections = request.query_get("sections", "policy,alert,schedule")
    sections = [s.strip() for s in sections.split(",") if s.strip()]
    results = {"policy": None, "alert": None, "schedule": None}
    ok_count = 0
    fail_count = 0

    import policy_config as pc
    import sysadmin
    import schedule_store as store

    # 1) 策略配置: 逐项 set_policy 走类型校验, 单键失败不阻塞其余
    if "policy" in sections and isinstance(body.get("policy"), dict):
        p_ok, p_fail = 0, []
        for section, kv in body["policy"].items():
            if not isinstance(kv, dict):
                continue
            for k, v in kv.items():
                ok, msg = pc.set_policy("%s.%s" % (section, k), v)
                if ok:
                    p_ok += 1
                else:
                    p_fail.append("%s.%s: %s" % (section, k, msg))
        results["policy"] = {"applied": p_ok, "failed": p_fail}
        if p_fail:
            fail_count += 1
        else:
            ok_count += 1

    # 2) 告警配置: 整体校验后保存(渠道结构需含 channels/rules)
    if "alert" in sections and isinstance(body.get("alert_config"), dict):
        try:
            ac = body["alert_config"]
            if "channels" not in ac:
                raise ValueError("alert_config 缺少 channels 字段")
            sysadmin._save_alert_config(ac)
            results["alert"] = {"applied": 1, "failed": []}
            ok_count += 1
        except Exception as e:
            results["alert"] = {"applied": 0, "failed": [str(e)]}
            fail_count += 1

    # 3) 定时任务: 逐条校验必填字段后整体保存
    if "schedule" in sections and isinstance(body.get("schedule_jobs"), list):
        try:
            jobs = []
            for j in body["schedule_jobs"]:
                if not isinstance(j, dict) or "action" not in j:
                    continue
                # 只保留白名单字段, 防注入非法键污染 store
                jobs.append({k: j[k] for k in
                             ("job_id", "action", "run_at", "item_ids", "cron",
                              "enabled", "description") if k in j})
            store.save_jobs(jobs)
            results["schedule"] = {"applied": len(jobs), "failed": []}
            ok_count += 1
        except Exception as e:
            results["schedule"] = {"applied": 0, "failed": [str(e)]}
            fail_count += 1

    try:
        import audit_log
        audit_log.record("config_import", 0,
                         "success" if fail_count == 0 else "failed",
                         detail="导入配置包: 成功 %d 部分, 失败 %d 部分" % (ok_count, fail_count))
    except Exception:
        pass
    return _json({
        "success": fail_count == 0,
        "results": results,
        "ok_sections": ok_count,
        "failed_sections": fail_count,
        "message": "配置包导入完成" if fail_count == 0 else "部分配置导入失败, 见 results 明细",
    })


@route("GET", "/api/policy/export")
def api_policy_export(request):
    """策略单文件导出(0.1.1-12): 与配置包 /api/config-export 区别:
      - 配置包 = 策略+告警+定时任务三模块整体迁移(跨机复刻环境);
      - 此端点 = 策略单文件备份/还原/多机同步(只含 policy.json 用户覆盖部分,
        导出体小, 适合单独管理策略或与配置中心对接)。
    返回附件下载(policy-export-主机名.json)。"""
    try:
        import policy_config as pc
        import platform
        ok, payload = pc.export_policy()
        if not ok:
            return _error(payload, 500)
        try:
            import audit_log
            audit_log.record("policy_export", 0, "success",
                             detail="导出策略配置(单文件)")
        except Exception:
            pass
        filename = "policy-export-%s.json" % (platform.node() or "host")
        from web_server import Response
        resp = Response(200, payload, "application/json; charset=utf-8")
        resp.headers["Content-Disposition"] = 'attachment; filename="%s"' % filename
        return resp
    except Exception as e:
        return _error("导出策略失败: %s" % e, 500)


@route("POST", "/api/policy/import")
def api_policy_import(request):
    """策略单文件导入(0.1.1-12): 与配置包导入的逐键 set_policy 不同,
    此端点走 policy_config.import_policy 整文件导入:
      - 整体验证(类型污染整体拒绝, 不落半截配置);
      - 写入前自动备份 policy.json.bak;
      - merge 参数控制深合并(默认) 或整体替换。
    请求体: {"config": "<json 字符串>", "merge": true} 或直接 json 字符串 body。"""
    try:
        import policy_config as pc
        body = json.loads(request.body) if request.body else {}
        if isinstance(body, dict) and "config" in body:
            text = body["config"]
            merge = bool(body.get("merge", True))
        else:
            text = request.body
            merge = request.query_get("merge", "1") not in ("0", "false")
        if not isinstance(text, str) or not text.strip():
            return _error("缺少策略配置文本(config 字段或请求体)")
        ok, msg = pc.import_policy(text, merge=merge)
        if ok:
            return _json({"success": True, "message": msg, "merge": merge})
        # 类型/格式校验失败是客户端输入错误 400; 写入失败才是 500
        if "类型错误" in msg or "JSON" in msg or "对象" in msg or "字段" in msg:
            return _error(msg, 400)
        return _error(msg, 500)
    except Exception as e:
        return _error("导入策略失败: %s" % e, 500)


@route("GET", "/api/env")
def api_env(request):
    """系统环境采集(与 CLI --mode env-check 配套)。

    返回 {env: {描述: 值}, fingerprint: md5}: 内核/发行版/资源限制/
    Python版本等; fingerprint 为环境指纹, 可用于还原前对比环境是否已变化。
    """
    try:
        import env_check
        env = env_check.collect_env()
        return _json({
            "env": env,
            "fingerprint": env_check.env_fingerprint(env),
            "probe_count": len(env),
        })
    except Exception as e:
        return _error("环境采集失败: %s" % e, 500)


@route("GET", "/api/fix-state")
def api_fix_state(request):
    """加固执行状态跟踪(与 CLI --mode fix-state 配套)。

    返回 {state: {item_id: {...}}, needing_restore: [...]},
    state 记录每项的最近 fix 时间/快照/结果, needing_restore 为已加固
    但当前检测又不满足的项(可能被外部改动, 提示需要重新加固或还原)。
    """
    try:
        import state_tracker
        state = state_tracker.load_state()
        items = _get_items()
        needing = state_tracker.items_needing_restore(list(items.keys()))
        return _json({
            "state": {str(k): v for k, v in state.items()},
            "needing_restore": needing,
            "total_tracked": len(state),
        })
    except Exception as e:
        return _error("获取加固状态失败: %s" % e, 500)


@route("GET", "/api/deps")
def api_deps(request):
    """加固项依赖关系(硬编码 + 路径推断 + 服务推断合并)。

    返回 {deps: {item_id: [dep_ids]}, topo_order: [...], cycles: [...]},
    topo_order 为拓扑排序后的执行顺序(依赖项在前), cycles 为循环依赖警告。
    """
    try:
        from item_deps import get_all_deps, topo_sort
        items = _get_items()
        deps = get_all_deps(items)
        all_ids = list(items.keys())
        topo_order, cycles = topo_sort(all_ids, deps)
        return _json({
            "deps": {str(k): v for k, v in deps.items()},
            "topo_order": topo_order,
            "cycles": cycles,
            "total_items": len(all_ids),
            "dep_count": sum(len(v) for v in deps.values()),
        })
    except Exception as e:
        return _error("获取依赖关系失败: %s" % e, 500)


@route("GET", "/api/groups")
def api_groups_list(request):
    """加固分组列表(内置+自定义)。"""
    try:
        import groups as _groups
        result = []
        for name, desc, count, ids, parent, customized in _groups.list_groups():
            result.append({
                "name": name,
                "description": desc,
                "item_count": count,
                "items": ids,
                "parent": parent,
                "builtin": name in _groups.BUILTIN_GROUPS,
                "customized": customized,
            })
        return _json({"groups": result, "total": len(result)})
    except Exception as e:
        return _error("获取分组失败: %s" % e, 500)


@route("GET", "/api/groups/")
def api_group_detail(request):
    """单个分组详情(路径前缀匹配 /api/groups/{name})。"""
    name = request.path.rsplit("/", 1)[-1]
    try:
        import groups as _groups
        group = _groups.get_group(name)
        if group is None:
            return _error("分组 '%s' 不存在" % name, 404)
        ids = _groups.group_items(name)
        return _json({
            "name": name,
            "description": group["description"],
            "items": ids,
            "parent": group.get("parent"),
            "builtin": name in _groups.BUILTIN_GROUPS,
        })
    except Exception as e:
        return _error("获取分组详情失败: %s" % e, 500)


@route("POST", "/api/groups")
def api_group_create(request):
    """创建自定义分组。"""
    body = request.json() or {}
    name = body.get("name", "").strip()
    if not name:
        return _error("需要 name 参数", 400)
    try:
        import groups as _groups
        ok, msg = _groups.create_group(
            name,
            description=body.get("description", ""),
            items=body.get("items", []),
            parent=body.get("parent"),
        )
        if ok:
            return _json({"message": msg}, 201)
        return _error(msg, 400)
    except Exception as e:
        return _error("创建分组失败: %s" % e, 500)


@route("PUT", "/api/groups/")
def api_group_update(request):
    """修改自定义分组(路径前缀匹配 /api/groups/{name})。

    内置分组(0.1.1-12 缺陷修复): 只允许改描述, 不允许改成员(items)——
    内置分组成员由代码 BUILTIN_GROUPS 定义, 改了也会被代码覆盖,
    前端把内置分组标为"查看"而非"编辑", 后端这里兜底拒绝改成员。
    """
    name = request.path.rsplit("/", 1)[-1]
    body = request.json() or {}
    try:
        import groups as _groups
        # 内置分组编辑(0.1.1-12 功能拓展): default 只读(兜底全量集), 其余内置分组
        # 支持编辑——修改写入自定义文件覆盖内置定义(_load_custom_groups 同名覆盖);
        # 后端这里只拦截 default, 其余交给 update_group 处理覆盖逻辑
        if name == "default" and body.get("items") is not None:
            return _error("default 分组是兜底全量集, 只读不可修改; "
                          "其余内置分组(account/network/ssh 等)支持编辑覆盖", 400)
        ok, msg = _groups.update_group(
            name,
            description=body.get("description"),
            items=body.get("items"),
            parent=body.get("parent"),
        )
        if ok:
            return _json({"message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("修改分组失败: %s" % e, 500)


@route("DELETE", "/api/groups/")
def api_group_delete(request):
    """删除自定义分组(路径前缀匹配 /api/groups/{name})。"""
    name = request.path.rsplit("/", 1)[-1]
    try:
        import groups as _groups
        ok, msg = _groups.delete_group(name)
        if ok:
            return _json({"message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("删除分组失败: %s" % e, 500)


@route("POST", "/api/groups/add-items")
def api_group_add_items(request):
    """向分组添加加固项。"""
    body = request.json() or {}
    name = body.get("group", "").strip()
    item_ids = body.get("item_ids", [])
    if not name or not item_ids:
        return _error("需要 group 和 item_ids 参数", 400)
    try:
        import groups as _groups
        ok, msg = _groups.add_items_to_group(name, item_ids)
        if ok:
            return _json({"message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("添加加固项失败: %s" % e, 500)


@route("POST", "/api/groups/remove-items")
def api_group_remove_items(request):
    """从分组移除加固项。"""
    body = request.json() or {}
    name = body.get("group", "").strip()
    item_ids = body.get("item_ids", [])
    if not name or not item_ids:
        return _error("需要 group 和 item_ids 参数", 400)
    try:
        import groups as _groups
        ok, msg = _groups.remove_items_from_group(name, item_ids)
        if ok:
            return _json({"message": msg})
        return _error(msg, 400)
    except Exception as e:
        return _error("移除加固项失败: %s" % e, 500)


@route("GET", "/api/schedule")
def api_schedule_list(request):
    """定时任务列表。"""
    try:
        import schedule_store as store
        jobs = store.load_jobs()
        return _json({"jobs": jobs, "total": len(jobs)})
    except Exception as e:
        return _error("获取定时任务失败: %s" % e, 500)


@route("POST", "/api/schedule")
def api_schedule_create(request):
    """创建定时任务。"""
    body = request.json() or {}
    action = body.get("action")
    if action not in ("cancel", "restore"):
        return _error("action 必须是 cancel 或 restore", 400)
    run_at = body.get("run_at")
    if not run_at:
        # 支持 delay_seconds 相对偏移
        delay = body.get("delay_seconds", 0)
        run_at = time.time() + delay
    try:
        import schedule_store as store
        job = store.add_job(
            action,
            body.get("item_ids", []),
            run_at,
            snapshot=body.get("snapshot"),
            repeat=body.get("repeat", 0),
        )
        return _json({"job": job, "message": "任务已创建"}, 201)
    except Exception as e:
        return _error("创建任务失败: %s" % e, 500)


@route("DELETE", "/api/schedule/")
def api_schedule_cancel(request):
    """取消定时任务(路径前缀匹配 /api/schedule/{id})。"""
    job_id = request.path.rsplit("/", 1)[-1]
    try:
        import schedule_store as store
        if store.cancel_job(job_id):
            return _json({"message": "任务 %s 已取消" % job_id})
        return _error("任务 '%s' 不存在或已非待执行状态" % job_id, 404)
    except Exception as e:
        return _error("取消任务失败: %s" % e, 500)
