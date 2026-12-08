"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 加固执行并行化: fix 从串行改为并行, 依赖分组调度。
#
# 与上次 check 并行废弃的区别:
#   check 并行误判的是"副作用未知"(源码静态分析判不出嵌套调用),
#   误判后果是 check 模式动真实系统;
#   fix 本身就是要改系统的, 副作用是预期的, 且依赖关系已通过
#   item_deps 明确声明, 可以按依赖分组安全并行。
#
# 并行策略:
#   1. 按依赖关系把加固项分成若干"层"(拓扑分层):
#      层内无依赖关系, 可并行; 层间有依赖, 串行执行
#   2. 层内用 ThreadPoolExecutor 并行执行 run()
#   3. 每个加固项执行结果独立收集(成功/失败/耗时)
#   4. 危险项(22/23)强制串行且放最后(即使并行模式开启)
from concurrent.futures import ThreadPoolExecutor, as_completed
import time

import item_deps


class ParallelFixResult:
    """并行执行结果收集。"""

    def __init__(self):
        self.done = []           # 成功的项 [(id, elapsed)]
        self.failed = []         # 失败的项 [(id, error, elapsed)]
        self.skipped = []        # 跳过的项(危险项强制串行)

    @property
    def done_ids(self):
        return [x[0] for x in self.done]

    @property
    def failed_ids(self):
        return [x[0] for x in self.failed]


# 并行执行进度状态(供 Web 实时查询)
class ParallelProgress:
    """并行执行进度状态, 供 Web API 实时查询执行进度。"""

    def __init__(self):
        self.total = 0
        self.completed = 0
        self.current_layer = 0
        self.total_layers = 0
        self.items_status = {}   # {id: {"status": "running"/"done"/"failed", "elapsed": float}}
        self.started_at = None
        self.finished_at = None

    def to_dict(self):
        """序列化为 dict 供 JSON API 返回。"""
        return {
            "total": self.total,
            "completed": self.completed,
            "current_layer": self.current_layer,
            "total_layers": self.total_layers,
            "percent": int(self.completed * 100 / self.total) if self.total > 0 else 0,
            "items_status": self.items_status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "running": self.finished_at is None,
        }


# 模块级进度状态(最近一次并行执行的进度, 供 Web 查询)
_last_progress = None


def get_last_progress():
    """获取最近一次并行执行的进度状态。"""
    return _last_progress


def _topo_layers(item_ids, deps):
    """把加固项按依赖关系分成若干层(拓扑分层)。

    返回 list[list[id]]: 每层内的项无相互依赖, 可并行;
    层间有依赖, 必须按层序串行执行。
    """
    item_ids = set(item_ids)
    layers = []
    remaining = set(item_ids)
    # 只统计在 item_ids 范围内的依赖
    local_deps = {fid: [d for d in deps.get(fid, []) if d in item_ids]
                  for fid in item_ids}
    while remaining:
        # 当前层: 所有依赖都已在之前层完成的项
        layer = [
            fid for fid in remaining
            if all(d not in remaining for d in local_deps.get(fid, []))
        ]
        if not layer:
            # 循环依赖: 按 id 排序全部放一层, 后续串行执行
            layer = sorted(remaining)
        layers.append(sorted(layer))
        remaining -= set(layer)
    return layers


def parallel_fix(items, to_fix, max_workers=4, dangerous_ids=None,
                 progress_callback=None, item_timeout=0,
                 backup_path=None, force_backup=False):
    """并行执行加固。

    参数:
      items              catch_items() 返回的加固项字典
      to_fix             要执行的加固项 ID 列表
      max_workers        层内并行线程数(默认 4)
      dangerous_ids      危险项 ID 集合(强制串行且放最后), 默认 {22, 23}
      progress_callback  每项完成后的回调(id, success, elapsed, error)
      item_timeout       单项执行超时秒数, 0 表示不限制(默认);
                         超时项标记为失败, 防止卡死拖住线程池
      backup_path        备份目录(非 None 时执行 backup() 再 run());
                         并行模式下也必须先备份再修改, 否则出问题无法回滚
      force_backup       强制备份设置项

    返回:
      ParallelFixResult: 执行结果(成功/失败/耗时)

    模块层防护(防御纵深, 与 CLI/API 层钳制同口径):
      CLI 层钳制 max_workers 1~16 / item_timeout 0~3600, API 层同口径,
      但模块层被其他调用方(daemon/restore-fix/其他代码路径)直接调用时,
      负数/0 会崩 ThreadPoolExecutor(ValueError), 超大值(如 1000)会创建
      过多线程耗尽内存/句柄, item_timeout 负数会让超时保护失效;
      模块层独立钳制防误伤(任何调用方都有安全行为)。
    """
    global _last_progress
    # max_workers 模块层钳制(1~16, 非法值回退默认 4)
    if isinstance(max_workers, bool) or not isinstance(max_workers, (int, float)):
        max_workers = 4
    max_workers = max(1, min(int(max_workers), 16))
    # item_timeout 模块层钳制(0~3600, 非法值回退 0=不限制)
    if isinstance(item_timeout, bool) or not isinstance(item_timeout, (int, float)):
        item_timeout = 0
    item_timeout = max(0, min(int(item_timeout), 3600))
    if dangerous_ids is None:
        dangerous_ids = {22, 23}
    result = ParallelFixResult()

    # 初始化进度状态
    progress = ParallelProgress()
    progress.total = len(to_fix)
    progress.started_at = time.strftime("%Y-%m-%d %H:%M:%S")
    _last_progress = progress

    # 分离危险项: 强制串行且放最后
    safe_fix = [fid for fid in to_fix if fid not in dangerous_ids]
    danger_fix = [fid for fid in to_fix if fid in dangerous_ids]

    # 按依赖分层
    deps = item_deps.get_deps(items)
    layers = _topo_layers(safe_fix, deps)
    progress.total_layers = len(layers) + (1 if danger_fix else 0)

    # 逐层执行: 层内并行, 层间串行
    for layer_idx, layer in enumerate(layers):
        if not layer:
            continue
        progress.current_layer = layer_idx + 1
        if len(layer) == 1:
            # 单项直接串行(不开线程池, 减少开销)
            fid = layer[0]
            progress.items_status[fid] = {"status": "running", "elapsed": 0}
            _run_one(items, fid, result, progress_callback, progress, item_timeout,
                     backup_path, force_backup)
        else:
            # 层内并行
            for fid in layer:
                progress.items_status[fid] = {"status": "running", "elapsed": 0}
            with ThreadPoolExecutor(max_workers=min(max_workers, len(layer))) as pool:
                futures = {
                    pool.submit(_timed_run, items, fid, item_timeout, backup_path, force_backup): fid
                    for fid in layer
                }
                try:
                    for future in as_completed(futures):
                        fid = futures[future]
                        try:
                            elapsed, error = future.result()
                            if error is None:
                                result.done.append((fid, elapsed))
                                progress.items_status[fid] = {"status": "done", "elapsed": elapsed}
                                if progress_callback:
                                    progress_callback(fid, True, elapsed, None)
                            else:
                                result.failed.append((fid, error, elapsed))
                                progress.items_status[fid] = {"status": "failed", "elapsed": elapsed, "error": error}
                                if progress_callback:
                                    progress_callback(fid, False, elapsed, error)
                        except Exception as e:
                            result.failed.append((fid, str(e), 0))
                            progress.items_status[fid] = {"status": "failed", "elapsed": 0, "error": str(e)}
                            if progress_callback:
                                progress_callback(fid, False, 0, str(e))
                        progress.completed += 1
                except KeyboardInterrupt:
                    # 并行加固过程被用户中断(Ctrl+C): 取消未完成的 future 并
                    # 不等待直接退出(with 退出的 pool shutdown wait=True 会
                    # 卡等正在跑的项完成, 中断响应慢; cancel_futures=True +
                    # wait=False 立即返回)。已完成的项结果已收集, 中断由
                    # 调用方(main.py)处理回滚/恢复提示。
                    for future in futures:
                        future.cancel()
                    pool.shutdown(wait=False, cancel_futures=True)
                    raise

    # 危险项最后串行执行(即使并行模式开启)
    for fid in danger_fix:
        result.skipped.append(fid)
        progress.items_status[fid] = {"status": "running", "elapsed": 0}
        _run_one(items, fid, result, progress_callback, progress, item_timeout,
                 backup_path, force_backup)

    progress.finished_at = time.strftime("%Y-%m-%d %H:%M:%S")
    return result


def _timed_run(items, fid, item_timeout=0, backup_path=None, force_backup=False):
    """执行单个加固项并计时, 返回 (elapsed, error)。

    backup_path 非 None 时先执行 backup() 再 run(): 并行模式下也必须
    先备份再修改, 否则出问题无法回滚(并行分支曾漏掉 backup 调用,
    这是真实安全漏洞)。
    """
    start = time.time()
    if backup_path is not None:
        try:
            items[fid][0].backup(backup_path=backup_path, force=force_backup, show=False)
        except Exception as e:
            return time.time() - start, "备份失败: %s" % e
    if item_timeout > 0:
        from concurrent.futures import ThreadPoolExecutor as _TPE, TimeoutError as _TE
        pool = _TPE(max_workers=1)
        try:
            future = pool.submit(items[fid][0].run)
            future.result(timeout=item_timeout)
            pool.shutdown(wait=False)
            return time.time() - start, None
        except _TE:
            pool.shutdown(wait=False)
            return time.time() - start, "执行超时(%ds)" % item_timeout
        except Exception as e:
            pool.shutdown(wait=False)
            return time.time() - start, str(e)
    try:
        items[fid][0].run()
        return time.time() - start, None
    except Exception as e:
        return time.time() - start, str(e)


def _run_one(items, fid, result, progress_callback, progress=None, item_timeout=0,
             backup_path=None, force_backup=False):
    """串行执行单个加固项并收集结果。"""
    elapsed, error = _timed_run(items, fid, item_timeout, backup_path, force_backup)
    if error is None:
        result.done.append((fid, elapsed))
        if progress is not None:
            progress.items_status[fid] = {"status": "done", "elapsed": elapsed}
            progress.completed += 1
        if progress_callback:
            progress_callback(fid, True, elapsed, None)
    else:
        result.failed.append((fid, error, elapsed))
        if progress is not None:
            progress.items_status[fid] = {"status": "failed", "elapsed": elapsed, "error": error}
            progress.completed += 1
        if progress_callback:
            progress_callback(fid, False, elapsed, error)
