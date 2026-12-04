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
                 progress_callback=None):
    """并行执行加固。

    参数:
      items              catch_items() 返回的加固项字典
      to_fix             要执行的加固项 ID 列表
      max_workers        层内并行线程数(默认 4)
      dangerous_ids      危险项 ID 集合(强制串行且放最后), 默认 {22, 23}
      progress_callback  每项完成后的回调(id, success, elapsed, error)

    返回:
      ParallelFixResult: 执行结果(成功/失败/耗时)
    """
    if dangerous_ids is None:
        dangerous_ids = {22, 23}
    result = ParallelFixResult()

    # 分离危险项: 强制串行且放最后
    safe_fix = [fid for fid in to_fix if fid not in dangerous_ids]
    danger_fix = [fid for fid in to_fix if fid in dangerous_ids]

    # 按依赖分层
    deps = item_deps.get_deps(items)
    layers = _topo_layers(safe_fix, deps)

    # 逐层执行: 层内并行, 层间串行
    for layer_idx, layer in enumerate(layers):
        if not layer:
            continue
        if len(layer) == 1:
            # 单项直接串行(不开线程池, 减少开销)
            fid = layer[0]
            _run_one(items, fid, result, progress_callback)
        else:
            # 层内并行
            with ThreadPoolExecutor(max_workers=min(max_workers, len(layer))) as pool:
                futures = {
                    pool.submit(_timed_run, items, fid): fid
                    for fid in layer
                }
                for future in as_completed(futures):
                    fid = futures[future]
                    try:
                        elapsed, error = future.result()
                        if error is None:
                            result.done.append((fid, elapsed))
                            if progress_callback:
                                progress_callback(fid, True, elapsed, None)
                        else:
                            result.failed.append((fid, error, elapsed))
                            if progress_callback:
                                progress_callback(fid, False, elapsed, error)
                    except Exception as e:
                        result.failed.append((fid, str(e), 0))
                        if progress_callback:
                            progress_callback(fid, False, 0, str(e))

    # 危险项最后串行执行(即使并行模式开启)
    for fid in danger_fix:
        result.skipped.append(fid)
        _run_one(items, fid, result, progress_callback)

    return result


def _timed_run(items, fid):
    """执行单个加固项并计时, 返回 (elapsed, error)。"""
    start = time.time()
    try:
        items[fid][0].run()
        return time.time() - start, None
    except Exception as e:
        return time.time() - start, str(e)


def _run_one(items, fid, result, progress_callback):
    """串行执行单个加固项并收集结果。"""
    elapsed, error = _timed_run(items, fid)
    if error is None:
        result.done.append((fid, elapsed))
        if progress_callback:
            progress_callback(fid, True, elapsed, None)
    else:
        result.failed.append((fid, error, elapsed))
        if progress_callback:
            progress_callback(fid, False, elapsed, error)
