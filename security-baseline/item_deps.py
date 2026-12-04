"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 加固项依赖声明: 定义项间依赖关系, 执行时按拓扑序排序,
# 避免"先改了依赖项导致被依赖项失效"的顺序问题。
#
# 依赖定义: {item_id: [依赖的 item_id 列表]}
# 含义: item_id 的执行依赖列表中的项先执行。
#
# 当前内置依赖(基于加固逻辑分析):
#   13(安全账户) 依赖 22(禁root SSH) 之前完成 — 先有备用账户才能禁 root
#     注意: 22 是危险项被护栏拦截, 此依赖主要起提示作用
#   14(su权限) 依赖 13(安全账户) — su 限制后靠安全账户提权
#   12(远程日志) 依赖 11(本地日志) — 先有本地日志再考虑远程
#   23(改SSH端口) 依赖 22(禁root SSH) 的逻辑独立, 无强依赖
#
# 声明式项可在模板中通过 "depends": [id列表] 声明依赖。
BUILTIN_DEPS = {
    14: [13],   # su权限 依赖 安全账户
    12: [11],   # 远程日志 依赖 本地日志
}


def get_deps(items):
    """收集所有加固项的依赖关系。

    内置项从 BUILTIN_DEPS 读取, 声明式项从模板的 depends 字段读取。
    返回 {item_id: [依赖的 item_id 列表]}(只含实际存在的项)。
    """
    deps = {}
    for fid, dep_list in BUILTIN_DEPS.items():
        existing = [d for d in dep_list if d in items]
        if existing:
            deps[fid] = existing
    # 声明式项的 depends 字段
    for fid, (item, _name) in items.items():
        decl_deps = getattr(item, "_depends", None)
        if decl_deps:
            existing = [d for d in decl_deps if d in items]
            if existing:
                deps.setdefault(fid, []).extend(existing)
    return deps


def topo_sort(item_ids, deps):
    """按依赖关系对加固项 ID 列表做拓扑排序。

    返回 (sorted_ids, cycles):
      sorted_ids  拓扑排序后的 ID 列表(依赖项在前)
      cycles      存在循环依赖的项 ID 列表(无法排序, 按原顺序追加)
    """
    item_ids = list(item_ids)
    # Kahn 算法
    in_degree = {i: 0 for i in item_ids}
    # 只统计在 item_ids 范围内的依赖
    graph = {i: [] for i in item_ids}
    for fid in item_ids:
        for dep in deps.get(fid, []):
            if dep in item_ids:
                graph[dep].append(fid)
                in_degree[fid] += 1
    # 入度为 0 的项先执行
    queue = sorted([i for i in item_ids if in_degree[i] == 0])
    result = []
    while queue:
        node = queue.pop(0)
        result.append(node)
        for neighbor in graph[node]:
            in_degree[neighbor] -= 1
            if in_degree[neighbor] == 0:
                queue.append(neighbor)
        queue.sort()  # 保持同层按 id 排序, 结果确定
    # 剩余的是循环依赖项
    remaining = [i for i in item_ids if i not in result]
    return result, remaining


def validate_order(item_ids, deps):
    """校验给定执行顺序是否满足依赖关系。

    返回 (valid, violations):
      valid      bool, 顺序是否合法
      violations list[str], 违反依赖的描述(item X 依赖 Y 但 Y 在其后执行)
    """
    violations = []
    position = {iid: idx for idx, iid in enumerate(item_ids)}
    for fid in item_ids:
        for dep in deps.get(fid, []):
            if dep not in position:
                continue
            if position[dep] > position[fid]:
                violations.append(
                    "编号 %d 依赖 %d, 但 %d 排在其后执行" % (fid, dep, dep))
    return (len(violations) == 0, violations)
