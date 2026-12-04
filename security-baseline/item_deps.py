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


def infer_deps_from_path(items):
    """按配置文件路径自动推断依赖关系。

    同一配置文件被多个加固项操作时, 它们之间有隐式依赖(顺序影响结果):
    后执行的项会覆盖先执行的项对同一行的修改。按 path 分组后,
    同组内按 ID 排序, 后项依赖前项(保证执行顺序确定)。

    返回 {item_id: [依赖的 item_id 列表]}。
    """
    from collections import defaultdict
    path_groups = defaultdict(list)
    for fid, (item, _name) in items.items():
        path = getattr(item, "path", "")
        if path and isinstance(path, str) and path.startswith("/"):
            path_groups[path].append(fid)
    deps = {}
    for path, fids in path_groups.items():
        if len(fids) < 2:
            continue
        fids = sorted(fids)
        # 同组内后项依赖前项(保证执行顺序)
        for i in range(1, len(fids)):
            deps.setdefault(fids[i], []).append(fids[i - 1])
    return deps


def infer_deps_from_service(items):
    """按服务依赖自动推断: 改服务配置的项依赖启用/重启服务的项。

    服务依赖规则:
      - 改 sshd_config 的项(22/23/240~248/320~325) 依赖 启用 sshd 的项(21)
      - 改 rsyslog.conf 的项(11/12) 依赖 启用 rsyslog 的项(无显式项, 跳过)
      - 禁用服务的项(249~251) 不依赖其他项

    返回 {item_id: [依赖的 item_id 列表]}。
    """
    deps = {}
    # SSH 配置项依赖启用 SSH 的项(21 关闭 telnet 安装 openssh)
    ssh_items = [22, 23, 240, 241, 242, 243, 244, 245, 246, 247, 248, 320, 321, 322, 323, 324, 325]
    for fid in ssh_items:
        if fid in items and 21 in items:
            deps.setdefault(fid, []).append(21)
    return deps


def get_all_deps(items):
    """获取全部依赖关系(硬编码 + 路径推断 + 服务推断, 合并去重)。"""
    deps = {}
    # 1. 硬编码依赖(BUILTIN_DEPS + 声明式 depends)
    for fid, dep_list in get_deps(items).items():
        deps.setdefault(fid, []).extend(dep_list)
    # 2. 路径推断依赖(同文件操作的顺序)
    for fid, dep_list in infer_deps_from_path(items).items():
        deps.setdefault(fid, []).extend(dep_list)
    # 3. 服务推断依赖(改配置依赖启用服务)
    for fid, dep_list in infer_deps_from_service(items).items():
        deps.setdefault(fid, []).extend(dep_list)
    # 去重并过滤不存在的项
    result = {}
    for fid, dep_list in deps.items():
        existing = sorted(set(d for d in dep_list if d in items))
        if existing:
            result[fid] = existing
    return result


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
