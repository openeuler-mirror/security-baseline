"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 加固分组体系: 把加固项按用途/场景分组管理。
#
# 设计原则:
#   - default 分组: 现有 22 个内置加固项(1~28), 执行默认指令时
#     只执行默认分组内容(向后兼容)
#   - 内置分组: 按用途预定义(account/network/service/logging/filesystem)
#   - 自定义分组: 用户可在 /etc/security-baseline/groups.json 定义
#
# 与模板(templates.py)的关系:
#   模板是"预定义加固项 ID 集合"(一次性调用),
#   分组是"加固项的归属管理"(一个项只属于一个主分组,
#   执行时按分组筛选, 支持嵌套子分组)。
#
# 分组定义:
#   {
#     "name": "account",
#     "description": "账户与认证安全",
#     "items": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 13, 14],
#     "parent": "default"     # 可选父分组, 执行时包含父分组的项
#   }
import json
import os
from config import CONFIG_DIR

# 默认分组: 现有 22 个内置加固项
DEFAULT_GROUP = "default"

# 内置分组定义: 分组名 -> (描述, 加固项 ID 列表, 父分组)
BUILTIN_GROUPS = {
    "default": {
        "description": "默认加固分组(内置 22 项 + 扩展 81 项, 共 103 项)",
        "items": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
                  21, 22, 23, 24, 25, 26, 27, 28,
                  200, 201, 202, 203, 204, 205,
                  220, 221, 222, 223, 224, 225, 226, 227,
                  240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251,
                  260, 261, 262, 263, 264, 265, 266, 267, 268, 269,
                  280, 281, 282, 283, 284, 285, 286, 287, 288, 289,
                  290, 291, 292, 293, 294, 295, 296, 297, 298, 299,
                  300, 301, 302, 303, 304, 305, 306, 307, 308,
                  320, 321, 322, 323, 324, 325,
                  330, 331, 332, 333,
                  334, 335, 336, 337, 338, 339],
        "parent": None,
    },
    "account": {
        "description": "账户与认证安全(内置 12 项 + 扩展 6 项)",
        "items": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 13, 14,
                  200, 201, 202, 203, 204, 205],
        "parent": "default",
    },
    "network": {
        "description": "网络与协议安全(内置 5 项 + 扩展 8 项)",
        "items": [21, 22, 23, 24, 25,
                  220, 221, 222, 223, 224, 225, 226, 227],
        "parent": "default",
    },
    "service": {
        "description": "服务与进程安全(内置 4 项 + 扩展 12 项)",
        "items": [21, 22, 23, 28,
                  240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251],
        "parent": "default",
    },
    "logging": {
        "description": "日志与审计安全(内置 4 项 + 扩展 10 项)",
        "items": [11, 12, 26, 27,
                  290, 291, 292, 293, 294, 295, 296, 297, 298, 299],
        "parent": "default",
    },
    "filesystem": {
        "description": "文件系统与权限安全(内置 4 项 + 扩展 10 项)",
        "items": [7, 8, 9, 24,
                  260, 261, 262, 263, 264, 265, 266, 267, 268, 269],
        "parent": "default",
    },
    "kernel": {
        "description": "内核与系统安全(扩展 10 项)",
        "items": [280, 281, 282, 283, 284, 285, 286, 287, 288, 289],
        "parent": "default",
    },
    "ssh": {
        "description": "SSH 服务安全(内置 2 项 + 扩展 15 项)",
        "items": [22, 23,
                  240, 241, 242, 243, 244, 245, 246, 247, 248,
                  320, 321, 322, 323, 324, 325],
        "parent": "service",
    },
    "sysctl": {
        "description": "内核参数安全(内置 1 项 + 扩展 18 项)",
        "items": [25,
                  220, 221, 222, 223, 224, 225, 226, 227,
                  280, 281, 282, 283, 284, 285, 286, 287, 288, 289],
        "parent": "network",
    },
    "audit": {
        "description": "日志与审计安全(内置 4 项 + 扩展 10 项)",
        "items": [11, 12, 26, 27,
                  290, 291, 292, 293, 294, 295, 296, 297, 298, 299],
        "parent": "logging",
    },
    "access": {
        "description": "访问控制与权限管理(扩展 9 项)",
        "items": [300, 301, 302, 303, 304, 305, 306, 307, 308],
        "parent": "default",
    },
    # 等保2.0(GB/T 22239-2019)三级分组: 按控制点组织 50 个等保加固项
    "dengbao": {
        "description": "等保2.0三级全部加固项(扩展 89 项, ID 340~428)",
        "items": list(range(340, 360)) + list(range(360, 390)) + list(range(390, 420)) + list(range(420, 429)),
        "parent": "default",
    },
    "dengbao-identity": {
        "description": "等保2.0 身份鉴别(8.1.4.1, 扩展 20 项: 口令策略/登录锁定/SSH加密/会话安全)",
        "items": list(range(340, 360)),
        "parent": "dengbao",
    },
    "dengbao-audit": {
        "description": "等保2.0 安全审计(8.1.4.3, 扩展 10 项: auditd启用/日志轮转/各类审计事件)",
        "items": [369, 370, 371, 372, 373, 374, 375, 376, 377, 378],
        "parent": "dengbao",
    },
    "dengbao-access": {
        "description": "等保2.0 访问控制(8.1.4.2, 扩展 5 项: hosts.deny/cron/at/敏感权限/粘滞位)",
        "items": [360, 362, 363, 386, 387],
        "parent": "dengbao",
    },
    "dengbao-hardening": {
        "description": "等保2.0 入侵防范(8.1.4.4, 扩展 15 项: 内核加固/外设管控/不安全服务移除)",
        "items": [361, 364, 365, 366, 367, 368, 379, 380, 381, 382, 383, 384, 385, 388, 389],
        "parent": "dengbao",
    },
    "dengbao-integrity": {
        "description": "等保2.0 恶意代码防范/可信验证(8.1.4.5~6, 扩展 8 项: 危险命令/进程记账/AIDE/属主权限)",
        "items": [390, 391, 392, 393, 394, 395, 396, 397],
        "parent": "dengbao",
    },
    "dengbao-backup": {
        "description": "等保2.0 数据备份恢复(8.1.4.8, 扩展 2 项: 备份脚本/定时任务)",
        "items": [398, 399],
        "parent": "dengbao",
    },
    "dengbao-data": {
        "description": "等保2.0 数据完整性与保密性(8.1.4.7, 扩展 9 项: 登录横幅/SSH算法/FTP加密/日志权限/口令哈希/明文排查)",
        "items": [420, 421, 422, 423, 424, 425, 426, 427, 428],
        "parent": "dengbao",
    },
    "dengbao-network": {
        "description": "等保2.0 网络与内核参数加固(8.1.4.4, 扩展 20 项: RA/源路由/ICMP/SYN/RP filter/外设禁用)",
        "items": [400, 401, 402, 403, 404, 405, 406, 407, 408, 409, 410,
                  411, 412, 413, 414, 415, 416, 417, 418, 419],
        "parent": "dengbao",
    },
    # 等保细分: 按防护动作再拆(便于只加固某一类, 如只改口令策略)
    "dengbao-password": {
        "description": "等保2.0 口令策略细分(8.1.4.1, 6 项: 长度/复杂度/周期/历史)",
        "items": [340, 341, 342, 343, 344, 345],
        "parent": "dengbao-identity",
    },
    "dengbao-lock": {
        "description": "等保2.0 登录失败锁定细分(8.1.4.1, 2 项: 失败锁定/root不豁免)",
        "items": [346, 347],
        "parent": "dengbao-identity",
    },
    "dengbao-ssh": {
        "description": "等保2.0 SSH 加密细分(8.1.4.1, 7 项: 协议v2/强算法/MAC/宽限/认证次数/横幅/空口令)",
        "items": [348, 349, 350, 351, 352, 353, 354],
        "parent": "dengbao-identity",
    },
    "dengbao-session": {
        "description": "等保2.0 会话与权限细分(8.1.4.1, 5 项: 超时/umask/sudo/系统账户/su限制)",
        "items": [355, 356, 357, 358, 359],
        "parent": "dengbao-identity",
    },
    # 场景分组: 按部署环境/加固强度组合
    "lean": {
        "description": "精简模式(最初 22 个内置加固项, 原始基线, 影响最小)",
        "items": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
                  21, 22, 23, 24, 25, 26, 27, 28],
        "parent": "default",
    },
    "minimal": {
        "description": "最小加固(仅高危项, 16 项: 快速达标, 影响最小)",
        "items": [1, 3, 22, 200, 203,
                  340, 341, 346, 348, 354, 358, 369, 386, 388, 395, 396],
        "parent": "default",
    },
    "server-basic": {
        "description": "服务器基础加固(38 项: 内置高危 + SSH/账户/日志核心项, 不含物理管控)",
        "items": [1, 2, 3, 4, 5, 6, 7, 10, 11, 12,
                  22, 24, 26,
                  340, 341, 342, 345, 346, 348, 349, 350, 351, 352, 354, 355,
                  369, 370, 374, 386, 395, 396, 404, 408],
        "parent": "default",
    },
    "cloud": {
        "description": "云主机适用(排除物理管控项, 64 项: 去掉 USB/蓝牙/无线/火线/雷电/GRUB/单用户)",
        "items": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
                  21, 24, 25, 26, 27, 28,
                  200, 201, 202, 203, 204, 205,
                  220, 221, 222, 223, 224, 225, 226, 227,
                  280, 281, 282, 283, 284, 285, 286, 287, 288, 289,
                  340, 341, 342, 343, 344, 345, 346, 347, 348, 349, 350, 351,
                  352, 353, 354, 355, 356, 357, 358, 359,
                  369, 370, 371, 372, 373, 374, 375, 376, 377, 378,
                  380, 381, 382, 383, 384, 385, 386, 387,
                  401, 402, 403, 404, 405, 406, 407, 408, 409, 410, 416, 417],
        "parent": "default",
    },
    "physical": {
        "description": "物理机专属管控(13 项: USB/蓝牙/无线/火线/雷电/GRUB/单用户/CtrlAltDel/tmp)",
        "items": [361, 364, 365, 366, 367, 368, 411, 412, 413, 414, 415],
        "parent": "default",
    },
    # 按服务分组: 针对特定服务的加固项集合
    "nginx": {
        "description": "Nginx 服务安全(扩展 1 项)",
        "items": [330],
        "parent": "service",
    },
    "httpd": {
        "description": "Apache/Httpd 服务安全(扩展 3 项)",
        "items": [331, 332, 333],
        "parent": "service",
    },
    "mysql": {
        "description": "MySQL/MariaDB 服务安全(扩展 2 项)",
        "items": [334, 335],
        "parent": "service",
    },
    "redis": {
        "description": "Redis 服务安全(扩展 3 项)",
        "items": [336, 337, 338],
        "parent": "service",
    },
    "postgresql": {
        "description": "PostgreSQL 服务安全(扩展 1 项)",
        "items": [339],
        "parent": "service",
    },
}

# 自定义分组文件位置(按优先级从高到低)
CUSTOM_GROUP_PATHS = [
    os.path.join(CONFIG_DIR, "groups.json"),
    os.path.expanduser("~/.security-baseline/groups.json"),
]


def _load_custom_groups():
    """加载自定义分组文件, 与内置分组合并(自定义同名覆盖内置)。"""
    custom = {}
    for path in CUSTOM_GROUP_PATHS:
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, IOError, OSError):
            continue
        if not isinstance(data, dict):
            continue
        for name, group in data.items():
            if not isinstance(group, dict) or not isinstance(group.get("items"), list):
                continue
            custom[name] = {
                "description": str(group.get("description", "自定义分组")),
                "items": [int(i) for i in group["items"] if isinstance(i, int)],
                "parent": group.get("parent"),
                # 保留 _customized 标记(0.1.1-12 功能拓展): 内置分组被覆盖后该标记为 True,
                # 前端据此显示"内置·已自定义"徽章; 不保留会丢失覆盖状态(本轮单元测试踩坑)
                "_customized": bool(group.get("_customized", False)),
            }
    merged = dict(BUILTIN_GROUPS)
    merged.update(custom)
    return merged


def all_groups():
    """获取合并后的全部分组(内置+自定义)。"""
    return _load_custom_groups()


def get_group(name):
    """获取分组定义; 不存在返回 None。"""
    return _load_custom_groups().get(name)


def group_items(name, include_parent=False):
    """获取分组的加固项 ID 列表。

    参数:
      name           分组名
      include_parent True 时包含父分组的项(递归到顶层);
                     False 时只取本组直接定义的项(默认, 用于执行过滤,
                     避免 ssh->service->default 递归导致按组执行失效)

    返回:
      list[int] 加固项 ID 列表(去重排序); 分组不存在返回 None

    说明:
      parent 字段的语义是"分组归属参考"而非"执行时包含";
      执行过滤(--group)应只取本组直接定义的项, 否则任何带 parent
      的分组都会递归到 default 失去筛选意义。
    """
    groups = _load_custom_groups()
    if name not in groups:
        return None
    items = set(groups[name]["items"])
    if include_parent:
        parent = groups[name].get("parent")
        visited = {name}
        while parent and parent in groups and parent not in visited:
            visited.add(parent)
            items.update(groups[parent]["items"])
            parent = groups[parent].get("parent")
    return sorted(items)


def list_groups():
    """列出所有分组, 返回 (name, description, item_count, items, parent) 元组列表。

    item_count/items 取本组直属项(include_parent=False), 与执行过滤语义一致;
    若用 include_parent=True 递归合并, 所有带 parent 的子组都会显示
    父组+祖父组的项(污染展示, 历史 bug: ssh 子组显示 103 项而非 15 项)。
    """
    result = []
    for name, group in _load_custom_groups().items():
        ids = group_items(name, include_parent=False)
        result.append((name, group["description"], len(ids), ids, group.get("parent"),
                       group.get("_customized", False)))
    return result


def is_default_group(name):
    """判断分组是否是默认分组。"""
    return name == DEFAULT_GROUP


# ============ 分组编辑 CRUD(网页编辑分组) ============

CUSTOM_GROUP_FILE = CUSTOM_GROUP_PATHS[0]  # /etc/security-baseline/groups.json

from base_function import file_lock  # 分组写操作并发安全(读-改-写串行化)


def _load_custom_file():
    """加载自定义分组文件, 不存在返回空 dict。"""
    if not os.path.exists(CUSTOM_GROUP_FILE):
        return {}
    try:
        with open(CUSTOM_GROUP_FILE, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, IOError, OSError):
        return {}


def _save_custom_file(data):
    """保存自定义分组文件(原子写)。"""
    os.makedirs(os.path.dirname(CUSTOM_GROUP_FILE), exist_ok=True)
    tmp = CUSTOM_GROUP_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CUSTOM_GROUP_FILE)


def _sanitize_item_ids(items):
    """清洗加固项 ID 列表: 只保留正整数(去重排序), 其他类型静默丢弃。

    修复数据卫生缺陷: 字符串/None/负数/布尔等元素会原样持久化到
    分组 JSON, 下游 group_items() 返回后与 items 字典(int 键)匹配
    永远不中(加进去却查不到), 且垃圾数据随文件累积无法清理。
    bool 需显式排除(Python 中 bool 是 int 子类, True==1 会误通过)。
    """
    result = set()
    for iid in items or []:
        if isinstance(iid, bool) or not isinstance(iid, int) or iid <= 0:
            continue
        result.add(iid)
    return sorted(result)


def create_group(name, description="", items=None, parent=None):
    """创建自定义分组。

    返回 (success, message); 内置分组名冲突时拒绝。
    """
    if name in BUILTIN_GROUPS:
        return False, "分组名 '%s' 与内置分组冲突, 请换一个名字" % name
    with file_lock(CUSTOM_GROUP_FILE):
        data = _load_custom_file()
        if name in data:
            return False, "分组 '%s' 已存在" % name
        data[name] = {
            "description": description or "自定义分组",
            "items": _sanitize_item_ids(items),
            "parent": parent,
        }
        _save_custom_file(data)
    return True, "分组 '%s' 已创建(共 %d 项)" % (name, len(data[name]["items"]))


def update_group(name, description=None, items=None, parent=None):
    """修改分组(0.1.1-12 功能拓展: 内置分组除 default 外支持编辑覆盖)。

    规则:
      - default 分组永远只读(它是兜底全量集, 改了会破坏"默认全部加固"语义);
      - 其余内置分组(account/network/ssh 等)支持编辑: 修改写入自定义文件
        覆盖内置定义(_load_custom_groups 天然支持同名覆盖), 等效于
        "自定义该内置分组的成员";
      - 自定义分组直接改(原逻辑)。
    内置分组被覆盖后: 前端/详情接口标记为"已自定义"(区分原生内置与覆盖版)。
    """
    if name == "default":
        return False, "default 分组是兜底全量集, 只读不可修改(其余内置分组可编辑覆盖)"
    is_builtin = name in BUILTIN_GROUPS
    with file_lock(CUSTOM_GROUP_FILE):
        data = _load_custom_file()
        if name not in data and not is_builtin:
            return False, "分组 '%s' 不存在, 用 create_group 创建" % name
        # 内置分组编辑: 以内置定义为基线写入自定义文件(覆盖), 保留未修改字段
        if is_builtin and name not in data:
            builtin = BUILTIN_GROUPS[name]
            data[name] = {
                "description": builtin.get("description", ""),
                "items": list(builtin.get("items", [])),
                "parent": builtin.get("parent"),
                "_customized": True,  # 标记: 该内置分组已被自定义覆盖
            }
        if description is not None:
            data[name]["description"] = description
        if items is not None:
            data[name]["items"] = _sanitize_item_ids(items)
        if parent is not None:
            data[name]["parent"] = parent
        # 内置分组被编辑后始终带覆盖标记(即使只改描述)
        if is_builtin:
            data[name]["_customized"] = True
        _save_custom_file(data)
    if is_builtin:
        return True, "内置分组 '%s' 已自定义覆盖(成员/描述已修改, 覆盖内置定义)" % name
    return True, "分组 '%s' 已更新" % name


def delete_group(name):
    """删除自定义分组(只删自定义分组, 内置分组只读)。"""
    if name in BUILTIN_GROUPS:
        return False, "内置分组 '%s' 只读, 不能删除" % name
    with file_lock(CUSTOM_GROUP_FILE):
        data = _load_custom_file()
        if name not in data:
            return False, "分组 '%s' 不存在" % name
        del data[name]
        _save_custom_file(data)
    return True, "分组 '%s' 已删除" % name


def add_items_to_group(name, item_ids):
    """向分组添加加固项(去重)。"""
    if name in BUILTIN_GROUPS:
        return False, "内置分组 '%s' 只读, 不能修改" % name
    with file_lock(CUSTOM_GROUP_FILE):
        data = _load_custom_file()
        if name not in data:
            return False, "分组 '%s' 不存在" % name
        # 先清洗存量(防历史脏数据)与新增(同 _sanitize_item_ids 口径)
        existing = set(_sanitize_item_ids(data[name]["items"]))
        added = 0
        for iid in _sanitize_item_ids(item_ids):
            if iid not in existing:
                existing.add(iid)
                added += 1
        data[name]["items"] = sorted(existing)
        _save_custom_file(data)
    return True, "已向分组 '%s' 添加 %d 个加固项" % (name, added)


def remove_items_from_group(name, item_ids):
    """从分组移除加固项。"""
    if name in BUILTIN_GROUPS:
        return False, "内置分组 '%s' 只读, 不能修改" % name
    with file_lock(CUSTOM_GROUP_FILE):
        data = _load_custom_file()
        if name not in data:
            return False, "分组 '%s' 不存在" % name
        existing = set(data[name]["items"])
        removed = 0
        for iid in item_ids:
            if iid in existing:
                data[name]["items"].remove(iid)
                removed += 1
        _save_custom_file(data)
    return True, "已从分组 '%s' 移除 %d 个加固项" % (name, removed)
