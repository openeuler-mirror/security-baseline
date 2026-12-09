"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 加固模板: 预定义一组加固项 ID + 说明, 支持 --template <name> 调用
import json
import os
#
# 模板设计原则:
#   - minimal: 只动低风险项, 不重启任何服务, 适合生产环境首次摸底
#   - standard: 账户/密码/日志基线, 不含 SSH/网络类高危项(默认推荐)
#   - strict: 在 standard 基础上加网络与服务收紧(含禁ping/删banner),
#     但仍排除 22/23 两个 SSH 接入高危项(由护栏保护)
#
# 危险项(22 禁root SSH / 23 改SSH端口)不进入任何模板,
# 需要时只能 --opt 22 --allow-dangerous 显式单独执行。

TEMPLATES = {
    "minimal": {
        "description": "最小加固: 低风险项, 不重启服务, 适合生产首次摸底",
        "items": [1, 3, 8, 9, 24, 28],
    },
    "standard": {
        "description": "标准加固: 账户/密码/日志基线, 不含SSH/网络高危项(推荐)",
        "items": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 21, 24, 26, 28],
    },
    "strict": {
        "description": "严格加固: standard + 网络/服务收紧(禁ping/删banner), 仍排除SSH接入高危项",
        "items": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 21, 24, 25, 26, 27, 28],
    },
}

# 危险项永远不进模板, 双保险(护栏仍会拦截)
DANGEROUS_IDS = {22, 23}

# 自定义模板文件位置(按优先级从高到低)
CUSTOM_TEMPLATE_PATHS = [
    "/etc/security-baseline/templates.json",
    os.path.expanduser("~/.security-baseline/templates.json"),
]


def _load_custom_templates():
    """加载自定义模板文件, 与内置模板合并(自定义同名覆盖内置)。

    文件格式(JSON):
      {"模板名": {"description": "说明", "items": [1, 2, 3]}}

    非法文件(非JSON/缺字段)静默跳过, 不影响内置模板可用性。
    """
    custom = {}
    for path in CUSTOM_TEMPLATE_PATHS:
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, IOError, OSError):
            continue
        if not isinstance(data, dict):
            continue
        for name, tpl in data.items():
            if not isinstance(tpl, dict):
                continue
            ids = tpl.get("items")
            if not isinstance(ids, list) or not all(isinstance(i, int) for i in ids):
                continue
            custom[name] = {
                "description": str(tpl.get("description", "自定义模板")),
                "items": ids,
            }
    merged = dict(TEMPLATES)
    merged.update(custom)
    return merged


def save_template(name, items, description="", path=None):
    """把一组加固项 ID 保存为自定义模板。

    参数:
      name        模板名
      items       加固项 ID 列表(自动剔除危险项)
      description 模板说明
      path        自定义模板文件路径, 默认 CUSTOM_TEMPLATE_PATHS[0]

    返回:
      (success, message)
    """
    if path is None:
        path = CUSTOM_TEMPLATE_PATHS[0]
    # 数据卫生(与 groups._sanitize_item_ids 同款): 只保留正整数,
    # 防字符串/None/bool 元素持久化后模板展开时永不匹配 int 键 items
    clean_items = [i for i in items
                   if not isinstance(i, bool) and isinstance(i, int) and i > 0]
    safe_ids = [i for i in clean_items if i not in DANGEROUS_IDS]
    removed = len(items) - len(safe_ids)

    data = {}
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                data = {}
        except (json.JSONDecodeError, IOError, OSError):
            data = {}
    data[name] = {
        "description": description or "自定义模板(由 template-save 保存)",
        "items": safe_ids,
    }
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # 原子写: 自定义模板文件损坏会丢失全部用户模板
    from file_utils import atomic_json_dump
    atomic_json_dump(data, path)
    msg = "模板 '%s' 已保存到 %s (共 %d 项" % (name, path, len(safe_ids))
    if removed:
        msg += ", 剔除危险项 %d 个" % removed
    msg += ")"
    return True, msg


def all_templates():
    """获取合并后的全部模板(内置+自定义)。"""
    return _load_custom_templates()


def get_template(name):
    """获取模板定义; 不存在返回 None。"""
    return _load_custom_templates().get(name)


def template_items(name):
    """获取模板的加固项 ID 列表, 自动剔除危险项(双保险)。"""
    tpl = _load_custom_templates().get(name)
    if tpl is None:
        return None
    return [i for i in tpl["items"] if i not in DANGEROUS_IDS]


def list_templates():
    """列出所有模板, 返回 (name, description, item_count, items) 元组列表。"""
    result = []
    for name, tpl in _load_custom_templates().items():
        ids = template_items(name)
        result.append((name, tpl["description"], len(ids), ids))
    return result


def delete_template(name, path=None):
    """删除自定义模板(0.1.1-12 功能拓展, 高危操作记录审计日志)。

    只删自定义模板(/etc 或 ~/templates.json), 内置模板不可删(代码内置, 删了也还在)。
    返回 (success, message); 模板不存在返回 (False, ...)。
    """
    if name in TEMPLATES:
        return False, "内置模板不可删除: %s(内置模板随代码发布, 只能删自定义模板)" % name
    if path is None:
        path = CUSTOM_TEMPLATE_PATHS[0]
    if not os.path.exists(path):
        return False, "自定义模板文件不存在: %s" % path
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, IOError, OSError) as e:
        return False, "读取模板文件失败: %s" % e
    if not isinstance(data, dict) or name not in data:
        return False, "自定义模板不存在: %s" % name
    del data[name]
    from file_utils import atomic_json_dump
    atomic_json_dump(data, path)
    # 审计日志(高危操作: 模板被删除, 失败不阻断)
    try:
        import audit_log
        audit_log.record("delete_template", 0, "success", detail="删除自定义模板: %s" % name)
    except Exception:
        pass
    return True, "自定义模板 '%s' 已删除" % name
