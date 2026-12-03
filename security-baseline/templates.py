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
