"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 声明式加固项模板引擎: 用 JSON 模板定义新加固项, 无需编写 Python 代码。
#
# 一个模板文件描述一个加固项:
#   - 元数据: id/description/severity/suggestion
#   - 目标:   操作哪个文件(path)
#   - 操作:   一组声明式操作原语(actions), fix 时按序执行
#   - 检测:   一组声明式检测表达式(checks), 全部满足才算"已加固"
#   - 恢复:   可选的恢复操作原语(recover), recovery 时执行;
#             缺省时回退到快照/备份还原
#
# 模板放置位置(按优先级从高到低):
#   /etc/security-baseline/items.d/*.json
#   ~/.security-baseline/items.d/*.json
#
# 详细语法定义见 doc/declarative-template.md
import json
import os

TEMPLATE_DIRS = [
    "/etc/security-baseline/items.d",
    os.path.expanduser("~/.security-baseline/items.d"),
]

# 声明式加固项 ID 从 100 起, 与内置项(1~28)隔离, 避免冲突
DECLARATIVE_ID_BASE = 100


class TemplateError(Exception):
    """模板加载/校验错误。"""

    pass


def _load_one(path):
    """加载单个模板文件, 返回原始 dict; 失败抛 TemplateError。"""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        raise TemplateError("%s: JSON 解析失败: %s" % (path, e))
    except (IOError, OSError) as e:
        raise TemplateError("%s: 读取失败: %s" % (path, e))
    if not isinstance(data, dict):
        raise TemplateError("%s: 模板顶层必须是 JSON 对象" % path)
    return data


def load_templates(paths=None):
    """加载所有模板目录下的模板文件。

    参数:
      paths  指定模板文件路径列表; None 时扫描 TEMPLATE_DIRS

    返回:
      (templates, errors):
        templates  list[dict], 每个元素 {name, path, data}
        errors     list[str], 加载失败的错误描述(不中断整体加载)
    """
    files = []
    if paths is not None:
        files = list(paths)
    else:
        for d in TEMPLATE_DIRS:
            if not os.path.isdir(d):
                continue
            for name in sorted(os.listdir(d)):
                if name.endswith(".json"):
                    files.append(os.path.join(d, name))

    templates = []
    errors = []
    seen_names = {}
    for path in files:
        try:
            data = _load_one(path)
        except TemplateError as e:
            errors.append(str(e))
            continue
        name = data.get("name") or os.path.splitext(os.path.basename(path))[0]
        if name in seen_names:
            errors.append(
                "%s: 模板名 '%s' 与 %s 重复, 后者被忽略"
                % (path, name, seen_names[name])
            )
            continue
        seen_names[name] = path
        templates.append({"name": name, "path": path, "data": data})
    return templates, errors
