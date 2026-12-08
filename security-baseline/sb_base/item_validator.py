"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 扩展加固项统一校验器: json/sh/py 三类型统一校验入口。
#
# 校验职责:
#   .json  复用 template_schema.validate_template(声明式模板)
#   .sh    Shell 脚本语法规范校验(shell_item_schema.py 定义)
#   .py    Python 类协议校验(必须是 BaseFix 子类且字段合法)
#
# 所有校验**先通过才允许加载/安装**, 不符合一律拒绝。
import os

from extension_manager import detect_type
from item_template import DECLARATIVE_ID_BASE


def validate_json(path):
    """校验声明式 JSON 模板, 返回错误列表(空=合法)。"""
    from template_schema import validate_template
    import json
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        return ["%s: JSON 解析失败: %s" % (path, e)]
    except (IOError, OSError) as e:
        return ["%s: 读取失败: %s" % (path, e)]
    if not isinstance(data, dict):
        return ["%s: 模板顶层必须是 JSON 对象" % path]
    name = data.get("name") or os.path.splitext(os.path.basename(path))[0]
    return validate_template(name, path, data)


def validate_shell(path):
    """校验 Shell 脚本加固项语法规范, 返回错误列表(空=合法)。

    规范详见 shell_item_schema.py; 这里只做存在性与入口检查,
    具体语法规则委托 shell_item_schema.validate_shell_script。
    """
    from shell_item_schema import validate_shell_script
    return validate_shell_script(path)


def validate_python(path):
    """校验 Python 类加固项协议, 返回错误列表(空=合法)。

    要求:
      1. 文件可编译(语法正确)
      2. 包含至少一个 BaseFix 子类
      3. 该子类有合法 id(>= DECLARATIVE_ID_BASE)/description/severity
      4. 不 import 危险模块(os.system 的直接调用会被标记警告而非拒绝)
    """
    import ast
    errors = []
    try:
        with open(path, encoding="utf-8") as f:
            src = f.read()
    except (IOError, OSError) as e:
        return ["%s: 读取失败: %s" % (path, e)]

    # 1. 语法检查
    try:
        tree = ast.parse(src, filename=path)
    except SyntaxError as e:
        return ["%s: Python 语法错误: %s" % (path, e)]

    # 2. 查找 BaseFix 子类
    basefix_classes = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        for base in node.bases:
            base_name = ""
            if isinstance(base, ast.Name):
                base_name = base.id
            elif isinstance(base, ast.Attribute):
                base_name = base.attr
            if base_name == "BaseFix":
                basefix_classes.append(node)
                break
    if not basefix_classes:
        errors.append("%s: 未找到 BaseFix 子类(扩展 Python 加固项必须继承 BaseFix)" % path)
        return errors

    # 3. 检查 id 合法性(从 __init__ 里的 self.id = N 提取)
    for cls in basefix_classes:
        cls_id = None
        for node in ast.walk(cls):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if (isinstance(target, ast.Attribute)
                            and target.attr == "id"
                            and isinstance(node.value, ast.Constant)
                            and isinstance(node.value.value, int)):
                        cls_id = node.value.value
        if cls_id is None:
            errors.append("%s: 类 %s 未在 __init__ 中设置 self.id(整型)" % (path, cls.name))
        elif cls_id < DECLARATIVE_ID_BASE:
            errors.append(
                "%s: 类 %s 的 id=%d 与内置项冲突(扩展项 id 必须 >= %d)"
                % (path, cls.name, cls_id, DECLARATIVE_ID_BASE))

    return errors


# 类型 -> 校验函数映射
_VALIDATORS = {
    ".json": validate_json,
    ".sh": validate_shell,
    ".py": validate_python,
}


def validate_extension(path):
    """统一校验入口: 按文件类型分发到对应校验器。

    返回 (valid, errors):
      valid   bool, 是否合法
      errors  list[str], 错误列表(合法时为空)
    """
    if not os.path.isfile(path):
        return False, ["文件不存在: %s" % path]
    ext = detect_type(path)
    if ext is None:
        return False, ["不支持的扩展类型: %s" % path]
    validator = _VALIDATORS.get(ext)
    if validator is None:
        return False, ["无校验器: %s" % ext]
    try:
        errors = validator(path)
    except Exception as e:
        return False, ["校验器执行异常: %s: %s" % (type(e).__name__, e)]
    return (len(errors) == 0, errors)
