"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 声明式模板 schema 校验: 模板合法性把关, 在加载后/实例化前执行
from item_template import DECLARATIVE_ID_BASE

# 合法 severity 取值
SEVERITIES = ("high", "medium", "low")

# 操作原语(action)类型表: 类型 -> (必填参数, 可选参数)
ACTION_TYPES = {
    # 行配置类: 有匹配行替换, 无匹配行追加(幂等)
    "set_line": (["pattern", "line"], ["skip_commented"]),
    # 删除匹配行(幂等)
    "remove_lines": (["patterns"], []),
    # 追加整行(append_line 幂等去重)
    "append_line": (["line"], []),
    # 删除包含关键字的行(危险操作, 需显式确认)
    "remove_keyword_lines": (["keyword"], ["confirm"]),
    # 执行 shell 命令(有状态命令应配 check 保证幂等)
    "shell": (["command"], ["idempotent_check"]),
    # 文件权限/属主设置
    "chmod": (["mode"], []),
    "chown": (["owner"], []),
    # 注释掉匹配行
    "comment_out": (["pattern"], []),
    # 替换行内容(精准 sed)
    "replace_line": (["keyword", "line"], []),
}

# 检测表达式(check)类型表: 类型 -> (必填参数, 可选参数)
CHECK_TYPES = {
    # 存在匹配行(可要求非注释)
    "line_exists": (["pattern"], ["active_only"]),
    # 不存在匹配行
    "line_absent": (["pattern"], []),
    # 行内容包含子串
    "line_contains": (["pattern", "text"], []),
    # 文件权限等于
    "mode_equals": (["mode"], []),
    # shell 命令退出码为 0
    "shell_ok": (["command"], []),
    # 文件存在/不存在
    "file_exists": ([], ["negate"]),
}


def _err(path, msg):
    return "%s: %s" % (path, msg)


def validate_template(name, path, data):
    """校验单个模板, 返回错误列表(空列表表示合法)。

    校验规则:
      必填字段: name/id/description/severity/path/actions/checks
      id 必须 >= DECLARATIVE_ID_BASE(与内置项隔离)
      severity 必须 high/medium/low
      actions/checks/recover 必须是 list, 元素是含 type 字段的 dict
      每个 action/check 的 type 必须在类型表内, 必填参数齐全
    """
    errors = []

    # 必填字段
    for field in ("id", "description", "severity", "path", "actions", "checks"):
        if field not in data:
            errors.append(_err(path, "缺少必填字段 '%s'" % field))
    if errors:
        return errors  # 缺字段太多时不再深入校验

    # id 类型与范围
    if not isinstance(data["id"], int) or isinstance(data["id"], bool):
        errors.append(_err(path, "id 必须是整数"))
    elif data["id"] < DECLARATIVE_ID_BASE:
        errors.append(_err(
            path,
            "id 必须 >= %d(声明式项与内置项隔离, 内置项占 1~%d)"
            % (DECLARATIVE_ID_BASE, DECLARATIVE_ID_BASE - 1),
        ))

    # severity 取值
    if data["severity"] not in SEVERITIES:
        errors.append(_err(
            path, "severity 必须是 %s 之一" % "/".join(SEVERITIES)))

    # path 类型
    if not isinstance(data["path"], str) or not data["path"].startswith("/"):
        errors.append(_err(path, "path 必须是绝对路径字符串"))

    # actions/checks/recover 结构
    for section, type_table in (("actions", ACTION_TYPES), ("checks", CHECK_TYPES)):
        value = data.get(section)
        if not isinstance(value, list):
            errors.append(_err(path, "%s 必须是数组" % section))
            continue
        if section == "checks" and not value:
            errors.append(_err(path, "checks 不能为空(至少一个检测表达式)"))
        for i, entry in enumerate(value):
            errors.extend(_validate_entry(path, section, i, entry, type_table))

    # recover 可选, 若有必须是 list
    if "recover" in data:
        if not isinstance(data["recover"], list):
            errors.append(_err(path, "recover 必须是数组"))
        else:
            for i, entry in enumerate(data["recover"]):
                errors.extend(
                    _validate_entry(path, "recover", i, entry, ACTION_TYPES))

    return errors


def _validate_entry(path, section, index, entry, type_table):
    """校验单个 action/check 原语条目。"""
    errors = []
    label = "%s[%d]" % (section, index)
    if not isinstance(entry, dict):
        return [_err(path, "%s 必须是对象" % label)]
    t = entry.get("type")
    if t is None:
        return [_err(path, "%s 缺少 type 字段" % label)]
    if t not in type_table:
        return [_err(path, "%s 未知类型 '%s'(支持: %s)" % (
            label, t, ",".join(sorted(type_table))))]
    required, _optional = type_table[t]
    for param in required:
        if param not in entry:
            errors.append(_err(path, "%s 类型 '%s' 缺少必填参数 '%s'" % (label, t, param)))
    return errors


def validate_all(templates):
    """批量校验模板列表, 返回 (valid, all_errors)。

    valid       list[dict], 通过校验的模板
    all_errors  list[str], 所有模板的校验错误汇总
    """
    valid = []
    all_errors = []
    seen_ids = {}
    for tpl in templates:
        errors = validate_template(tpl["name"], tpl["path"], tpl["data"])
        if errors:
            all_errors.extend(errors)
            continue
        # 跨模板 id 冲突检查
        item_id = tpl["data"]["id"]
        if item_id in seen_ids:
            all_errors.append(_err(
                tpl["path"],
                "id %d 与模板 %s 冲突" % (item_id, seen_ids[item_id]),
            ))
            continue
        seen_ids[item_id] = tpl["path"]
        valid.append(tpl)
    return valid, all_errors
