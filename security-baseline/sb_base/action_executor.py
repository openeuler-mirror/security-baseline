"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 声明式操作原语执行器: 把模板中的 actions 翻译成真实的系统修改。
#
# 每个原语一个 _do_<type> 函数, 签名统一为 (item_path, entry) -> changed(bool)
# changed=True 表示实际修改了系统, False 表示幂等跳过。
# 所有原语必须幂等: 重复执行不产生重复配置(与全局 append_line 幂等一致)。
from base_function import (
    grep_find,
    sed_replace,
    append_line,
    remove_line,
    comment_out_line,
    replace_line,
)
from do_shell import run_shell
import os


class ActionError(Exception):
    """操作原语执行错误。"""

    pass


def _do_set_line(item_path, entry):
    """set_line: 有匹配行替换, 无匹配行追加(幂等)。"""
    pattern = entry["pattern"]
    line = entry["line"]
    skip_commented = entry.get("skip_commented", False)
    changed = 0
    flags = grep_find(pattern, item_path)
    if flags:
        for flag in flags:
            if skip_commented and flag.startswith("#"):
                continue
            if flag != line:
                sed_replace(flag, line, item_path)
                changed += 1
    else:
        if append_line(line, item_path):
            changed = 1
    return changed > 0


def _do_remove_lines(item_path, entry):
    """remove_lines: 删除匹配各 pattern 的行(幂等, 已删则无动作)。"""
    patterns = entry["patterns"]
    if isinstance(patterns, str):
        patterns = [patterns]
    changed = False
    for p in patterns:
        if grep_find(p, item_path):
            remove_line(p, item_path)
            changed = True
    return changed


def _do_append_line(item_path, entry):
    """append_line: 追加整行(append_line 幂等去重)。"""
    return append_line(entry["line"], item_path)


def _do_remove_keyword_lines(item_path, entry):
    """remove_keyword_lines: 删除包含关键字的行。

    危险操作(可能误删), 模板必须显式 confirm=true 才执行。
    """
    if entry.get("confirm") is not True:
        raise ActionError(
            "remove_keyword_lines 需要 confirm: true 显式确认(危险操作)")
    keyword = entry["keyword"]
    if grep_find(keyword, item_path):
        remove_line(keyword, item_path)
        return True
    return False


def _do_shell(item_path, entry):
    """shell: 执行 shell 命令。

    有状态命令应配 idempotent_check: 检查命令退出码为 0 时跳过执行。
    """
    check = entry.get("idempotent_check")
    if check:
        result = run_shell(check + " >/dev/null 2>&1; echo $?", False)
        if result and result[0] == "0":
            return False  # 已满足, 幂等跳过
    run_shell(entry["command"], False)
    return True


def _do_chmod(item_path, entry):
    """chmod: 设置文件权限(幂等, 已是目标权限则跳过)。"""
    import stat
    mode_str = str(entry["mode"])
    # 八进制格式校验(防模板写 999/abc 时抛未包装的 ValueError,
    # 统一为 ActionError 让上层错误分类一致)
    try:
        target = int(mode_str, 8)
    except (ValueError, TypeError):
        raise ActionError("chmod: 非法八进制权限值: %r(应为 0~7777 的八进制)" % mode_str)
    if target < 0 or target > 0o7777:
        raise ActionError("chmod: 权限值越界: %r(应为 0~7777 的八进制)" % mode_str)
    current = stat.S_IMODE(os.stat(item_path).st_mode)
    if current == target:
        return False
    run_shell("chmod %s %s" % (mode_str, item_path), False)
    return True


def _do_chown(item_path, entry):
    """chown: 设置文件属主(幂等)。"""
    import pwd
    import grp
    owner = str(entry["owner"])
    if ":" in owner:
        user_s, group_s = owner.split(":", 1)
    else:
        user_s, group_s = owner, owner
    st = os.stat(item_path)
    try:
        target_uid = pwd.getpwnam(user_s).pw_uid if user_s else -1
    except KeyError:
        raise ActionError("chown: 用户 '%s' 不存在" % user_s)
    try:
        target_gid = grp.getgrnam(group_s).gr_gid if group_s else -1
    except KeyError:
        raise ActionError("chown: 用户组 '%s' 不存在" % group_s)
    if st.st_uid == target_uid and st.st_gid == target_gid:
        return False
    run_shell("chown %s %s" % (owner, item_path), False)
    return True


def _do_comment_out(item_path, entry):
    """comment_out: 注释掉匹配行(幂等, 已注释则跳过)。"""
    pattern = entry["pattern"]
    changed = False
    for flag in grep_find(pattern, item_path):
        if not flag.startswith("#"):
            comment_out_line(flag, item_path)
            changed = True
    return changed


def _do_replace_line(item_path, entry):
    """replace_line: 把包含 keyword 的行替换为指定内容(幂等)。"""
    keyword = entry["keyword"]
    line = entry["line"]
    flags = grep_find(keyword, item_path)
    changed = False
    for flag in flags:
        if flag != line:
            replace_line(item_path, keyword, line)
            changed = True
            break
    return changed


# 原语类型 -> 执行函数映射(与 template_schema.ACTION_TYPES 对齐)
EXECUTORS = {
    "set_line": _do_set_line,
    "remove_lines": _do_remove_lines,
    "append_line": _do_append_line,
    "remove_keyword_lines": _do_remove_keyword_lines,
    "shell": _do_shell,
    "chmod": _do_chmod,
    "chown": _do_chown,
    "comment_out": _do_comment_out,
    "replace_line": _do_replace_line,
}


def execute_actions(item_path, actions):
    """按序执行一组操作原语。

    返回 (changed_count, errors):
      changed_count  实际修改了系统的原语数
      errors         执行失败的原语错误列表(不中断后续原语)
    """
    changed = 0
    errors = []
    for i, entry in enumerate(actions):
        t = entry.get("type")
        fn = EXECUTORS.get(t)
        if fn is None:
            errors.append("actions[%d]: 未知类型 '%s'" % (i, t))
            continue
        try:
            if fn(item_path, entry):
                changed += 1
        except ActionError as e:
            errors.append("actions[%d]: %s" % (i, e))
        except Exception as e:
            errors.append("actions[%d]: %s: %s" % (i, type(e).__name__, e))
    return changed, errors
