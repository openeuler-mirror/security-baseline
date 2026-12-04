"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# Shell 脚本加固项执行器: source 脚本并调用 sb_check/sb_fix/sb_recover。
#
# 执行模型:
#   每个函数调用都是独立的 bash 子进程:
#     bash -c 'source <script> && <function>'
#   函数返回值映射:
#     sb_check:  退出码 0=True(满足) 1=False(不满足) 其他=False
#     sb_fix:    退出码 0=成功 非0=失败(抛 ShellItemError)
#     sb_recover: 同 sb_fix
#     sb_current_config: 退出码忽略, 取 stdout 作为当前配置
#
# 安全约束:
#   - 脚本必须先通过 shell_item_schema.validate_shell_script 校验
#   - 每个调用有超时(默认 60s), 防止脚本卡死
#   - 环境变量最小化(只传 PATH/HOME/LANG), 不继承全部环境
import os
import subprocess

from shell_item_schema import parse_metadata

DEFAULT_TIMEOUT = 60


class ShellItemError(Exception):
    """Shell 加固项执行错误。"""

    pass


def _invoke(script_path, function, timeout=DEFAULT_TIMEOUT, extra_env=None):
    """调用脚本中的一个函数, 返回 (exit_code, stdout, stderr)。"""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin"),
        "HOME": os.environ.get("HOME", "/root"),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
    }
    if extra_env:
        env.update(extra_env)
    command = 'source "%s" && %s' % (script_path, function)
    try:
        proc = subprocess.run(
            ["bash", "-c", command],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired:
        raise ShellItemError("函数 %s 执行超时(%ds)" % (function, timeout))
    except OSError as e:
        raise ShellItemError("函数 %s 执行失败: %s" % (function, e))
    return proc.returncode, proc.stdout, proc.stderr


def invoke_check(script_path, timeout=DEFAULT_TIMEOUT):
    """调用 sb_check(), 返回 True=满足 / False=不满足。"""
    code, _out, _err = _invoke(script_path, "sb_check", timeout)
    return code == 0


def invoke_fix(script_path, timeout=DEFAULT_TIMEOUT):
    """调用 sb_fix(), 返回 (success, output)。失败抛 ShellItemError。"""
    code, out, err = _invoke(script_path, "sb_fix", timeout)
    output = (out + err).strip()
    if code != 0:
        raise ShellItemError("sb_fix 执行失败(退出码 %d): %s" % (code, output[:200]))
    return True, output


def invoke_recover(script_path, timeout=DEFAULT_TIMEOUT):
    """调用 sb_recover()(可选), 不存在时返回 (False, 提示)。"""
    with open(script_path, encoding="utf-8") as f:
        src = f.read()
    if "sb_recover" not in src:
        return False, "脚本未定义 sb_recover, 请用快照/备份还原"
    code, out, err = _invoke(script_path, "sb_recover", timeout)
    output = (out + err).strip()
    if code != 0:
        raise ShellItemError("sb_recover 执行失败(退出码 %d): %s" % (code, output[:200]))
    return True, output


def invoke_current_config(script_path, timeout=DEFAULT_TIMEOUT):
    """调用 sb_current_config()(可选), 返回当前配置字符串。"""
    with open(script_path, encoding="utf-8") as f:
        src = f.read()
    if "sb_current_config" not in src:
        return "-"
    code, out, _err = _invoke(script_path, "sb_current_config", timeout)
    return out.strip() or "-"


def load_shell_item(path):
    """加载 Shell 脚本加固项的元数据, 返回 dict。

    返回字段: id/description/severity/suggestion(从脚本头部注释解析)。
    """
    with open(path, encoding="utf-8") as f:
        src = f.read()
    meta = parse_metadata(src)
    return {
        "id": int(meta.get("id", 0)),
        "description": meta.get("description", os.path.basename(path)),
        "severity": meta.get("severity", "medium"),
        "suggestion": meta.get("suggestion", ""),
        "path": path,
    }
