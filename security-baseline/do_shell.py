"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 提供python执行shell脚本的功能,并输出
import subprocess


def run_shell(do, show_state=True, merge_stderr=True, track_item_id=None,
              track_rollback=None):
    """执行单条 shell 指令并返回按行切分的输出列表。

    参数:
      do           要执行的命令字符串(走 shell, 支持管道/重定向)。
      show_state   True 时把每行输出同步打印到 stdout, 兼容旧行为。
      merge_stderr True 时把 stderr 合并进 stdout(默认, 兼容旧版
                   os.popen 只读 stdout 但 stderr 直接漏到终端的观感);
                   False 时丢弃 stderr。
      track_item_id  非 None 时把该命令记录到命令追踪器(command_tracker),
                   用于命令级回滚; 值为加固项 ID
      track_rollback 逆命令(配合 track_item_id, 缺省时自动推断)

    返回:
      list[str], 每行已去除尾部换行符; 命令执行失败不抛异常, 返回
      当前已捕获的行(可能为空列表), 与旧 os.popen 行为一致。

    说明:
      旧实现基于 os.popen, 无法拿到 returncode 且 stderr 处理不可控;
      切到 subprocess.Popen 后保持调用契约(返回行列表)不变, 调用方
      无需改动。需要 returncode / 分离 stderr 的调用方请直接使用
      subprocess 模块, 不要在 run_shell 上继续加参数。
    """
    stderr = subprocess.STDOUT if merge_stderr else subprocess.DEVNULL
    try:
        proc = subprocess.Popen(
            do,
            shell=True,
            stdout=subprocess.PIPE,
            stderr=stderr,
            universal_newlines=True,
        )
        out, _ = proc.communicate()
        returncode = proc.returncode
    except (OSError, ValueError):
        # 命令无法启动(极少见, 例如 shell 不存在)时按旧行为返回空列表
        return []

    # 命令追踪: track_item_id 非 None 时记录命令与逆命令, 用于命令级回滚
    if track_item_id is not None:
        try:
            import command_tracker
            command_tracker.record_command(
                track_item_id, do, rollback=track_rollback,
                result="success" if returncode == 0 else "failed",
            )
        except Exception:
            pass  # 追踪失败不影响命令执行

    output = []
    for line in out.splitlines():
        output.append(line)
        if show_state:
            print(output[-1])
    return output


def run_shell_first(do, default="", show_state=False, merge_stderr=True):
    """执行命令并返回第一行输出(安全替代 run_shell(...)[0])。

    修复 IndexError 缺陷: 旧代码大量用 `run_shell(cmd, False)[0]` 直接取
    第一行, 但命令失败/无输出时 run_shell 返回空列表, `[0]` 直接
    IndexError 崩溃(静态扫描发现 14 处)。此函数等价于:
      (run_shell(cmd)[0] if run_shell(cmd) else default)
    参数 default: 无输出时的返回默认值(缺省空字符串)。
    """
    lines = run_shell(do, show_state=show_state, merge_stderr=merge_stderr)
    return lines[0] if lines else default
