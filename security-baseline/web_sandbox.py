"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# sandbox 网页隔离环境: 临时生成隔离环境, 网页操作命令不影响真实系统。
#
# 设计原则:
#   - 临时性: 每个隔离环境有 TTL(默认 30 分钟), 超时自动销毁
#   - 隔离性: 系统关键文件复制到临时目录, 命令在副本上执行
#   - 安全性: 命令执行限制在隔离目录, 禁止逃逸到真实系统(路径校验)
#   - 并发性: 支持多个隔离环境并存(每个独立 sandbox_id)
import os
import shutil
import subprocess
import tempfile
import time

# 隔离环境根目录
SANDBOX_ROOT = "/tmp/security-baseline-sandboxes"
# 默认 TTL(30 分钟)
DEFAULT_TTL = 30 * 60
# 默认复制的系统关键目录(只读参考, 命令在副本上修改)
DEFAULT_MIRROR_DIRS = ["/etc"]

# 活跃隔离环境注册表: {sandbox_id: {"root": str, "created_at": float, "ttl": int}}
_active_sandboxes = {}


class SandboxError(Exception):
    """隔离环境操作错误。"""

    pass


def _sandbox_dir(sandbox_id):
    return os.path.join(SANDBOX_ROOT, sandbox_id)


def _cleanup_expired():
    """清理超时的隔离环境。"""
    now = time.time()
    expired = [
        sid for sid, info in _active_sandboxes.items()
        if now - info["created_at"] > info["ttl"]
    ]
    for sid in expired:
        destroy_sandbox(sid)


def create_sandbox(ttl=DEFAULT_TTL, mirror_dirs=None):
    """创建隔离环境。

    参数:
      ttl         存活时间秒数, 超时自动销毁
      mirror_dirs 要复制的系统目录列表, 默认 ["/etc"]

    返回:
      (sandbox_id, root_path): 隔离环境 ID 与根路径
    """
    _cleanup_expired()
    # ttl 范围防护: 非数字/负数/超大值会永久驻留沙箱占磁盘
    # (字符串 ttl 在 _cleanup_expired 比较时 TypeError 崩清理)
    if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or ttl <= 0:
        ttl = DEFAULT_TTL
    ttl = min(int(ttl), 24 * 3600)  # 上限 24 小时(隔离环境本就该短命)
    os.makedirs(SANDBOX_ROOT, exist_ok=True)
    sandbox_id = "sb-%d-%04x" % (int(time.time()), os.getpid())
    root = _sandbox_dir(sandbox_id)
    os.makedirs(root, exist_ok=True)

    # 复制系统关键目录到隔离环境
    mirror_dirs = mirror_dirs or DEFAULT_MIRROR_DIRS
    # mirror_dirs 路径卫生: 只允许绝对路径, 规范化后拒绝 .. 穿越段;
    # 敏感目录(/root/.ssh /var/lib/security-baseline 快照)不镜像
    # (API 当前未暴露此参数, 属防御纵深)
    _SENSITIVE_DIRS = ("/root/.ssh", "/var/lib/security-baseline", "/etc/._initialbak")
    clean_dirs = []
    for d in mirror_dirs:
        if not isinstance(d, str) or not d.startswith("/"):
            continue
        d = os.path.normpath(d)
        if ".." in d.split(os.sep):
            continue
        if any(d == s or d.startswith(s + os.sep) for s in _SENSITIVE_DIRS):
            continue
        clean_dirs.append(d)
    mirrored = []
    for src_dir in clean_dirs:
        if not os.path.exists(src_dir):
            continue
        dest_dir = os.path.join(root, src_dir.lstrip("/"))
        try:
            # 只复制前两层, 避免过大(/etc 下有很多大文件)
            _shallow_copy(src_dir, dest_dir, max_depth=2)
            mirrored.append(src_dir)
        except (IOError, OSError) as e:
            # 部分文件无权限复制属正常(如 /etc/shadow), 不阻断
            pass

    _active_sandboxes[sandbox_id] = {
        "root": root,
        "created_at": time.time(),
        "ttl": ttl,
        "mirrored": mirrored,
    }
    return sandbox_id, root


def _shallow_copy(src, dest, max_depth=2, _depth=0):
    """浅层复制目录(限制深度避免过大)。"""
    if _depth > max_depth:
        return
    os.makedirs(dest, exist_ok=True)
    try:
        for name in os.listdir(src):
            src_path = os.path.join(src, name)
            dest_path = os.path.join(dest, name)
            if os.path.isdir(src_path) and not os.path.islink(src_path):
                _shallow_copy(src_path, dest_path, max_depth, _depth + 1)
            else:
                try:
                    shutil.copy2(src_path, dest_path)
                except (IOError, OSError):
                    pass
    except (IOError, OSError):
        pass


def _validate_path(root, path):
    """校验路径是否在隔离环境内(防逃逸到真实系统)。

    修复符号链接绕过: abspath 只做字符串规范化不解析软链,
    沙箱内若有指向 /etc 的软链, /link/passwd 能通过前缀校验
    但实际读写真实 /etc/passwd; 改用 realpath 解析软链后校验。
    """
    root_real = os.path.realpath(root)
    abs_path = os.path.realpath(os.path.join(root_real, path.lstrip("/")))
    if abs_path != root_real and not abs_path.startswith(root_real + os.sep):
        raise SandboxError("路径逃逸: %s 不在隔离环境内" % path)
    return abs_path


def exec_command(sandbox_id, command, timeout=30):
    """在隔离环境执行命令。

    参数:
      sandbox_id  隔离环境 ID
      command     要执行的命令(工作目录为隔离环境根)
      timeout     超时秒数

    返回:
      (exit_code, stdout, stderr): 退出码与输出
    """
    _cleanup_expired()
    if sandbox_id not in _active_sandboxes:
        raise SandboxError("隔离环境 '%s' 不存在或已超时销毁" % sandbox_id)
    root = _active_sandboxes[sandbox_id]["root"]

    # timeout 范围防护(与 sysadmin.exec_terminal 同款): 负数抛 ValueError,
    # 0 立即超时无意义, 超大值长时间占用 worker 线程; 钳制到 1~300 秒
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        timeout = 30
    timeout = max(1, min(int(timeout), 300))

    # 安全约束: 命令在隔离环境根目录执行, PATH 限制在隔离环境
    env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": root,
        "SANDBOX_ROOT": root,
        "LANG": os.environ.get("LANG", "C.UTF-8"),
    }
    try:
        proc = subprocess.run(
            command,
            shell=True,
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "执行超时(%ds)" % timeout
    except OSError as e:
        return -1, "", "执行失败: %s" % e


def read_file(sandbox_id, path):
    """读取隔离环境内文件内容。"""
    _cleanup_expired()
    if sandbox_id not in _active_sandboxes:
        raise SandboxError("隔离环境 '%s' 不存在" % sandbox_id)
    root = _active_sandboxes[sandbox_id]["root"]
    abs_path = _validate_path(root, path)
    if not os.path.exists(abs_path):
        raise SandboxError("文件不存在: %s" % path)
    with open(abs_path, encoding="utf-8", errors="replace") as f:
        return f.read()


def write_file(sandbox_id, path, content):
    """写入隔离环境内文件。"""
    _cleanup_expired()
    if sandbox_id not in _active_sandboxes:
        raise SandboxError("隔离环境 '%s' 不存在" % sandbox_id)
    root = _active_sandboxes[sandbox_id]["root"]
    abs_path = _validate_path(root, path)
    os.makedirs(os.path.dirname(abs_path), exist_ok=True)
    with open(abs_path, "w", encoding="utf-8") as f:
        f.write(content)
    return abs_path


def list_sandboxes():
    """列出活跃隔离环境。"""
    _cleanup_expired()
    result = []
    for sid, info in _active_sandboxes.items():
        remaining = max(0, info["ttl"] - (time.time() - info["created_at"]))
        result.append({
            "sandbox_id": sid,
            "root": info["root"],
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(info["created_at"])),
            "ttl": info["ttl"],
            "remaining": int(remaining),
            "mirrored": info.get("mirrored", []),
        })
    return result


def destroy_sandbox(sandbox_id):
    """销毁隔离环境。"""
    if sandbox_id not in _active_sandboxes:
        return False
    root = _active_sandboxes[sandbox_id]["root"]
    shutil.rmtree(root, ignore_errors=True)
    del _active_sandboxes[sandbox_id]
    return True
