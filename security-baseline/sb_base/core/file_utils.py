"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 通用文件工具: 原子写入, 防止状态/配置文件写入中断产生半个损坏文件
import json
import os
import tempfile


def atomic_write(path, content, encoding="utf-8", newline=None):
    """原子写入文本文件: 先写同目录临时文件再 os.replace 改名。

    防止写入中断(磁盘满/进程被杀/断电)留下半个损坏文件;
    os.replace 同文件系统下原子, 要么完整新文件要么保留旧文件。
    临时文件与目标同目录(保证同一文件系统), 异常时清理临时文件。
    """
    dir_name = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".atomic-", dir=dir_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline=newline) as f:
            f.write(content)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def atomic_write_text(path, content, encoding="utf-8", preserve_mode=True):
    """原子写入文本文件(保留目标文件原权限, 与 atomic_write 区分)。

    与 atomic_write 的区别: atomic_write 不处理权限(临时文件默认 600),
    适合状态/JSON 文件(新建或权限不敏感); atomic_write_text 在目标文件
    已存在时保留其权限(copystat), 适合配置文件(如 /etc/ssh/sshd_config
    必须保持 600/644 权限, 改权限会让服务拒绝启动)。

    防止写入中断(磁盘满/进程被杀/断电)留下半个损坏配置文件;
    os.replace 同文件系统下原子, 要么完整新文件要么保留旧文件。
    """
    import shutil
    dir_name = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".atomic-", dir=dir_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding) as f:
            f.write(content)
        if preserve_mode and os.path.exists(path):
            try:
                shutil.copystat(path, tmp_path)
            except OSError:
                pass
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def atomic_json_dump(data, path, ensure_ascii=False, indent=2):
    """原子写入 JSON 文件: json.dump 到同目录临时文件再 os.replace 改名。

    等价于 json.dump(data, open(path, "w")), 但杜绝半写损坏;
    损坏的状态文件会导致读取方 JSONDecodeError 崩溃或丢失全部状态。
    """
    dir_name = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".atomic-", dir=dir_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=ensure_ascii, indent=indent)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


# P1-4 优化: 文件读取大小防护(默认 50MB 上限, 防日志/历史文件未轮转达 GB 级时
# read()/readlines() 全量加载导致 OOM; 超限抛 ValueError 由调用方降级处理)
MAX_READ_SIZE = 50 * 1024 * 1024  # 50MB


def check_file_size(path, max_size=None):
    """校验文件大小是否超限, 返回实际大小(字节)。
    文件不存在返回 0; 超限抛 ValueError(调用方应捕获并降级)。"""
    if max_size is None:
        max_size = MAX_READ_SIZE
    try:
        size = os.path.getsize(path)
    except OSError:
        return 0
    if size > max_size:
        raise ValueError(
            "文件 %s 大小 %d 字节超过读取上限 %d 字节, 拒绝全量加载(防 OOM)" % (
                path, size, max_size))
    return size


def safe_read_lines(path, max_size=None, encoding="utf-8", errors="replace"):
    """带大小上限的 readlines(): 先校验文件大小再全量读取。
    超限抛 ValueError(调用方应捕获并降级, 如只读尾部 N 行)。"""
    check_file_size(path, max_size)
    with open(path, encoding=encoding, errors=errors) as f:
        return f.readlines()
