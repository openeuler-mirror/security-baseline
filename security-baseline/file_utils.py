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
