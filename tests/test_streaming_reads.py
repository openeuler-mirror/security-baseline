# -*- coding: utf-8 -*-
"""流式 JSONL 读取回归测试(模块级函数风格)。

覆盖 2026-12 修复: audit_log.read_log / daemon_log.read_log /
command_tracker.get_commands 从全量 readlines 改为流式 + deque。

防回归点:
- 结果与全量读+倒序取前 N 完全等价(条数/顺序/内容)
- 过滤参数(action/item_id)语义不变
- 大文件时也能正确取尾部(不全量加载仍能工作)
- 损坏行静默跳过
"""

import json
import os
import shutil
import sys
import tempfile

_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _dirpath, _dirnames, _files in os.walk(_SRC):
    _dirnames[:] = [d for d in _dirnames if d != "__pycache__"]
    sys.path.insert(0, _dirpath)


def _write_jsonl(path, entries):
    with open(path, "w", encoding="utf-8") as f:
        for e in entries:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")


# ---------------- audit_log.read_log ----------------

def _mk_audit(tmp, entries):
    import audit_log as al
    al.AUDIT_FILE = os.path.join(tmp, "audit.log")
    _write_jsonl(al.AUDIT_FILE, entries)
    return al


def _entries(n, prefix="fix"):
    return [{"ts": "2026-01-01 00:%02d:00" % (i % 60), "action": prefix,
             "item_id": i, "result": "success"} for i in range(1, n + 1)]


def test_audit_read_log_returns_latest_n_reversed():
    """返回最新 N 条且倒序(与全量读+倒序取前 N 等价)。"""
    tmp = tempfile.mkdtemp()
    try:
        al = _mk_audit(tmp, _entries(50))
        result = al.read_log(limit=5)
        assert len(result) == 5, "应返回 5 条, 实际 %d" % len(result)
        # 最新在前: item_id 50,49,48,47,46
        assert [e["item_id"] for e in result] == [50, 49, 48, 47, 46], \
            "应为最新 5 条倒序: %s" % [e["item_id"] for e in result]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_audit_read_log_fewer_than_limit():
    """记录少于 limit 时返回全部(倒序)。"""
    tmp = tempfile.mkdtemp()
    try:
        al = _mk_audit(tmp, _entries(3))
        result = al.read_log(limit=100)
        assert len(result) == 3
        assert [e["item_id"] for e in result] == [3, 2, 1]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_audit_read_log_action_filter():
    """action 过滤语义不变(取最近 N 个匹配项, 不是先取 N 再过滤)。"""
    tmp = tempfile.mkdtemp()
    try:
        entries = _entries(10) + _entries(10, prefix="restore")
        al = _mk_audit(tmp, entries)
        result = al.read_log(limit=3, action="restore")
        assert len(result) == 3
        assert all(e["action"] == "restore" for e in result)
        # restore 是后写入的 10 条(item_id 1~10), 最新 3 条为 10,9,8
        assert [e["item_id"] for e in result] == [10, 9, 8]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_audit_read_log_item_id_filter():
    """item_id 过滤语义不变。"""
    tmp = tempfile.mkdtemp()
    try:
        al = _mk_audit(tmp, _entries(20))
        result = al.read_log(limit=10, item_id=7)
        assert len(result) == 1
        assert result[0]["item_id"] == 7
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_audit_read_log_skips_corrupt_lines():
    """损坏行静默跳过(与全量读行为一致)。"""
    tmp = tempfile.mkdtemp()
    try:
        import audit_log as al
        al.AUDIT_FILE = os.path.join(tmp, "audit.log")
        with open(al.AUDIT_FILE, "w", encoding="utf-8") as f:
            f.write('{"ts": "t1", "action": "fix", "item_id": 1}\n')
            f.write('{corrupted,,\n')
            f.write('{"ts": "t2", "action": "fix", "item_id": 2}\n')
        result = al.read_log(limit=10)
        assert len(result) == 2
        assert [e["item_id"] for e in result] == [2, 1]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_audit_read_log_missing_file():
    """文件不存在返回空列表。"""
    tmp = tempfile.mkdtemp()
    try:
        import audit_log as al
        al.AUDIT_FILE = os.path.join(tmp, "nonexistent.log")
        assert al.read_log(limit=10) == []
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_audit_read_log_large_file_tail_correct():
    """大文件(5000 条)正确取尾部(验证流式实现不漏不重)。"""
    tmp = tempfile.mkdtemp()
    try:
        al = _mk_audit(tmp, _entries(5000))
        result = al.read_log(limit=10)
        assert len(result) == 10
        assert [e["item_id"] for e in result] == list(range(5000, 4990, -1))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------- daemon_log.read_log ----------------

def test_daemon_read_log_returns_latest_n_reversed():
    """daemon_log 返回最新 N 条倒序。"""
    tmp = tempfile.mkdtemp()
    try:
        import daemon_log as dl
        dl.LOG_DIR = tmp
        dl.LOG_FILE = os.path.join(tmp, "daemon.log")
        entries = [{"ts": "2026-01-01 00:%02d:00" % (i % 60), "type": "auto_fix",
                    "item_id": i} for i in range(1, 31)]
        _write_jsonl(dl.LOG_FILE, entries)
        result = dl.read_log(limit=5)
        assert len(result) == 5
        assert [e["item_id"] for e in result] == [30, 29, 28, 27, 26]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_daemon_read_log_skips_corrupt():
    """daemon_log 损坏行跳过。"""
    tmp = tempfile.mkdtemp()
    try:
        import daemon_log as dl
        dl.LOG_DIR = tmp
        dl.LOG_FILE = os.path.join(tmp, "daemon.log")
        with open(dl.LOG_FILE, "w", encoding="utf-8") as f:
            f.write('{"item_id": 1}\n{bad line\n{"item_id": 2}\n')
        result = dl.read_log(limit=10)
        assert len(result) == 2
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------- command_tracker.get_commands ----------------

def test_get_commands_returns_latest_n_reversed():
    """get_commands 返回最新 N 条倒序。"""
    tmp = tempfile.mkdtemp()
    try:
        import command_tracker as ct
        ct.TRACK_FILE = os.path.join(tmp, "commands.jsonl")
        entries = [{"ts": "t%d" % i, "item_id": i, "command": "cmd%d" % i,
                    "result": "success"} for i in range(1, 41)]
        _write_jsonl(ct.TRACK_FILE, entries)
        result = ct.get_commands(limit=5)
        assert len(result) == 5
        assert [e["item_id"] for e in result] == [40, 39, 38, 37, 36]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_get_commands_item_id_filter():
    """get_commands item_id 过滤语义不变。"""
    tmp = tempfile.mkdtemp()
    try:
        import command_tracker as ct
        ct.TRACK_FILE = os.path.join(tmp, "commands.jsonl")
        entries = [{"ts": "t%d" % i, "item_id": i % 3, "command": "cmd%d" % i}
                   for i in range(1, 21)]
        _write_jsonl(ct.TRACK_FILE, entries)
        result = ct.get_commands(item_id=2, limit=5)
        assert all(e["item_id"] == 2 for e in result)
        assert len(result) == 5
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_get_commands_missing_file():
    """get_commands 文件不存在返回空列表。"""
    tmp = tempfile.mkdtemp()
    try:
        import command_tracker as ct
        ct.TRACK_FILE = os.path.join(tmp, "nonexistent.jsonl")
        assert ct.get_commands(limit=10) == []
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
