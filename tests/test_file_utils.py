# -*- coding: utf-8 -*-
"""file_utils 原子写入单元测试(模块级函数风格, 与项目运行器一致)。

覆盖:
- atomic_write 正常写入与读取往返 / 无临时文件残留 / 完整覆盖旧内容
- atomic_write 失败时临时文件清理且原文件不被破坏
- atomic_json_dump JSON 往返 / 中文保留 / 覆盖无残留键 / 输出可解析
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

from file_utils import atomic_write, atomic_json_dump


def _mk_tmpdir():
    return tempfile.mkdtemp(prefix="file-utils-test-")


def _leftovers(tmpdir):
    return [f for f in os.listdir(tmpdir) if f.startswith(".atomic-")]


def test_atomic_write_read_back():
    tmpdir = _mk_tmpdir()
    try:
        p = os.path.join(tmpdir, "out.txt")
        atomic_write(p, "hello 原子写入")
        with open(p, encoding="utf-8") as f:
            assert f.read() == "hello 原子写入", "读取内容应与写入一致"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_atomic_write_no_temp_left():
    tmpdir = _mk_tmpdir()
    try:
        atomic_write(os.path.join(tmpdir, "out.txt"), "x")
        assert _leftovers(tmpdir) == [], "写入成功后不应有临时文件残留"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_atomic_write_overwrite_replaces_completely():
    tmpdir = _mk_tmpdir()
    try:
        p = os.path.join(tmpdir, "out.txt")
        atomic_write(p, "a much longer original content line")
        atomic_write(p, "short")
        with open(p, encoding="utf-8") as f:
            assert f.read() == "short", "覆盖写入应完全替换旧内容"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_atomic_write_subdirectory():
    tmpdir = _mk_tmpdir()
    try:
        sub = os.path.join(tmpdir, "sub")
        os.makedirs(sub)
        p = os.path.join(sub, "state.txt")
        atomic_write(p, "nested")
        with open(p, encoding="utf-8") as f:
            assert f.read() == "nested", "子目录写入应正常"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_atomic_write_failure_preserves_original():
    tmpdir = _mk_tmpdir()
    try:
        p = os.path.join(tmpdir, "out.txt")
        atomic_write(p, "original")
        # 模拟失败: 写入不存在的目录(mkstemp 直接失败)
        bad_path = os.path.join(tmpdir, "nonexistent-dir", "out.txt")
        raised = False
        try:
            atomic_write(bad_path, "boom")
        except OSError:
            raised = True
        assert raised, "写入不存在目录应抛 OSError"
        with open(p, encoding="utf-8") as f:
            assert f.read() == "original", "失败后原文件不应受影响"
        assert _leftovers(tmpdir) == [], "失败后不应有临时文件泄漏"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_atomic_json_dump_round_trip():
    tmpdir = _mk_tmpdir()
    try:
        p = os.path.join(tmpdir, "state.json")
        data = {"key": "值", "list": [1, 2, 3], "nested": {"a": True}}
        atomic_json_dump(data, p)
        with open(p, encoding="utf-8") as f:
            loaded = json.load(f)
        assert loaded == data, "JSON 往返应保持数据一致"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_atomic_json_dump_unicode_preserved():
    tmpdir = _mk_tmpdir()
    try:
        p = os.path.join(tmpdir, "state.json")
        data = {"描述": "中文内容", "项": ["甲", "乙"]}
        atomic_json_dump(data, p)
        with open(p, encoding="utf-8") as f:
            loaded = json.load(f)
        assert loaded["描述"] == "中文内容", "中文字符串应保留"
        assert loaded["项"] == ["甲", "乙"], "中文列表应保留"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_atomic_json_dump_overwrite_no_stale_keys():
    tmpdir = _mk_tmpdir()
    try:
        p = os.path.join(tmpdir, "state.json")
        atomic_json_dump({"old_key": 1, "shared": "old"}, p)
        atomic_json_dump({"shared": "new"}, p)
        with open(p, encoding="utf-8") as f:
            loaded = json.load(f)
        assert "old_key" not in loaded, "覆盖后不应残留旧键"
        assert loaded["shared"] == "new", "覆盖后应为新值"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_atomic_json_dump_no_temp_left():
    tmpdir = _mk_tmpdir()
    try:
        atomic_json_dump({"x": 1}, os.path.join(tmpdir, "state.json"))
        assert _leftovers(tmpdir) == [], "JSON 写入成功后不应有临时文件残留"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_atomic_json_dump_output_indented_parseable():
    tmpdir = _mk_tmpdir()
    try:
        p = os.path.join(tmpdir, "state.json")
        atomic_json_dump({"a": 1}, p)
        with open(p, encoding="utf-8") as f:
            raw = f.read()
        assert "\n" in raw, "默认 indent=2 输出应含换行"
        assert json.loads(raw) == {"a": 1}, "输出应可直接解析"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
