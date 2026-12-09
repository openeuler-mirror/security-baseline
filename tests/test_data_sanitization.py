# -*- coding: utf-8 -*-
"""数据卫生回归测试(模块级函数风格)。

覆盖:
- groups._sanitize_item_ids: 非正整数元素过滤(字符串/None/bool/负数/零)
- groups 三处写路径(create/update/add_items)统一清洗
- schedule_store.add_job: run_at/repeat 校验 + item_ids 清洗

历史缺陷: 脏元素静默持久化到 JSON, 与 int 键 items 字典永不匹配,
加进去却查不到, 且无法清理。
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


def _mk_groups(tmp):
    """构造使用临时 CUSTOM_GROUP_FILE 的 groups 模块。"""
    import groups as g
    g.CUSTOM_GROUP_FILE = os.path.join(tmp, "custom_groups.json")
    return g


def _mk_schedule(tmp):
    """构造使用临时 SCHEDULE_FILE 的 schedule_store 模块。"""
    import schedule_store as s
    s.SCHEDULE_DIR = tmp
    s.SCHEDULE_FILE = os.path.join(tmp, "schedule.json")
    return s


# ---------------- groups._sanitize_item_ids ----------------

def test_groups_sanitize_filters_non_int():
    """字符串/None/浮点元素被过滤。"""
    tmp = tempfile.mkdtemp()
    try:
        g = _mk_groups(tmp)
        result = g._sanitize_item_ids(["1", "abc", None, 3.5, 7])
        assert result == [7], "非 int 元素应被过滤: %s" % result
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_groups_sanitize_filters_bool_and_nonpositive():
    """bool(int 子类)/0/负数被过滤(True==1 不应通过)。"""
    tmp = tempfile.mkdtemp()
    try:
        g = _mk_groups(tmp)
        result = g._sanitize_item_ids([True, False, 0, -5, 3])
        assert result == [3], "bool/0/负数应被过滤: %s" % result
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_groups_sanitize_dedup_sorted():
    """去重且排序。"""
    tmp = tempfile.mkdtemp()
    try:
        g = _mk_groups(tmp)
        result = g._sanitize_item_ids([5, 1, 5, 3, 1])
        assert result == [1, 3, 5], "应去重排序: %s" % result
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_groups_sanitize_empty_and_none():
    """空列表/None 返回空列表。"""
    tmp = tempfile.mkdtemp()
    try:
        g = _mk_groups(tmp)
        assert g._sanitize_item_ids([]) == []
        assert g._sanitize_item_ids(None) == []
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------- groups 写路径统一清洗 ----------------

def test_groups_create_sanitizes_items():
    """create_group 持久化的 items 已清洗(脏元素不进 JSON)。"""
    tmp = tempfile.mkdtemp()
    try:
        g = _mk_groups(tmp)
        ok, msg = g.create_group("test-grp", items=[1, "bad", None, True, 3, -1, 3])
        assert ok, msg
        data = json.load(open(g.CUSTOM_GROUP_FILE, encoding="utf-8"))
        assert data["test-grp"]["items"] == [1, 3], \
            "持久化的 items 应只含正整数: %s" % data["test-grp"]["items"]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_groups_add_items_sanitizes_and_self_heals():
    """add_items_to_group 清洗新增, 并顺带清洗存量脏数据。"""
    tmp = tempfile.mkdtemp()
    try:
        g = _mk_groups(tmp)
        g.create_group("test-grp", items=[1])
        # 手动注入脏数据到存量(模拟历史版本写入)
        data = json.load(open(g.CUSTOM_GROUP_FILE, encoding="utf-8"))
        data["test-grp"]["items"] = [1, "stale-dirty", None]
        json.dump(data, open(g.CUSTOM_GROUP_FILE, "w", encoding="utf-8"))
        ok, msg = g.add_items_to_group("test-grp", [2, "bad", 3])
        assert ok, msg
        data = json.load(open(g.CUSTOM_GROUP_FILE, encoding="utf-8"))
        assert data["test-grp"]["items"] == [1, 2, 3], \
            "新增与存量都应清洗: %s" % data["test-grp"]["items"]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_groups_update_sanitizes_items():
    """update_group 的 items 参数也清洗。"""
    tmp = tempfile.mkdtemp()
    try:
        g = _mk_groups(tmp)
        g.create_group("test-grp", items=[1])
        ok, msg = g.update_group("test-grp", items=["x", 5, None, 2])
        assert ok, msg
        data = json.load(open(g.CUSTOM_GROUP_FILE, encoding="utf-8"))
        assert data["test-grp"]["items"] == [2, 5], \
            "update 后 items 应清洗: %s" % data["test-grp"]["items"]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------- schedule_store.add_job 校验 ----------------

def test_schedule_add_job_valid():
    """合法参数创建任务成功且字段正确。"""
    tmp = tempfile.mkdtemp()
    try:
        s = _mk_schedule(tmp)
        job = s.add_job("cancel", [1, 2], 9999999999, repeat=3600)
        assert job["run_at"] == 9999999999
        assert job["repeat"] == 3600
        assert job["item_ids"] == [1, 2]
        assert job["status"] == "pending"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_schedule_add_job_rejects_string_run_at():
    """字符串 run_at 抛 ValueError(防调度比较 TypeError)。"""
    tmp = tempfile.mkdtemp()
    try:
        s = _mk_schedule(tmp)
        raised = False
        try:
            s.add_job("cancel", [1], "9999999999")
        except ValueError:
            raised = True
        assert raised, "字符串 run_at 应抛 ValueError"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_schedule_add_job_rejects_negative_repeat():
    """负数 repeat 抛 ValueError(防每轮疯转)。"""
    tmp = tempfile.mkdtemp()
    try:
        s = _mk_schedule(tmp)
        raised = False
        try:
            s.add_job("cancel", [1], 9999999999, repeat=-10)
        except ValueError:
            raised = True
        assert raised, "负数 repeat 应抛 ValueError"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_schedule_add_job_rejects_bool_and_nonpositive_run_at():
    """bool/0/负数 run_at 抛 ValueError。"""
    tmp = tempfile.mkdtemp()
    try:
        s = _mk_schedule(tmp)
        for bad in (True, 0, -100):
            raised = False
            try:
                s.add_job("cancel", [1], bad)
            except ValueError:
                raised = True
            assert raised, "run_at=%r 应抛 ValueError" % bad
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_schedule_add_job_sanitizes_item_ids():
    """item_ids 清洗(脏元素不持久化)。"""
    tmp = tempfile.mkdtemp()
    try:
        s = _mk_schedule(tmp)
        job = s.add_job("restore", [1, "bad", None, True, 3, -2, 3], 9999999999)
        assert job["item_ids"] == [1, 3], \
            "持久化的 item_ids 应只含正整数: %s" % job["item_ids"]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
