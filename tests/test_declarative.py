"""声明式模板引擎测试: 加载/校验/执行/检测/实例化 全链路。"""
import os
import sys
import tempfile
import shutil
import json

_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _dirpath, _dirnames, _files in os.walk(_SRC):
    _dirnames[:] = [d for d in _dirnames if d != "__pycache__"]
    sys.path.insert(0, _dirpath)
import item_template as it
import template_schema as ts
import action_executor as ae
import check_evaluator as ce
from declarative_item import DeclarativeFix


def _write_tpl(d, name, data):
    path = os.path.join(d, name + ".json")
    json.dump(data, open(path, "w"))
    return path


def test_template_load_and_validate():
    """模板加载 + schema 校验通过。"""
    tmp = tempfile.mkdtemp()
    try:
        d = os.path.join(tmp, "items.d")
        os.makedirs(d)
        tpl = {"name": "t1", "id": 100, "description": "测试", "severity": "high",
               "path": "/etc/x",
               "actions": [{"type": "set_line", "pattern": "^X", "line": "X=1"}],
               "checks": [{"type": "line_exists", "pattern": "^X"}]}
        _write_tpl(d, "t1", tpl)
        templates, errors = it.load_templates([os.path.join(d, "t1.json")])
        assert not errors
        valid, errs = ts.validate_all(templates)
        assert len(valid) == 1 and not errs
    finally:
        shutil.rmtree(tmp)


def test_template_schema_rejects_bad():
    """schema 拒绝非法模板(缺字段/id<100/非法severity/未知类型)。"""
    tmp = tempfile.mkdtemp()
    try:
        d = os.path.join(tmp, "items.d")
        os.makedirs(d)
        # 缺字段
        p1 = _write_tpl(d, "bad1", {"name": "bad1", "id": 100})
        # id < 100
        p2 = _write_tpl(d, "bad2", {"name": "bad2", "id": 22, "description": "x",
              "severity": "high", "path": "/x", "actions": [],
              "checks": [{"type": "file_exists"}]})
        # 未知 action 类型
        p3 = _write_tpl(d, "bad3", {"name": "bad3", "id": 100, "description": "x",
              "severity": "high", "path": "/x",
              "actions": [{"type": "hack"}],
              "checks": [{"type": "file_exists"}]})
        templates, _ = it.load_templates([p1, p2, p3])
        valid, errs = ts.validate_all(templates)
        assert not valid
        assert any("缺少必填字段" in e for e in errs)
        assert any("必须 >= 100" in e for e in errs)
        assert any("未知类型" in e for e in errs)
    finally:
        shutil.rmtree(tmp)


def test_action_executor_idempotent():
    """操作原语幂等: set_line/append_line/remove_lines 重复执行不重复。"""
    tmp = tempfile.mkdtemp()
    try:
        f = os.path.join(tmp, "t.conf")
        open(f, "w").write("X = 0\nY = 1\n")
        # set_line 替换 + 幂等
        changed, _ = ae.execute_actions(f, [{"type": "set_line", "pattern": "^X", "line": "X = 1"}])
        assert changed == 1
        changed, _ = ae.execute_actions(f, [{"type": "set_line", "pattern": "^X", "line": "X = 1"}])
        assert changed == 0
        # append_line 幂等
        ae.execute_actions(f, [{"type": "append_line", "line": "Z = 9"}])
        changed, _ = ae.execute_actions(f, [{"type": "append_line", "line": "Z = 9"}])
        assert changed == 0
        assert open(f).read().count("Z = 9") == 1
        # remove_lines 幂等
        ae.execute_actions(f, [{"type": "remove_lines", "patterns": ["^Y"]}])
        changed, _ = ae.execute_actions(f, [{"type": "remove_lines", "patterns": ["^Y"]}])
        assert changed == 0
    finally:
        shutil.rmtree(tmp)


def test_check_evaluator_and_semantics():
    """检测表达式 AND 语义 + failures 明细。"""
    tmp = tempfile.mkdtemp()
    try:
        f = os.path.join(tmp, "t.conf")
        open(f, "w").write("Y = 2\n")
        ok, fails = ce.evaluate_checks(f, [
            {"type": "line_exists", "pattern": "^Y"},
            {"type": "line_absent", "pattern": "^Y"},
        ])
        assert not ok and len(fails) == 1
        assert "line_absent" in fails[0]
    finally:
        shutil.rmtree(tmp)


def test_declarative_item_lifecycle():
    """声明式加固项完整生命周期: check->run->check->幂等。"""
    tmp = tempfile.mkdtemp()
    try:
        target = os.path.join(tmp, "app.conf")
        open(target, "w").write("MAX_CONN = 10\n")
        tpl = {"id": 100, "description": "应用加固", "severity": "high",
               "path": target,
               "actions": [{"type": "set_line", "pattern": "^MAX_CONN", "line": "MAX_CONN = 100"}],
               "checks": [{"type": "line_contains", "pattern": "^MAX_CONN", "text": "100"}]}
        item = DeclarativeFix(tpl, "app")
        assert item.check() is False
        item.run()
        assert item.check() is True
        assert "MAX_CONN = 100" in open(target).read()
        # 幂等
        item.run()
        assert open(target).read().count("MAX_CONN = 100") == 1
        # current_config 摘要
        cc = item.current_config()
        assert "✓" in cc
    finally:
        shutil.rmtree(tmp)


def test_build_declarative_items_conflict_first_wins():
    """重复 id 时保留先加载者, 跳过后者并回调上报。"""
    from declarative_item import build_declarative_items
    tpl_a = {"name": "tpl-a", "path": "/a.json",
             "data": {"id": 100, "description": "A", "severity": "high", "path": "/etc/a",
                      "actions": [], "checks": [{"type": "shell_ok", "command": "true"}]}}
    tpl_b = {"name": "tpl-b", "path": "/b.json",
             "data": {"id": 100, "description": "B", "severity": "low", "path": "/etc/b",
                      "actions": [], "checks": [{"type": "shell_ok", "command": "true"}]}}
    conflicts = []
    items = build_declarative_items(
        [tpl_a, tpl_b],
        on_conflict=lambda iid, old, new: conflicts.append((iid, old, new)))
    assert len(items) == 1, "冲突 id 应只剩一项: %s" % list(items)
    assert items[100][1] == "tpl-a", "应保留先加载的 tpl-a: %s" % items[100][1]
    assert items[100][0].description == "A"
    assert conflicts == [(100, "tpl-a", "tpl-b")], "应上报一次冲突: %s" % conflicts


def test_build_declarative_items_no_conflict_no_callback():
    """无冲突时不回调; 不传回调也能正常构建(向后兼容)。"""
    from declarative_item import build_declarative_items
    tpl_a = {"name": "tpl-a", "path": "/a.json",
             "data": {"id": 100, "description": "A", "severity": "high", "path": "/etc/a",
                      "actions": [], "checks": [{"type": "shell_ok", "command": "true"}]}}
    tpl_b = {"name": "tpl-b", "path": "/b.json",
             "data": {"id": 101, "description": "B", "severity": "low", "path": "/etc/b",
                      "actions": [], "checks": [{"type": "shell_ok", "command": "true"}]}}
    fired = []
    items = build_declarative_items(
        [tpl_a, tpl_b],
        on_conflict=lambda iid, old, new: fired.append((iid, old, new)))
    assert len(items) == 2
    assert fired == [], "无冲突不应回调: %s" % fired
    # 不传 on_conflict 也正常(默认 None)
    items2 = build_declarative_items([tpl_a, tpl_b])
    assert len(items2) == 2
