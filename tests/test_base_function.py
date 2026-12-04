"""base_function 核心函数测试: append_line 幂等/render_table/backup 等。"""
import os
import sys
import tempfile
import shutil

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "security-baseline"))
import base_function as bf


def test_append_line_idempotent():
    """append_line 重复执行不产生重复行。"""
    tmp = tempfile.mkdtemp()
    try:
        f = os.path.join(tmp, "test.conf")
        open(f, "w").write("")
        assert bf.append_line("X = 1", f) is True
        assert bf.append_line("X = 1", f) is False
        assert open(f).read().count("X = 1") == 1
    finally:
        shutil.rmtree(tmp)


def test_append_line_special_chars():
    """含正则特殊字符的行也能幂等。"""
    tmp = tempfile.mkdtemp()
    try:
        f = os.path.join(tmp, "test.conf")
        open(f, "w").write("")
        line = "net.ipv4.icmp_echo_ignore_all = 1"
        bf.append_line(line, f)
        assert bf.append_line(line, f) is False
        assert len(open(f).readlines()) == 1
    finally:
        shutil.rmtree(tmp)


def test_append_line_dedup_false():
    """dedup=False 保留旧行为允许重复。"""
    tmp = tempfile.mkdtemp()
    try:
        f = os.path.join(tmp, "test.conf")
        open(f, "w").write("")
        bf.append_line("X = 1", f)
        assert bf.append_line("X = 1", f, dedup=False) is True
        assert open(f).read().count("X = 1") == 2
    finally:
        shutil.rmtree(tmp)


def test_render_table_chinese_width():
    """render_table 中文列对齐。"""
    rows = [[1, "CHECK_EMPTY_PASS", "空口令账户检查"],
            [22, "ROOT_LOGIN", "禁止root账户ssh登录"]]
    table = bf.render_table(["id", "item", "description"], rows)
    lines = table.split("\n")
    # 所有行等宽(中文字符按 2 列计)
    widths = {bf._display_width(l) for l in lines}
    assert len(widths) == 1, widths


def test_backup_file_rotation():
    """backup_file 内容变化时滚动, 不变时不滚动。"""
    tmp = tempfile.mkdtemp()
    try:
        bak = os.path.join(tmp, "bak")
        f = os.path.join(tmp, "cfg.txt")
        open(f, "w").write("v1")
        bf.backup_file(bak, f)
        assert os.path.exists(os.path.join(bak, "cfg.txt_initialbak"))
        # 内容不变不滚动
        bf.backup_file(bak, f)
        assert not os.path.exists(os.path.join(bak, "cfg.txt_initialbak.0"))
        # 内容变了滚动
        open(f, "w").write("v2")
        bf.backup_file(bak, f)
        assert os.path.exists(os.path.join(bak, "cfg.txt_initialbak.0"))
        assert open(os.path.join(bak, "cfg.txt_initialbak")).read() == "v2"
    finally:
        shutil.rmtree(tmp)


def test_run_shell_idempotent():
    """BaseFix.run_shell_idempotent 已存在跳过, 不存在执行。"""
    from unittest.mock import patch
    obj = bf.BaseFix()
    with patch.object(bf, "run_shell", side_effect=[["0"], []]) as m:
        assert obj.run_shell_idempotent("check", "apply") is False
        assert m.call_count == 1
    with patch.object(bf, "run_shell", side_effect=[["1"], []]) as m:
        assert obj.run_shell_idempotent("check", "apply") is True
        assert m.call_count == 2
