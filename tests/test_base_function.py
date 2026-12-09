"""base_function 核心函数测试: append_line 幂等/render_table/backup 等。"""
import os
import sys
import tempfile
import shutil

_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _dirpath, _dirnames, _files in os.walk(_SRC):
    _dirnames[:] = [d for d in _dirnames if d != "__pycache__"]
    sys.path.insert(0, _dirpath)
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


def test_grep_find_special_chars():
    """grep_find 双引号/$/正则^行首, subprocess 参数列表不走 shell。"""
    tmp = tempfile.mkdtemp()
    try:
        f = os.path.join(tmp, "t.conf")
        open(f, "w").write('MatchString "hello world"\nX=$HOME/bin\n#PASS 1\nPASS 2\n')
        assert len(bf.grep_find('"hello', f)) == 1
        assert len(bf.grep_find('X=$HOME', f)) == 1
        r = bf.grep_find("^PASS", f)
        assert r == ["PASS 2"], r
        # 文件不存在返回空(不抛异常)
        assert bf.grep_find("x", os.path.join(tmp, "nonexistent")) == []
    finally:
        shutil.rmtree(tmp)


def test_sed_replace_special_chars():
    """sed_replace 值含 & 反向引用/含 # 分隔符, 不损坏不静默失败。"""
    tmp = tempfile.mkdtemp()
    try:
        f = os.path.join(tmp, "t.conf")
        open(f, "w").write("X none\nBanner none\n")
        bf.sed_replace("X none", "X a&b", f)
        assert open(f).read().splitlines()[0] == "X a&b"
        bf.sed_replace("Banner none", "Banner /etc/issue.net # 等保2.0", f)
        assert "Banner /etc/issue.net # 等保2.0" in open(f).read()
        # 正常替换不影响其他行
        f2 = os.path.join(tmp, "t2.conf")
        open(f2, "w").write("PASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\n")
        bf.sed_replace("PASS_MAX_DAYS 99999", "PASS_MAX_DAYS 90", f2)
        content = open(f2).read()
        assert "PASS_MAX_DAYS 90" in content and "PASS_MIN_DAYS 0" in content
    finally:
        shutil.rmtree(tmp)


def test_remove_line_path_and_regex():
    """remove_line 含 / 路径/正则^行首保留注释。"""
    tmp = tempfile.mkdtemp()
    try:
        f = os.path.join(tmp, "t.conf")
        open(f, "w").write("tmpfs /tmp tmpfs defaults 0 0\nX=1\n#PASS 1\nPASS 2\n")
        bf.remove_line("tmpfs /tmp", f)
        content = open(f).read()
        assert "tmpfs /tmp" not in content and "X=1" in content
        bf.remove_line("^PASS", f)
        content = open(f).read()
        assert "#PASS 1" in content and "PASS 2" not in content
    finally:
        shutil.rmtree(tmp)


def test_cp_rm_file_metadata():
    """cp_file 保留权限/时间戳, rm_file 不存在返回 False 不报错。"""
    tmp = tempfile.mkdtemp()
    try:
        src = os.path.join(tmp, "src.conf")
        open(src, "w").write("content=1\n")
        os.chmod(src, 0o640)
        os.utime(src, (1000000000, 1000000000))
        dst = os.path.join(tmp, "dst.conf")
        assert bf.cp_file(src, dst, show=False) is True
        assert open(dst).read() == "content=1\n"
        assert oct(os.stat(dst).st_mode & 0o777) == "0o640"
        assert abs(os.stat(dst).st_mtime - 1000000000) < 2
        # rm_file
        assert bf.rm_file(dst, show=False) is True
        assert not os.path.exists(dst)
        assert bf.rm_file(dst, show=False) is False  # 不存在不报错
    finally:
        shutil.rmtree(tmp)


def test_comment_out_line_keeps_permission():
    """comment_out_line 注释行首, 权限保持不改动(无 755 窗口期)。"""
    tmp = tempfile.mkdtemp()
    try:
        f = os.path.join(tmp, "t.conf")
        open(f, "w").write("active_line=1\n#comment=2\nother=3\n")
        os.chmod(f, 0o600)
        bf.comment_out_line(f, "active_line", "#")
        assert open(f).read().startswith("#active_line=1")
        assert oct(os.stat(f).st_mode & 0o777) == "0o600"
    finally:
        shutil.rmtree(tmp)


def test_check_file_permission_numeric():
    """check_file_permission 数值比较八进制权限(修复字符串序误判)。"""
    tmp = tempfile.mkdtemp()
    try:
        f = os.path.join(tmp, "t")
        open(f, "w").write("x")
        os.chmod(f, 0o600)
        assert bf.check_file_permission(f, "644") is True
        os.chmod(f, 0o666)
        assert bf.check_file_permission(f, "644") is False
        os.chmod(f, 0o644)
        assert bf.check_file_permission(f, "644") is True
        os.chmod(f, 0o640)
        assert bf.check_file_permission(f, "644") is True
        os.chmod(f, 0o755)
        assert bf.check_file_permission(f, "644") is False
    finally:
        shutil.rmtree(tmp)


def test_split_file_by_line_short_and_newline():
    """split_file_by_line 短行不崩/查最后一列(换行符偏差修复)。"""
    tmp = tempfile.mkdtemp()
    try:
        f = os.path.join(tmp, "passwd")
        open(f, "w").write(
            "root:x:0:0:root:/root:/bin/bash\n"
            "short:x:5\n"
            "\n"
            "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
        )
        assert bf.split_file_by_line(f, ":", "0", 2, 0) == ["root"]
        assert bf.split_file_by_line(f, ":", "5", 2, 0) == ["short"]
        # 查最后一列(带换行符场景)
        assert bf.split_file_by_line(f, ":", "/bin/bash", 6, 0) == ["root"]
        # 越界返回空
        assert bf.split_file_by_line(f, ":", "0", 10, 0) == []
    finally:
        shutil.rmtree(tmp)


def test_run_shell_first_safe_index():
    """run_shell_first 无输出/失败返回 default, 不 IndexError。"""
    from do_shell import run_shell_first
    assert run_shell_first("echo hello") == "hello"
    assert run_shell_first('printf "a\\nb\\nc\\n"') == "a"
    assert run_shell_first("true", default="DEFAULT") == "DEFAULT"
    assert run_shell_first("nonexistent_cmd_xyz 2>/dev/null", default="SAFE") == "SAFE"
    assert run_shell_first("true") == ""
