"""快照系统测试: CAS 去重/轮转/还原/diff。"""
import os
import sys
import tempfile
import shutil
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "security-baseline"))
import snapshot as ss
from unittest.mock import MagicMock


def _setup():
    tmp = tempfile.mkdtemp()
    ss.SNAPSHOT_ROOT = os.path.join(tmp, "snaps")
    return tmp


def _mkitems(tmp, contents):
    files = {}
    items = {}
    for i, (name, content) in enumerate(contents.items(), 1):
        f = os.path.join(tmp, name)
        open(f, "w").write(content)
        m = MagicMock()
        m.path = f
        items[i] = [m, "ITEM%d" % i]
        files[i] = f
    return items, files


def test_snapshot_cas_dedup():
    """内容寻址去重: 同 basename 同内容去重; 跨文件同内容硬链接共享数据块。"""
    tmp = _setup()
    try:
        items, files = _mkitems(tmp, {"a.conf": "v1\n", "b.conf": "v1\n"})
        sid, backed = ss.create_snapshot(items, [1, 2], snapshot_id="s1")
        shared = os.listdir(ss._shared_dir())
        # 两个文件内容相同, 通过硬链接共享同一数据块(同一 inode)
        assert len(shared) == 2, shared  # 两个文件名(basename 不同), 但共享 inode
        inodes = {os.stat(os.path.join(ss._shared_dir(), n)).st_ino for n in shared}
        assert len(inodes) == 1, '同内容应硬链接共享 inode: %s' % inodes
    finally:
        shutil.rmtree(tmp)


def test_snapshot_rotation():
    """轮转保留最近 N 个快照。"""
    tmp = _setup()
    try:
        items, _ = _mkitems(tmp, {"a.conf": "v1\n"})
        for i in range(12):
            ss.create_snapshot(items, [1], snapshot_id="snap-%02d" % i)
        deleted = ss.rotate_snapshots(max_keep=10)
        assert len(deleted) == 2
        remaining = [s["snapshot_id"] for s in ss.list_snapshots()]
        assert len(remaining) == 10
        assert "snap-00" not in remaining
    finally:
        shutil.rmtree(tmp)


def test_snapshot_restore():
    """还原快照恢复文件内容。"""
    tmp = _setup()
    try:
        items, files = _mkitems(tmp, {"a.conf": "original\n"})
        ss.create_snapshot(items, [1], snapshot_id="s1")
        open(files[1], "w").write("MODIFIED\n")
        restored, skipped, meta = ss.restore_snapshot("s1")
        assert restored == 1
        assert open(files[1]).read() == "original\n"
    finally:
        shutil.rmtree(tmp)


def test_snapshot_diff():
    """两快照间 diff 标记差异/独有。"""
    tmp = _setup()
    try:
        items, files = _mkitems(tmp, {"a.conf": "v1\n", "b.conf": "x\n"})
        ss.create_snapshot(items, [1, 2], snapshot_id="s1")
        open(files[1], "w").write("v2\n")
        ss.create_snapshot(items, [1], snapshot_id="s2")
        entries = ss.diff_snapshots("s1", "s2")
        by_path = {e["path"]: e for e in entries}
        assert by_path[files[1]]["status"] == "有差异"
        assert by_path[files[2]]["status"] == "仅 s1 有"
    finally:
        shutil.rmtree(tmp)


def test_restore_rejects_tampered_src_outside_shared():
    """meta 中 snapshot_file 指向 _shared 外的系统文件时, 该条跳过不还原。"""
    tmp = _setup()
    try:
        items, files = _mkitems(tmp, {"a.conf": "original\n"})
        ss.create_snapshot(items, [1], snapshot_id="s1")
        # 篡改 meta: snapshot_file 指向系统文件(/etc/hostname 必存在)
        import json
        meta_file = ss._meta_path("s1")
        meta = ss.get_snapshot("s1")
        meta["files"][0]["snapshot_file"] = "/etc/hostname"
        with open(meta_file, "w") as f:
            json.dump(meta, f)
        restored, skipped, m = ss.restore_snapshot("s1")
        assert restored == 0, "篡改的 src 不应被还原"
        assert skipped == 1, "篡改的 src 应计入 skipped"
        # 目标文件内容未被覆盖
        assert open(files[1]).read() == "original\n"
    finally:
        shutil.rmtree(tmp)


def test_restore_rejects_dest_path_traversal():
    """meta 中 path 含 .. 穿越或相对路径时, 该条跳过不写入。"""
    tmp = _setup()
    try:
        items, files = _mkitems(tmp, {"a.conf": "original\n"})
        sid, backed = ss.create_snapshot(items, [1], snapshot_id="s1")
        real_src = backed[0]["snapshot_file"]
        import json
        meta_file = ss._meta_path("s1")
        meta = ss.get_snapshot("s1")
        meta["files"][0]["path"] = os.path.join(tmp, "..", "evil_escape.conf")
        with open(meta_file, "w") as f:
            json.dump(meta, f)
        restored, skipped, m = ss.restore_snapshot("s1")
        assert restored == 0, "含 .. 的 dest 不应被写入"
        assert skipped == 1, "含 .. 的 dest 应计入 skipped"
    finally:
        shutil.rmtree(tmp)


def test_restore_rejects_relative_dest():
    """meta 中 path 为相对路径时, 该条跳过不写入。"""
    tmp = _setup()
    try:
        items, files = _mkitems(tmp, {"a.conf": "original\n"})
        ss.create_snapshot(items, [1], snapshot_id="s1")
        import json
        meta_file = ss._meta_path("s1")
        meta = ss.get_snapshot("s1")
        meta["files"][0]["path"] = "relative/evil.conf"
        with open(meta_file, "w") as f:
            json.dump(meta, f)
        restored, skipped, m = ss.restore_snapshot("s1")
        assert restored == 0, "相对路径 dest 不应被写入"
        assert skipped == 1, "相对路径 dest 应计入 skipped"
    finally:
        shutil.rmtree(tmp)


def test_diff_rejects_snapshot_file_outside_shared():
    """meta 中 snapshot_file 指向 _shared 外文件时, diff 不读取其内容(标记为缺失)。"""
    tmp = _setup()
    try:
        items, files = _mkitems(tmp, {"a.conf": "v1\n"})
        ss.create_snapshot(items, [1], snapshot_id="s1")
        ss.create_snapshot(items, [1], snapshot_id="s2")
        import json
        meta_file = ss._meta_path("s1")
        meta = ss.get_snapshot("s1")
        meta["files"][0]["snapshot_file"] = "/etc/hostname"
        with open(meta_file, "w") as f:
            json.dump(meta, f)
        entries = ss.diff_snapshots("s1", "s2")
        by_path = {e["path"]: e for e in entries}
        # 篡改侧被视为缺失, 不读 /etc/hostname 内容
        assert by_path[files[1]]["status"] == "仅 s2 有"
        for e in entries:
            for line in e["diff"]:
                assert "/etc/hostname" not in str(line)
    finally:
        shutil.rmtree(tmp)
