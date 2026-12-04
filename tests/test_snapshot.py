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
