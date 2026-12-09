"""快照系统测试: CAS 去重/轮转/还原/diff。"""
import os
import sys
import tempfile
import shutil
import time

_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _dirpath, _dirnames, _files in os.walk(_SRC):
    _dirnames[:] = [d for d in _dirnames if d != "__pycache__"]
    sys.path.insert(0, _dirpath)
import snapshot as ss
from unittest.mock import MagicMock


def _setup():
    tmp = tempfile.mkdtemp()
    ss.SNAPSHOT_ROOT = os.path.join(tmp, "snaps")
    # 隔离自动轮转(0.1.1-11): 测试手动控制 rotate_snapshots 语义,
    # 把 backup.snapshot_keep 设为 0 禁用 create_snapshot 的自动轮转,
    # 避免自动轮转干扰测试对快照数量的预期
    try:
        import policy_config
        policy_config.POLICY_FILE = os.path.join(tmp, "policy.json")
        import json
        json.dump({"backup": {"snapshot_keep": 0}}, open(policy_config.POLICY_FILE, "w"))
        policy_config._POLICY_CACHE = None
    except Exception:
        pass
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


def _make_snapshot_with_file(tmp, sid, content):
    """辅助: 构造一个含一个文件引用的快照(meta + _shared 文件)。"""
    import json as _json
    shared_dir = ss._shared_dir()
    os.makedirs(shared_dir, exist_ok=True)
    os.makedirs(ss._snapshot_dir(sid), exist_ok=True)
    sf = os.path.join(shared_dir, "f-%s.conf" % sid)
    with open(sf, "w") as f:
        f.write(content)
    meta = {
        "snapshot_id": sid,
        "created_at": "2026-01-01 00:00:00",
        "files": [{"path": "/etc/x-%s.conf" % sid, "snapshot_file": sf}],
        "tags": [],
    }
    with open(ss._meta_path(sid), "w") as f:
        _json.dump(meta, f)
    return sf


def test_gc_removes_true_orphan():
    """GC 删除不被任何快照引用的孤儿文件(且文件足够旧)。"""
    tmp = _setup()
    try:
        sf = _make_snapshot_with_file(tmp, "s1", "v1\n")
        orphan = os.path.join(ss._shared_dir(), "orphan.conf")
        with open(orphan, "w") as f:
            f.write("orphan\n")
        # 把孤儿文件 mtime 改旧(>60s 窗口), 否则被创建窗口保护跳过
        old = time.time() - 120
        os.utime(orphan, (old, old))
        removed = ss._gc_shared_files()
        assert removed == 1, "应删除 1 个孤儿文件, 实际 %d" % removed
        assert not os.path.exists(orphan)
        assert os.path.exists(sf), "被引用文件不应被删"
    finally:
        shutil.rmtree(tmp)


def test_gc_skips_young_files():
    """创建窗口(60s)内的文件不删(防 create_snapshot 并发窗口误删)。"""
    tmp = _setup()
    try:
        os.makedirs(ss._shared_dir(), exist_ok=True)
        orphan = os.path.join(ss._shared_dir(), "young.conf")
        with open(orphan, "w") as f:
            f.write("young\n")
        removed = ss._gc_shared_files()
        assert removed == 0, "新文件在窗口期内不应被删, 实际删除 %d" % removed
        assert os.path.exists(orphan)
    finally:
        shutil.rmtree(tmp)


def test_gc_aborts_on_corrupt_meta():
    """meta 损坏时放弃整个 GC(防引用集不完整导致连锁删除)。"""
    tmp = _setup()
    try:
        sf = _make_snapshot_with_file(tmp, "s1", "v1\n")
        orphan = os.path.join(ss._shared_dir(), "orphan2.conf")
        with open(orphan, "w") as f:
            f.write("orphan\n")
        old = time.time() - 120
        os.utime(orphan, (old, old))
        # 制造一个损坏 meta 的快照目录
        bad_dir = ss._snapshot_dir("s-bad")
        os.makedirs(bad_dir, exist_ok=True)
        with open(ss._meta_path("s-bad"), "w") as f:
            f.write("{corrupted json,,")
        removed = ss._gc_shared_files()
        assert removed == 0, "meta 损坏时应放弃 GC, 实际删除 %d" % removed
        assert os.path.exists(orphan), "放弃 GC 时孤儿文件也保留(保守)"
        assert os.path.exists(sf)
    finally:
        shutil.rmtree(tmp)


def test_snapshot_dir_rejects_path_traversal():
    """snapshot_id 含路径穿越时抛 ValueError(防 delete rmtree 任意目录删除)。"""
    tmp = _setup()
    try:
        bad_ids = ["../etc", "../../etc/cron.d", "..", ".", "/etc/passwd",
                   "a/b", "a\\b", "....//etc"]
        for bad in bad_ids:
            raised = False
            try:
                ss._snapshot_dir(bad)
            except ValueError:
                raised = True
            assert raised, "非法 snapshot_id 应抛 ValueError: %r" % bad
    finally:
        shutil.rmtree(tmp)


def test_snapshot_dir_accepts_valid_ids():
    """合法快照 ID(时间戳格式/内部名)正常通过。"""
    tmp = _setup()
    try:
        for good in ("20261205-143000", "s1", "latest-backup", "_shared", "snap_001"):
            d = ss._snapshot_dir(good)
            assert d.endswith(good), "合法 ID 应正常拼接: %s" % good
    finally:
        shutil.rmtree(tmp)


def test_delete_snapshot_rejects_traversal_id():
    """delete_snapshot 传入穿越 ID 抛 ValueError(不执行 rmtree)。"""
    tmp = _setup()
    try:
        # 在快照根外建一个"受害者"目录, 若防护失效会被删
        victim = os.path.join(tmp, "victim_dir")
        os.makedirs(victim)
        raised = False
        try:
            ss.delete_snapshot("../victim_dir")
        except ValueError:
            raised = True
        assert raised, "delete_snapshot 应拒绝穿越 ID"
        assert os.path.exists(victim), "受害者目录不应被删除"
    finally:
        shutil.rmtree(tmp)
