"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 快照系统: fix 前自动备份所有将修改的文件, 支持按快照精确还原
import json
import os
import shutil
import time
import socket

SNAPSHOT_ROOT = "/var/lib/security-baseline/snapshots"


def _snapshot_dir(snapshot_id):
    return os.path.join(SNAPSHOT_ROOT, snapshot_id)


def _meta_path(snapshot_id):
    return os.path.join(_snapshot_dir(snapshot_id), "meta.json")


def _files_dir(snapshot_id):
    return os.path.join(_snapshot_dir(snapshot_id), "files")


def new_snapshot_id():
    """生成快照 ID: 时间戳格式, 便于排序与阅读。"""
    return time.strftime("%Y%m%d-%H%M%S")


def create_snapshot(items, fix_ids, snapshot_id=None):
    """为即将执行的加固项创建快照。

    参数:
      items       catch_items() 返回的加固项字典
      fix_ids     本次将执行的加固项 id 列表
      snapshot_id 指定快照 ID, 默认按当前时间生成

    返回:
      (snapshot_id, backed_files): 快照 ID 与实际备份的文件路径列表;
      若没有需要备份的文件则 backed_files 为空列表(快照仍创建, 仅含元数据)。
    """
    if snapshot_id is None:
        snapshot_id = new_snapshot_id()
    files_dir = _files_dir(snapshot_id)
    os.makedirs(files_dir, exist_ok=True)

    backed_files = []
    for fid in fix_ids:
        if fid not in items:
            continue
        path = items[fid][0].path
        if not path or not os.path.exists(path):
            continue
        # 用文件路径的 md5 做子目录名, 避免不同加固项同名文件冲突
        import hashlib
        path_key = hashlib.md5(path.encode()).hexdigest()[:12]
        dest = os.path.join(files_dir, path_key + "_" + os.path.basename(path))
        shutil.copy2(path, dest)
        backed_files.append({"path": path, "snapshot_file": dest})

    meta = {
        "snapshot_id": snapshot_id,
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "hostname": socket.gethostname(),
        "fix_ids": fix_ids,
        "files": backed_files,
    }
    with open(_meta_path(snapshot_id), "w") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    return snapshot_id, backed_files


def list_snapshots():
    """列出所有快照, 按创建时间倒序返回 meta 字典列表。"""
    if not os.path.exists(SNAPSHOT_ROOT):
        return []
    result = []
    for sid in sorted(os.listdir(SNAPSHOT_ROOT), reverse=True):
        meta_file = _meta_path(sid)
        if os.path.exists(meta_file):
            try:
                with open(meta_file) as f:
                    result.append(json.load(f))
            except (json.JSONDecodeError, IOError):
                continue
    return result


def get_snapshot(snapshot_id):
    """获取指定快照的元数据; latest 表示最近一次。"""
    if snapshot_id == "latest":
        snaps = list_snapshots()
        if not snaps:
            return None
        return snaps[0]
    meta_file = _meta_path(snapshot_id)
    if not os.path.exists(meta_file):
        return None
    with open(meta_file) as f:
        return json.load(f)


def restore_snapshot(snapshot_id, dry_run=False):
    """还原指定快照: 把快照中的文件复制回原路径。

    参数:
      snapshot_id 快照 ID 或 "latest"
      dry_run     True 时只打印将还原的文件, 不真正复制

    返回:
      (restored_count, skipped_count, snapshot_meta)
    """
    meta = get_snapshot(snapshot_id)
    if meta is None:
        return 0, 0, None

    restored = 0
    skipped = 0
    for entry in meta.get("files", []):
        src = entry["snapshot_file"]
        dest = entry["path"]
        if not os.path.exists(src):
            skipped += 1
            continue
        if dry_run:
            print("[DRY-RUN] 将还原 %s -> %s" % (src, dest))
            restored += 1
            continue
        shutil.copy2(src, dest)
        restored += 1
    return restored, skipped, meta
