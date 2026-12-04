"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 加固项执行历史对比: 对比两次加固间的配置变化(哪些文件被改了、具体改了什么)。
#
# 数据来源: 快照系统(每次 fix 自动创建快照, 含修改前文件副本)。
# 对比方式: 两个快照间同一文件的 diff(unified_diff)。
import os
import time

import snapshot as ss


def _read_file_lines(path):
    """读取文件行列表, 不存在返回空列表。"""
    if not os.path.exists(path):
        return []
    with open(path, errors="replace") as f:
        return f.readlines()


def diff_two_snapshots(sid_a, sid_b, path=None):
    """对比两个快照间同一文件的差异。

    参数:
      sid_a  较早的快照 ID(或 latest 表示最近)
      sid_b  较晚的快照 ID
      path   可选, 只对比指定文件路径

    返回 list[dict]: 每个差异文件一条, 含 path/diff行/状态。
    """
    import difflib
    entries = ss.diff_snapshots(sid_a, sid_b)
    if entries is None:
        return None
    result = []
    for e in entries:
        if path and e["path"] != path:
            continue
        if e["status"] == "一致":
            continue
        result.append(e)
    return result


def diff_fix_with_baseline(snapshot_id, baseline_id=None):
    """对比某次加固快照与基线(加固前)的差异。

    参数:
      snapshot_id  加固后的快照 ID
      baseline_id  基线快照 ID(缺省用该快照前一个)

    返回 (entries, baseline_meta, snapshot_meta):
      entries       差异文件列表
      baseline_meta 基线快照元数据
      snapshot_meta 加固后快照元数据
    """
    snapshot_meta = ss.get_snapshot(snapshot_id)
    if snapshot_meta is None:
        return None, None, None

    # 找基线快照(该快照前一个)
    if baseline_id is None:
        all_snaps = ss.list_snapshots()
        baseline_meta = None
        for i, meta in enumerate(all_snaps):
            if meta["snapshot_id"] == snapshot_id and i + 1 < len(all_snaps):
                baseline_meta = all_snaps[i + 1]
                break
        if baseline_meta is None:
            return None, None, snapshot_meta
        baseline_id = baseline_meta["snapshot_id"]
    else:
        baseline_meta = ss.get_snapshot(baseline_id)
        if baseline_meta is None:
            return None, None, snapshot_meta

    entries = diff_two_snapshots(baseline_id, snapshot_id)
    return entries, baseline_meta, snapshot_meta


def format_diff_report(entries, title="配置变化对比"):
    """把差异条目格式化为可读报告(用于终端展示)。"""
    lines = []
    lines.append(title)
    lines.append("=" * 70)
    if not entries:
        lines.append("无差异(配置未变化)")
        return "\n".join(lines)
    for e in entries:
        lines.append("")
        lines.append("--- %s: %s ---" % (e["path"], e["status"]))
        for diff_line in e.get("diff", [])[:50]:  # 限制每个文件最多 50 行 diff
            lines.append(diff_line)
    return "\n".join(lines)
