"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 模拟加固(sandbox): 把加固项的目标文件复制到测试目录,
# 所有修改发生在副本上, 不影响系统真实配置。
import os
import shutil

# diff 读取行数上限(与 snapshot._read_text 同款内存防护):
# 目标文件可能是数百 MB 的日志, readlines() 全量读有 OOM 风险;
# diff 语义上展示前 N 行差异足够(超出部分标注截断)
_DIFF_MAX_LINES = 50000


def _read_lines_capped(path, max_lines=_DIFF_MAX_LINES):
    """读取文件行列表(带行数上限), 不存在返回空列表。

    超出上限时截断并在末尾追加标注行(让 diff 仍能显示前 N 行差异
    而非 OOM 崩溃)。
    """
    if not os.path.exists(path):
        return []
    lines = []
    with open(path, errors="replace") as f:
        for i, line in enumerate(f):
            if i >= max_lines:
                lines.append("... (文件超过 %d 行, 已截断防止内存溢出)\n" % max_lines)
                break
            lines.append(line)
    return lines


class Sandbox:
    """sandbox 路径管理: 真实路径 <-> sandbox 路径映射与文件初始化。

    用法:
      sb = Sandbox("/tmp/sbtest")
      sb.prepare_items(items, ids)   # 把加固项文件复制进 sandbox 并重定向 path
      ... 执行 fix/check ...
      sb.show_diff(id)               # 对比 sandbox 副本与真实文件差异
    """

    def __init__(self, root):
        self.root = os.path.abspath(root)
        # path 映射: sandbox路径 -> 原始真实路径 (用于 diff)
        self.mapping = {}

    def sandbox_path(self, real_path):
        """真实路径映射到 sandbox 内路径。"""
        return os.path.join(self.root, real_path.lstrip("/"))

    def prepare_items(self, items, ids):
        """把指定加固项的目标文件复制进 sandbox, 并把 item.path 重定向。

        返回成功准备的加固项 id 列表(文件不存在的项跳过但仍重定向,
        以便验证 append_line 等新建文件的行为)。

        多文件项(27/28 等 path 是 list): 取第一个文件作为 sandbox 副本
        (sandbox 只验证单项修改逻辑, 多文件项的其余文件不重定向;
        修复 'list' object has no attribute 'lstrip' 崩溃)。
        """
        prepared = []
        for fid in ids:
            if fid not in items:
                continue
            item = items[fid][0]
            real_path = item.path
            if not real_path:
                continue
            # 多文件项: path 是 list, 取第一个文件作为 sandbox 副本
            # (修复 AttributeError: 'list' object has no attribute 'lstrip')
            if isinstance(real_path, (list, tuple)):
                real_path = real_path[0] if real_path else None
                if not real_path:
                    continue
            sb_path = self.sandbox_path(real_path)
            os.makedirs(os.path.dirname(sb_path), exist_ok=True)
            if os.path.exists(real_path):
                # 权限容错: 非 root 读 /etc/shadow 等文件 Permission denied,
                # 跳过该文件不崩溃(sandbox 只验证能读的文件, 无权限的跳过)
                try:
                    shutil.copy2(real_path, sb_path)
                except (IOError, OSError, PermissionError):
                    continue
            self.mapping[sb_path] = real_path
            item.path = sb_path  # 重定向到 sandbox 副本
            prepared.append(fid)
        return prepared

    def diff(self, fid_sb_path):
        """对比 sandbox 副本与真实文件, 返回 unified diff 文本列表。"""
        import difflib
        real = self.mapping.get(fid_sb_path)
        if real is None:
            return ["(非 sandbox 管理文件: %s)" % fid_sb_path]
        sb_content = _read_lines_capped(fid_sb_path)
        real_content = _read_lines_capped(real)
        return list(difflib.unified_diff(
            real_content, sb_content,
            fromfile="真实:" + real, tofile="模拟:" + fid_sb_path, lineterm="",
        ))
