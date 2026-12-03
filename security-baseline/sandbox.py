"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 模拟加固(sandbox): 把加固项的目标文件复制到测试目录,
# 所有修改发生在副本上, 不影响系统真实配置。
import os
import shutil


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
        """
        prepared = []
        for fid in ids:
            if fid not in items:
                continue
            item = items[fid][0]
            real_path = item.path
            if not real_path:
                continue
            sb_path = self.sandbox_path(real_path)
            os.makedirs(os.path.dirname(sb_path), exist_ok=True)
            if os.path.exists(real_path):
                shutil.copy2(real_path, sb_path)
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
        sb_content = []
        real_content = []
        if os.path.exists(fid_sb_path):
            with open(fid_sb_path, errors="replace") as f:
                sb_content = f.readlines()
        if os.path.exists(real):
            with open(real, errors="replace") as f:
                real_content = f.readlines()
        return list(difflib.unified_diff(
            real_content, sb_content,
            fromfile="真实:" + real, tofile="模拟:" + fid_sb_path, lineterm="",
        ))
