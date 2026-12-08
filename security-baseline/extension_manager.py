"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 扩展加固项管理器: install/uninstall/modify 的统一后端。
#
# 扩展加固项三种形态(全部纳入 items.d 体系, 复用声明式引擎):
#   1. 声明式 JSON 模板(items.d/*.json) — 已有
#   2. Shell 脚本(items.d/*.sh)    — 本批次新增, 遵循语法规范
#   3. Python 类(items.d/*.py)     — 本批次新增, 遵循 BaseFix 协议
#
# 管理操作:
#   install    把扩展文件安装(复制)到 items.d, 安装前必须通过校验
#   uninstall  从 items.d 移除扩展文件
#   modify     修改已安装扩展(替换文件, 替换前必须通过校验)
#
# 校验规则见 item_validator.py, 不符合的一律拒绝加载/安装。
import os
import shutil

from item_template import TEMPLATE_DIRS

# 支持的扩展文件类型
EXTENSION_TYPES = (".json", ".sh", ".py")

# 安装目标目录(系统级, 与声明式模板一致)
INSTALL_DIR = TEMPLATE_DIRS[0]  # /etc/security-baseline/items.d


class ExtensionError(Exception):
    """扩展管理操作错误。"""

    pass


def detect_type(path):
    """识别扩展文件类型, 返回扩展名(.json/.sh/.py); 不支持则 None。"""
    ext = os.path.splitext(path)[1].lower()
    return ext if ext in EXTENSION_TYPES else None


def _atomic_copy(src, dest):
    """原子复制文件: 先复制到同目录临时文件(保留元数据)再 os.replace。

    防安装/修改扩展时中断(磁盘满/进程被杀)留下半个损坏扩展文件;
    os.replace 同文件系统下原子, 异常时清理临时文件。
    """
    import tempfile
    dir_name = os.path.dirname(os.path.abspath(dest))
    fd, tmp_path = tempfile.mkstemp(prefix=".ext-", dir=dir_name)
    try:
        os.close(fd)
        shutil.copy2(src, tmp_path)
        os.replace(tmp_path, dest)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def installed_extensions(install_dir=None):
    """列出已安装的扩展文件。

    返回 list[dict]: {name, path, type, size, mtime}
    """
    d = install_dir or INSTALL_DIR
    result = []
    if not os.path.isdir(d):
        return result
    for name in sorted(os.listdir(d)):
        ext = detect_type(name)
        if ext is None:
            continue
        path = os.path.join(d, name)
        try:
            st = os.stat(path)
        except OSError:
            continue
        result.append({
            "name": name,
            "path": path,
            "type": ext,
            "size": st.st_size,
            "mtime": st.st_mtime,
        })
    return result


def install_extension(src_path, install_dir=None, name=None):
    """安装扩展文件到 items.d。

    参数:
      src_path     源文件路径(.json/.sh/.py)
      install_dir  安装目录, 默认 INSTALL_DIR
      name         安装后的文件名, 默认取源文件名

    返回:
      安装后的目标路径

    注意: 调用方必须先通过 item_validator 校验再调本函数;
    本函数只做文件操作与冲突检查, 不做语法校验。
    """
    if not os.path.isfile(src_path):
        raise ExtensionError("源文件不存在: %s" % src_path)
    ext = detect_type(src_path)
    if ext is None:
        raise ExtensionError(
            "不支持的扩展类型(仅支持 %s): %s" % ("/".join(EXTENSION_TYPES), src_path))

    d = install_dir or INSTALL_DIR
    os.makedirs(d, exist_ok=True)
    dest_name = name or os.path.basename(src_path)
    # 路径卫生: 安装名只能是文件名, 不允许路径段(防 ../ 逃逸到安装目录外)
    if os.sep in dest_name or "/" in dest_name or dest_name in (".", ".."):
        raise ExtensionError("非法安装名(不允许路径): %s" % dest_name)
    # 目标文件名必须保留原扩展名(类型识别依赖)
    if detect_type(dest_name) != ext:
        dest_name = os.path.splitext(dest_name)[0] + ext
    dest = os.path.join(d, dest_name)
    # 规范化后二次确认目标仍在安装目录内(防御纵深)
    if not os.path.abspath(dest).startswith(os.path.abspath(d) + os.sep):
        raise ExtensionError("目标路径逃逸安装目录: %s" % dest_name)
    if os.path.exists(dest):
        raise ExtensionError(
            "目标已存在: %s (先用 --mode item-uninstall 卸载, 或用 item-modify 修改)" % dest)
    _atomic_copy(src_path, dest)
    # shell 脚本需要可执行权限
    if ext == ".sh":
        os.chmod(dest, 0o755)
    return dest


def uninstall_extension(name, install_dir=None):
    """从 items.d 卸载扩展文件。

    参数 name 可以是文件名(app.json)或不带扩展名的基名(app),
    基名匹配时会卸载所有同名不同扩展的文件。
    返回卸载的文件路径列表。
    """
    d = install_dir or INSTALL_DIR
    removed = []
    for entry in installed_extensions(d):
        base = os.path.splitext(entry["name"])[0]
        if entry["name"] == name or base == name:
            try:
                os.remove(entry["path"])
                removed.append(entry["path"])
            except OSError as e:
                raise ExtensionError("卸载失败: %s (%s)" % (entry["path"], e))
    if not removed:
        raise ExtensionError("未找到已安装的扩展: %s" % name)
    return removed


def modify_extension(name, src_path, install_dir=None):
    """修改已安装扩展: 用新文件替换旧文件。

    要求: 目标扩展必须已存在; 新文件类型必须与被替换的一致。
    返回替换后的目标路径。
    """
    d = install_dir or INSTALL_DIR
    ext = detect_type(src_path)
    if ext is None:
        raise ExtensionError(
            "不支持的扩展类型(仅支持 %s): %s" % ("/".join(EXTENSION_TYPES), src_path))
    if not os.path.isfile(src_path):
        raise ExtensionError("源文件不存在: %s" % src_path)

    # 定位已安装的目标文件
    dest = None
    for entry in installed_extensions(d):
        base = os.path.splitext(entry["name"])[0]
        if entry["name"] == name or base == name:
            if entry["type"] != ext:
                raise ExtensionError(
                    "类型不匹配: 已安装的是 %s, 新文件是 %s, 请先卸载再安装"
                    % (entry["type"], ext))
            dest = entry["path"]
            break
    if dest is None:
        raise ExtensionError(
            "未找到已安装的扩展: %s (用 --mode item-install 安装)" % name)
    _atomic_copy(src_path, dest)
    if ext == ".sh":
        os.chmod(dest, 0o755)
    return dest
