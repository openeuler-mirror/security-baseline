"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 快照系统: fix 前自动备份所有将修改的文件, 支持按快照精确还原
# 支持轮转(超过 max_snapshots 删除最旧)与内容去重(相同 hash 文件不重复复制)
import hashlib
import json
import os
import shutil
import tempfile
import time
import socket

SNAPSHOT_ROOT = "/var/lib/security-baseline/snapshots"
# 默认保留最近 10 个快照, 超过后删除最旧的
DEFAULT_MAX_SNAPSHOTS = 10


def _file_md5(path):
    m = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            m.update(chunk)
    return m.hexdigest()


def _atomic_json_dump(meta, path):
    """原子写入 meta.json: 先写同目录临时文件再 os.replace 改名。

    防止 meta 写入中断(磁盘满/进程被杀/断电)产生半个损坏 JSON,
    从源头杜绝 get_snapshot 读到损坏 meta 的可能;
    os.replace 同文件系统下原子, 异常时清理临时文件。
    """
    dir_name = os.path.dirname(os.path.abspath(path))
    fd, tmp_path = tempfile.mkstemp(prefix=".meta-", dir=dir_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _snapshot_dir(snapshot_id):
    """快照目录路径(集中路径安全校验)。

    snapshot_id 来自 API URL 路径段(DELETE /api/snapshots/{id}),
    未校验时 '../../../etc/cron.d' 会被 os.path.join 拼接,
    delete_snapshot 的 shutil.rmtree 删到快照根目录外(任意目录删除)。
    快照 ID 只允许时间戳格式与 _shared 等内部名(字母数字/连字符/下划线),
    拒绝路径分隔符与 .. 穿越段。
    """
    sid = str(snapshot_id)
    if not sid or sid in (".", "..") or "/" in sid or "\\" in sid \
            or ".." in sid.split("/") or sid.startswith("/"):
        raise ValueError("非法快照 ID(路径穿越): %r" % snapshot_id)
    # 二次防护: 规范化后必须仍在 SNAPSHOT_ROOT 内
    dest = os.path.realpath(os.path.join(SNAPSHOT_ROOT, sid))
    root_real = os.path.realpath(SNAPSHOT_ROOT)
    if dest != root_real and not dest.startswith(root_real + os.sep):
        raise ValueError("非法快照 ID(逃逸快照根目录): %r" % snapshot_id)
    return os.path.join(SNAPSHOT_ROOT, sid)


def _meta_path(snapshot_id):
    return os.path.join(_snapshot_dir(snapshot_id), "meta.json")


def _files_dir(snapshot_id):
    return os.path.join(_snapshot_dir(snapshot_id), "files")


def _shared_dir():
    """内容寻址共享存储区: 所有备份文件按内容 md5 存放于此,
    快照目录只存 meta.json。去重天然实现(同内容同路径),
    轮转删除快照目录不会误伤被其他快照引用的文件。"""
    return os.path.join(SNAPSHOT_ROOT, "_shared")


def _shared_path(path):
    """计算文件在共享区的路径。

    命名策略: <内容md5>_<basename>。内容相同但 basename 不同的文件
    各存一份(保留可读性); 同 basename 同内容的重复备份天然去重。
    同内容不同 basename 的跨文件去重由硬链接在写入时完成
    (_copy_dedup), 磁盘上只占一份数据块。
    """
    return os.path.join(
        _shared_dir(), _file_md5(path) + "_" + os.path.basename(path)
    )


def _copy_dedup(src, dest):
    """把 src 复制到 dest, 若共享区已存在同内容(同 md5 前缀)的文件
    则用硬链接代替真实拷贝, 实现跨文件内容去重(节省磁盘块)。"""
    md5_prefix = os.path.basename(dest).split("_")[0]
    shared = _shared_dir()
    if os.path.exists(shared):
        for name in os.listdir(shared):
            if name.startswith(md5_prefix + "_"):
                existing = os.path.join(shared, name)
                if existing != dest and os.path.isfile(existing):
                    try:
                        os.link(existing, dest)
                        return
                    except OSError:
                        break  # 跨文件系统不支持硬链接, 回退真实拷贝
    shutil.copy2(src, dest)


def new_snapshot_id():
    """生成快照 ID: 时间戳格式, 便于排序与阅读。

    同秒冲突防护(0.1.1-12 缺陷修复): 秒级时间戳在批量/脚本化调用时
    会同秒撞 ID, 第二个快照的 meta.json 覆盖第一个(快照静默丢失,
    实测同秒两次 create_snapshot 后只剩一份)。撞 ID 时自动追加
    -2/-3/... 序号后缀, 保持时间戳前缀不变(排序/阅读不受影响);
    无冲突时返回值与原实现完全一致(向后兼容, 不影响既有快照名)。
    """
    base = time.strftime("%Y%m%d-%H%M%S")
    sid = base
    n = 2
    # 仅在快照目录已存在(撞 ID)时才加后缀; 目录不存在(常态)直接返回
    while os.path.exists(os.path.join(SNAPSHOT_ROOT, sid)) and n < 1000:
        sid = "%s-%d" % (base, n)
        n += 1
    return sid


def create_snapshot(items, fix_ids, snapshot_id=None, tags=None):
    """为即将执行的加固项创建快照。

    参数:
      items       catch_items() 返回的加固项字典
      fix_ids     本次将执行的加固项 id 列表
      snapshot_id 指定快照 ID, 默认按当前时间生成
      tags        快照标签列表(如 ["pre-fix", "manual"]), 便于追溯与筛选

    返回:
      (snapshot_id, backed_files): 快照 ID 与备份文件信息列表;
      若没有需要备份的文件则 backed_files 为空列表(快照仍创建, 仅含元数据)。

    去重逻辑(内容寻址):
      备份文件统一存入 _shared/<内容md5>_<basename>, 相同内容的文件
      只保存一份物理副本; 快照 meta 记录引用路径。dedup=True 表示
      该文件内容已在共享区存在, 本次未重复写入。
    """
    if snapshot_id is None:
        snapshot_id = new_snapshot_id()
    # snapshot_id 路径卫生(防御纵深, 与 _snapshot_dir 校验配套):
    # 自定义 snapshot_id 含路径分隔符/穿越段时, _snapshot_dir 会抛
    # ValueError 崩(用户体验差), 提前友好提示
    sid_str = str(snapshot_id)
    if not sid_str or sid_str in (".", "..") or "/" in sid_str or "\\" in sid_str \
            or sid_str.startswith("/"):
        raise ValueError("非法快照 ID(含路径分隔符或穿越段): %r" % snapshot_id)
    os.makedirs(_snapshot_dir(snapshot_id), exist_ok=True)
    os.makedirs(_shared_dir(), exist_ok=True)

    # fix_ids 数据卫生(与 groups/schedule/templates 同款清洗):
    # 字符串/None/负数/bool 元素会静默跳过(快照不完整却报告成功),
    # 只保留正整数(去重排序), 其他类型静默丢弃
    clean_fix_ids = sorted({i for i in (fix_ids or [])
                            if not isinstance(i, bool) and isinstance(i, int) and i > 0})
    backed_files = []
    for fid in clean_fix_ids:
        if fid not in items:
            continue
        path = items[fid][0].path
        if not path or not os.path.exists(path):
            continue
        dest = _shared_path(path)
        if os.path.exists(dest):
            # 同内容文件已在共享区, 去重不复制
            backed_files.append({"path": path, "snapshot_file": dest, "dedup": True})
            continue
        _copy_dedup(path, dest)
        backed_files.append({"path": path, "snapshot_file": dest, "dedup": False})

    meta = {
        "snapshot_id": snapshot_id,
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "hostname": socket.gethostname(),
        # fix_ids 存清洗后的列表(与文件备份匹配): 原始列表含脏元素
        # (字符串/None/bool), meta 存原始值会让 fix-state/restore 读到
        # 与文件备份不匹配的 ID(快照元数据与实际备份不一致)
        "fix_ids": clean_fix_ids,
        "files": backed_files,
        "tags": tags or [],
        # 环境指纹: 还原时对比当前环境是否已变化, 变化则警告
        "env_fingerprint": _env_fingerprint(),
    }
    _atomic_json_dump(meta, _meta_path(snapshot_id))
    # 快照自动轮转(0.1.1-11 功能优化): 创建新快照后按 policy backup.snapshot_keep
    # 自动清理超出保留数的旧快照(baseline 标签的永不删, 防快照无限累积占磁盘);
    # keep=0 显式禁用自动轮转(测试/手动控制场景); 轮转失败不阻塞快照创建。
    try:
        from policy_config import get_policy
        keep = get_policy("backup.snapshot_keep", 10)
        if isinstance(keep, bool) or not isinstance(keep, (int, float)):
            keep = 10
        keep = int(keep)
        if keep > 0:  # keep>0 才自动轮转; 0=禁用(手动控制/测试隔离)
            keep = max(1, min(keep, 1000))
            rotate_snapshots(max_keep=keep)
    except Exception:
        pass
    return snapshot_id, backed_files


def _env_fingerprint():
    """采集当前环境指纹; env_check 不可用时返回空串不影响快照创建。"""
    try:
        import env_check
        return env_check.env_fingerprint(env_check.collect_env())
    except Exception:
        return ""


def mark_baseline(snapshot_id):
    """给快照打 baseline 标签(轮转时保留不删, 供 fix-history-diff 历史对比)。

    返回 (success, message)。
    """
    meta_file = _meta_path(snapshot_id)
    if not os.path.exists(meta_file):
        return False, "快照 '%s' 不存在" % snapshot_id
    try:
        with open(meta_file, encoding="utf-8") as f:
            meta = json.load(f)
        tags = meta.get("tags", [])
        if "baseline" not in tags:
            tags.append("baseline")
            meta["tags"] = tags
            _atomic_json_dump(meta, meta_file)
        return True, "快照 %s 已标记为基线(轮转时保留)" % snapshot_id
    except (json.JSONDecodeError, IOError, OSError) as e:
        return False, "标记失败: %s" % e


def unmark_baseline(snapshot_id):
    """移除快照的 baseline 标签(恢复参与轮转)。"""
    meta_file = _meta_path(snapshot_id)
    if not os.path.exists(meta_file):
        return False, "快照 '%s' 不存在" % snapshot_id
    try:
        with open(meta_file, encoding="utf-8") as f:
            meta = json.load(f)
        tags = meta.get("tags", [])
        if "baseline" in tags:
            tags.remove("baseline")
            meta["tags"] = tags
            _atomic_json_dump(meta, meta_file)
        return True, "快照 %s 已移除基线标签(恢复参与轮转)" % snapshot_id
    except (json.JSONDecodeError, IOError, OSError) as e:
        return False, "移除失败: %s" % e


def rotate_snapshots(max_keep=DEFAULT_MAX_SNAPSHOTS, max_age_days=None):
    """快照轮转: 保留最近 max_keep 个快照, 删除更旧的;
    可选按时间清理超过 max_age_days 天的快照; 并清理共享区孤儿文件。

    参数:
      max_keep       数量维度: 保留最近 N 个
      max_age_days   时间维度: 删除创建时间超过 N 天的快照(基于快照 ID 时间戳)

    返回删除的快照 ID 列表。快照目录只含 meta.json, 物理文件
    全部在共享区, 删除快照目录不影响其他快照。

    保留规则:
      带 "baseline" 标签的快照永远不被轮转删除(供 fix-history-diff
      历史对比保留基线), 其余按 max_keep/max_age_days 清理。

    模块层防护(防御纵深, 与 CLI 层钳制同口径):
      CLI 层已钳制 max_keep 1~1000 / max_age_days 1~3650, 但模块层
      被其他调用方(daemon/Web API/其他代码路径)直接调用时,
      max_keep=0 会删掉所有普通快照、max_age_days<=0 会删掉所有
      非 baseline 快照(备份全失); 模块层独立钳制防误伤。
    """
    # max_keep 模块层钳制(1~1000, 非法值回退默认): 0 删全部, 负数逻辑异常
    if isinstance(max_keep, bool) or not isinstance(max_keep, (int, float)) or max_keep <= 0:
        max_keep = DEFAULT_MAX_SNAPSHOTS
    max_keep = max(1, min(int(max_keep), 1000))
    # max_age_days 模块层钳制(1~3650, 非法值回退 None=不按时间清理):
    # 负数/0 会把所有快照当成"超过 N 天"删掉(备份全失)
    if max_age_days is not None:
        if isinstance(max_age_days, bool) or not isinstance(max_age_days, (int, float)) \
                or max_age_days <= 0 or max_age_days > 3650:
            max_age_days = None
        else:
            max_age_days = int(max_age_days)
    if not os.path.exists(SNAPSHOT_ROOT):
        return []
    all_ids = [
        d for d in sorted(os.listdir(SNAPSHOT_ROOT))
        if d != "_shared" and os.path.exists(_meta_path(d))
    ]
    # 分离带 baseline 标签的快照(保留不删)与普通快照(参与轮转)
    baseline_ids = []
    normal_ids = []
    for sid in all_ids:
        meta_file = _meta_path(sid)
        try:
            with open(meta_file) as f:
                meta = json.load(f)
            if "baseline" in meta.get("tags", []):
                baseline_ids.append(sid)
            else:
                normal_ids.append(sid)
        except (json.JSONDecodeError, IOError):
            normal_ids.append(sid)
    deleted = []

    # 时间维度: 清理超过 max_age_days 的普通快照(baseline 标签的不清理)
    if max_age_days is not None:
        cutoff = time.time() - max_age_days * 86400
        expired = []
        for sid in normal_ids:  # 只清理普通快照, baseline 标签的保留
            ts = _snapshot_timestamp(sid)
            if ts is not None and ts < cutoff:
                expired.append(sid)
        for sid in expired:
            shutil.rmtree(_snapshot_dir(sid), ignore_errors=True)
            deleted.append(sid)
        normal_ids = [s for s in normal_ids if s not in expired]

    # 数量维度: 保留最近 max_keep 个普通快照(baseline 标签的不参与计数)
    if len(normal_ids) > max_keep:
        to_delete = normal_ids[: len(normal_ids) - max_keep]
        for sid in to_delete:
            shutil.rmtree(_snapshot_dir(sid), ignore_errors=True)
            deleted.append(sid)

    # 清理共享区孤儿文件: 收集剩余快照(含 baseline 标签)的全部引用后比对
    if deleted:
        _gc_shared_files()
    return deleted


def _snapshot_timestamp(snapshot_id):
    """从快照 ID(YYYYmmdd-HHMMSS 格式)解析时间戳, 失败返回 None。"""
    try:
        return time.mktime(time.strptime(snapshot_id, "%Y%m%d-%H%M%S"))
    except (ValueError, TypeError):
        return None


def _gc_shared_files():
    """删除共享区中不再被任何快照引用的文件, 返回删除数。

    安全防护(修复两个真实数据损坏风险):
    1. meta 损坏防连锁删除: list_snapshots 对损坏 meta 静默跳过,
       其引用的共享文件会被误判为孤儿删除; 内容寻址去重下其他快照
       可能硬链接同一文件, 连锁导致完好快照无法还原。
       有任何 meta 无法解析时放弃本次 GC(引用集合不完整, 保守不删)。
    2. 创建窗口保护: create_snapshot 先写共享文件后写 meta,
       并发 GC 会在窗口期误删新快照的文件; mtime 过新的文件不删。
    """
    shared = _shared_dir()
    if not os.path.exists(shared):
        return 0
    # 防护 1: 预检全部 meta 可解析, 否则放弃 GC
    if os.path.exists(SNAPSHOT_ROOT):
        for sid in os.listdir(SNAPSHOT_ROOT):
            if sid == "_shared":
                continue
            meta_file = _meta_path(sid)
            if not os.path.exists(meta_file):
                continue
            try:
                with open(meta_file) as f:
                    json.load(f)
            except (json.JSONDecodeError, IOError, OSError):
                return 0
    referenced = set()
    for meta in list_snapshots():
        for entry in meta.get("files", []):
            sf = entry.get("snapshot_file")
            if sf:
                referenced.add(os.path.abspath(sf))
    removed = 0
    now = time.time()
    for name in os.listdir(shared):
        fp = os.path.join(shared, name)
        if os.path.abspath(fp) in referenced or not os.path.isfile(fp):
            continue
        # 防护 2: 创建窗口(60s)内的文件不删
        try:
            if now - os.path.getmtime(fp) < 60:
                continue
        except OSError:
            continue
        try:
            os.remove(fp)
            removed += 1
        except OSError:
            pass
    return removed


def list_snapshots(tag=None):
    """列出所有快照, 按创建时间倒序返回 meta 字典列表。

    参数 tag: 只返回包含指定标签的快照(缺省返回全部)。
    """
    if not os.path.exists(SNAPSHOT_ROOT):
        return []
    result = []
    for sid in sorted(os.listdir(SNAPSHOT_ROOT), reverse=True):
        meta_file = _meta_path(sid)
        if os.path.exists(meta_file):
            try:
                with open(meta_file) as f:
                    meta = json.load(f)
            except (json.JSONDecodeError, IOError):
                continue
            if tag is not None and tag not in meta.get("tags", []):
                continue
            result.append(meta)
    return result


def diff_snapshots(sid_a, sid_b):
    """对比两个快照间同一原始路径的文件内容差异。

    返回 list[dict]: 每个共同 path 一条, 含 path/diff行/是否一致。
    sid_a/sid_b 可为快照 ID 或 "latest"。
    """
    meta_a = get_snapshot(sid_a)
    meta_b = get_snapshot(sid_b)
    if meta_a is None or meta_b is None:
        return None
    files_a = {f["path"]: f["snapshot_file"] for f in meta_a.get("files", [])}
    files_b = {f["path"]: f["snapshot_file"] for f in meta_b.get("files", [])}

    # 路径安全校验(与 restore_snapshot 同款): snapshot_file 必须在
    # 快照 _shared 目录内, 防篡改 meta 通过 diff 读取任意系统文件内容
    shared_root = os.path.realpath(os.path.join(SNAPSHOT_ROOT, "_shared"))

    def _safe_snapshot_file(sf):
        if sf is None:
            return None
        real = os.path.realpath(sf)
        if real == shared_root or real.startswith(shared_root + os.sep):
            return sf
        return None

    import difflib
    result = []
    for path in sorted(set(files_a) | set(files_b)):
        entry = {"path": path, "status": "", "diff": []}
        fa = _safe_snapshot_file(files_a.get(path))
        fb = _safe_snapshot_file(files_b.get(path))
        if fa is None:
            entry["status"] = "仅 %s 有" % sid_b
        elif fb is None:
            entry["status"] = "仅 %s 有" % sid_a
        else:
            # 先用文件大小预判(性能+正确性双赢):
            # - 大小不同: 直接报"有差异"(不用读内容, 避免大文件读取;
            #   且修复截断副作用: 超上限文件追加内容被截断后误报"一致")
            # - 大小相同: 读内容比较(可能截断, 但内容级一致才算真一致)
            size_a = os.path.getsize(fa) if os.path.exists(fa) else -1
            size_b = os.path.getsize(fb) if os.path.exists(fb) else -1
            if size_a != size_b:
                entry["status"] = "有差异"
                entry["diff"] = ["(文件大小不同: %d 字节 -> %d 字节, 内容有差异)" % (size_a, size_b)]
            else:
                ca = _read_text(fa)
                cb = _read_text(fb)
                if ca == cb:
                    entry["status"] = "一致"
                else:
                    entry["status"] = "有差异"
                    entry["diff"] = list(difflib.unified_diff(
                        ca, cb, fromfile=sid_a, tofile=sid_b, lineterm=""))
        result.append(entry)
    return result


# 快照 diff 单文件读取行数上限: 超大文件(如 /var/log/messages 几十 MB)全量
# readlines() 会把整个文件读进内存, diff 两个快照时内存爆掉(OOM 风险);
# 超过上限截断并标注(快照文件是配置备份, 通常远小于此上限, 日志类才触发)
_DIFF_READ_MAX_LINES = 50000


def _read_text(path, max_lines=_DIFF_READ_MAX_LINES):
    """读取文件内容为行列表(快照 diff 用), 超行数上限截断并标注。

    内存保护(修复大文件全量读 OOM 风险): readlines() 把整个文件读进内存,
    超大日志文件 diff 时内存爆掉; 限制 max_lines 行, 超出截断并在末尾
    追加标注行(让 diff 仍能显示前 N 行差异而非 OOM 崩溃)。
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


def export_snapshot(snapshot_id, dest_path=None):
    """导出快照为单个 tar.gz 归档(0.1.1-12 功能拓展, 跨机迁移/离线归档)。

    参数:
      snapshot_id  快照 ID
      dest_path    输出文件路径; 缺省 <cwd>/snapshot-<id>.tar.gz

    返回 (success, path_or_error, file_count)。

    归档结构(自包含, 导入端不依赖原机任何状态):
      meta.json            快照元数据(与 _meta_path 同格式, 原样打包)
      files/<共享区名>     meta.files 里引用的每个物理文件
    引用缺失(共享区文件被外部误删)不致命: 跳过并在 meta 导出清单里
    记 missing, 导入端按缺失处理(该文件不可还原, 其余正常)。
    """
    import tarfile
    sid = str(snapshot_id)
    meta_file = _meta_path(sid)  # 含 snapshot_id 路径安全校验
    if not os.path.exists(meta_file):
        return False, "快照不存在: %s" % sid, 0
    try:
        with open(meta_file, encoding="utf-8") as f:
            meta = json.load(f)
    except (json.JSONDecodeError, IOError, OSError) as e:
        return False, "读取快照元数据失败: %s" % e, 0
    if dest_path is None:
        dest_path = os.path.join(os.getcwd(), "snapshot-%s.tar.gz" % sid)
    # 先扫描缺失文件(一次遍历), 再一次写归档(避免写两遍 tar)
    missing = []
    present = []  # (entry, snap_file) 引用完好的文件
    for entry in meta.get("files", []):
        if not isinstance(entry, dict):
            continue
        snap_file = entry.get("snapshot_file", "")
        if not snap_file or not os.path.exists(snap_file):
            missing.append(entry.get("path", snap_file))
        else:
            present.append((entry, snap_file))
    file_count = len(present)
    try:
        # tmp+rename 原子产出(防导出中断留半截 .tar.gz 被当成完整归档)
        dest_dir = os.path.dirname(os.path.abspath(dest_path)) or "."
        os.makedirs(dest_dir, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".snap-export-", suffix=".tar.gz", dir=dest_dir)
        os.close(fd)
        # 归档内 meta 副本附加导出清单(原 meta.json 不改动)
        export_meta = dict(meta)
        if missing:
            export_meta["_export_missing"] = missing
        meta_tmp = meta_file + ".exporttmp"
        with tarfile.open(tmp_path, "w:gz") as tar:
            _atomic_json_dump(export_meta, meta_tmp)
            try:
                tar.add(meta_tmp, arcname="meta.json")
            finally:
                try:
                    os.remove(meta_tmp)
                except OSError:
                    pass
            for _entry, snap_file in present:
                # arcname 只取共享区 basename(md5_原名), 不带宿主绝对路径
                tar.add(snap_file, arcname="files/" + os.path.basename(snap_file))
        os.replace(tmp_path, dest_path)
    except (IOError, OSError, tarfile.TarError) as e:
        try:
            os.remove(tmp_path)
        except (OSError, UnboundLocalError):
            pass
        return False, "导出快照失败: %s" % e, 0
    # 审计日志
    try:
        import audit_log
        detail = "导出快照 %s (%d 个文件" % (sid, file_count)
        if missing:
            detail += ", %d 个缺失" % len(missing)
        audit_log.record("export_snapshot", 0, "success", detail=detail + ")")
    except Exception:
        pass
    return True, dest_path, file_count


def import_snapshot(src_path, new_id=None, overwrite=False):
    """从 tar.gz 归档导入快照(0.1.1-12 功能拓展, 跨机迁移/离线还原)。

    参数:
      src_path   归档文件路径
      new_id     导入后的快照 ID; 缺省沿用归档内 meta.snapshot_id,
                 冲突时自动加 -imported-N 后缀
      overwrite  True 时同 ID 快照被覆盖(危险, 显式开启)

    返回 (success, snapshot_id_or_error, restored_file_count)。

    安全防线(导入不受信归档):
      1. tar 成员逐个校验, 拒绝绝对路径/../ 穿越/符号链接(防写宿主任意文件);
         硬链接成员仅当其指向归档内已提取的 files/* 成员时才允许
         (源环境硬链接去重会导致 tar 以此形式存储同内容文件, 自包含安全);
      2. meta.json 必须含合法 snapshot_id / files 列表;
      3. 文件只写共享区(_shared), meta 只写快照目录, 不经调用方拼路径;
      4. 归档内文件与共享区现有内容冲突时: 同 md5 天然去重, 不同内容
         不该发生(文件名即内容 md5), 发生后以归档为准并记录。
    """
    import tarfile
    if not os.path.exists(src_path):
        return False, "归档文件不存在: %s" % src_path, 0
    try:
        tar = tarfile.open(src_path, "r:gz")
    except (IOError, OSError, tarfile.TarError) as e:
        return False, "打开归档失败: %s" % e, 0
    with tar:
        # 1. 找 meta.json(必须在归档根)
        try:
            meta_member = tar.getmember("meta.json")
        except KeyError:
            return False, "非法快照归档: 缺少 meta.json", 0
        fobj = tar.extractfile(meta_member)
        try:
            meta = json.loads(fobj.read().decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            return False, "归档内 meta.json 解析失败: %s" % e, 0
        if not isinstance(meta, dict) or not meta.get("snapshot_id"):
            return False, "归档内 meta.json 缺少 snapshot_id", 0
        # 2. 确定导入后的快照 ID(冲突自动加后缀)
        sid = str(new_id or meta["snapshot_id"])
        try:
            _snapshot_dir(sid)  # 路径安全校验
        except ValueError as e:
            return False, str(e), 0
        if os.path.exists(_meta_path(sid)) and not overwrite:
            n = 1
            base = sid
            while os.path.exists(_meta_path(sid)) and n < 100:
                sid = "%s-imported-%d" % (base, n)
                n += 1
        # 3. 白名单提取 files/ 成员到共享区(防路径穿越: 逐成员校验)
        restored = 0
        dedup_map = {}  # 共享区绝对路径 -> True 表示已存在复用(去重)
        md5_map = {}  # 归档内 files/<名> -> 共享区绝对路径
        os.makedirs(_shared_dir(), exist_ok=True)
        for member in tar.getmembers():
            name = member.name
            if not name.startswith("files/"):
                continue  # 只认 meta.json 与 files/*
            # 规范化后必须仍以 files/ 开头(实测修复: files/../../etc/pwned
            # 会被 basename 抹掉穿越段当成合法文件收进共享区, 虽未逃逸到
            # 共享区外(防线 2 兜底), 但带穿越段的成员名语义上即非法, 直接拒)
            if not os.path.normpath(name).startswith("files/"):
                return False, "归档文件路径含穿越段: %r" % name, 0
            base = os.path.basename(name)
            if not base or base in (".", "..") or "/" in base or "\\" in base:
                return False, "归档含非法文件名: %r" % name, 0
            dest = os.path.join(_shared_dir(), base)
            # 二次防护: 规范化必须仍在共享区内
            dest_real = os.path.realpath(dest)
            if not dest_real.startswith(os.path.realpath(_shared_dir()) + os.sep):
                return False, "归档文件路径逃逸共享区: %r" % name, 0
            if member.issym():
                continue  # 符号链接一律拒绝(可指向宿主任意文件)
            if member.islnk():
                # 硬链接成员(实测: 源环境硬链接去重的快照导出后, tar 会把
                # 同 inode 文件存为 LNKTYPE 而非普通文件, 全部跳过会导致丢文件):
                # 仅当指向归档内已提取的 files/* 成员时, 用硬链接/拷贝复现;
                # 指向归档外或尚未提取的成员(乱序/伪造)一律跳过
                norm = os.path.normpath(member.linkname or "")
                target = md5_map.get(norm)
                if target and os.path.exists(target):
                    if not os.path.exists(dest):
                        try:
                            os.link(target, dest)
                        except OSError:
                            shutil.copy2(target, dest)
                    md5_map[name] = dest
                    restored += 1
                continue
            if not member.isfile():
                continue  # 其他特殊成员(fifo/设备/目录)拒绝
            src_f = tar.extractfile(member)
            if src_f is None:
                continue
            # 写共享区(已存在同 md5 文件则复用去重; 文件名即内容 md5,
            # 不同内容不会撞名, 真撞了以归档内容为准)
            if os.path.exists(dest):
                md5_map[name] = dest
                dedup_map[dest] = True
                continue
            try:
                with open(dest, "wb") as out:
                    shutil.copyfileobj(src_f, out)
                os.chmod(dest, 0o600)
            except (IOError, OSError) as e:
                return False, "写入共享区失败: %s" % e, 0
            md5_map[name] = dest
            restored += 1
        # 4. 重写 meta.files 的 snapshot_file 指向本机共享区路径
        files = []
        for entry in meta.get("files", []):
            if not isinstance(entry, dict):
                continue
            arc_name = "files/" + os.path.basename(entry.get("snapshot_file", ""))
            if arc_name in md5_map:
                files.append({
                    "path": entry.get("path", ""),
                    "snapshot_file": md5_map[arc_name],
                    "dedup": dedup_map.get(md5_map[arc_name], False),
                })
        new_meta = {
            "snapshot_id": sid,
            "created_at": meta.get("created_at", time.strftime("%Y-%m-%d %H:%M:%S")),
            "hostname": meta.get("hostname", ""),
            "fix_ids": [i for i in meta.get("fix_ids", [])
                        if not isinstance(i, bool) and isinstance(i, int) and i > 0],
            "files": files,
            "tags": list(meta.get("tags", [])) + ["imported"],
            "env_fingerprint": meta.get("env_fingerprint", ""),
            "imported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "imported_from": os.path.basename(src_path),
        }
        if meta.get("_export_missing"):
            new_meta["import_missing"] = meta["_export_missing"]
        os.makedirs(_snapshot_dir(sid), exist_ok=True)
        _atomic_json_dump(new_meta, _meta_path(sid))
    # 审计日志
    try:
        import audit_log
        audit_log.record("import_snapshot", 0, "success",
                         detail="导入快照 %s (%d 个文件, 来自 %s)" % (
                             sid, restored, os.path.basename(src_path)))
    except Exception:
        pass
    return True, sid, restored


def delete_snapshot(snapshot_id):
    """删除指定快照并清理其引用的孤儿共享文件。

    返回 (deleted, gc_removed): 是否删除了快照, 及清理掉的孤儿文件数。
    snapshot_id 为 "latest" 时删除最近一次快照。
    """
    if snapshot_id == "latest":
        snaps = list_snapshots()
        if not snaps:
            return False, 0
        snapshot_id = snaps[0]["snapshot_id"]
    sdir = _snapshot_dir(snapshot_id)
    if not os.path.exists(sdir):
        return False, 0
    shutil.rmtree(sdir, ignore_errors=True)
    gc_removed = _gc_shared_files()
    # 高危操作告警(0.1.1-12 功能拓展): 快照被删除立即通知运维
    # (生产系统快照是回滚保障, 被删除需知晓); 告警失败不阻断删除结果
    try:
        from sysadmin import trigger_alert
        trigger_alert("snapshot_change",
                      "快照已删除: %s" % snapshot_id,
                      "快照 %s 已被删除(清理孤儿文件 %d 个)。\n\n快照是系统回滚保障, 删除后无法恢复到该时点。若非本人操作请排查。" % (
                          snapshot_id, gc_removed),
                      source="snapshot")
    except Exception:
        pass
    return True, gc_removed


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
    # meta 文件损坏时返回 None(与文件不存在行为一致),
    # 防止 JSONDecodeError 崩掉 restore_snapshot/diff_snapshots 等调用方
    try:
        with open(meta_file) as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError, OSError):
        return None


def update_snapshot_meta(snapshot_id, tags=None, note=None):
    """更新快照的标签与备注(0.1.1-12 功能拓展, 高危操作记录审计日志)。

    场景: 快照多了分不清用途(哪个是"加固前"/"上线前"/"实验"), 加备注与
    调整标签便于追溯; 标签也影响轮转保留(基线标签快照不被自动删除)。

    参数:
      tags   标签列表(传 None 表示不修改现有标签);
      note   备注文本(传 None 表示不修改; 传 "" 清空备注; 上限 500 字符防滥用)。
    返回 (success, message)。快照不存在返回 (False, ...); 只更新 meta.json
    不动备份文件本身(备份是只读的回滚保障)。
    """
    meta = get_snapshot(snapshot_id)
    if meta is None:
        return False, "快照不存在: %s" % snapshot_id
    # 标签更新(校验为字符串列表, 每个标签上限 64 字符, 最多 20 个)
    if tags is not None:
        if not isinstance(tags, list):
            return False, "tags 必须是列表"
        clean_tags = []
        for t in tags:
            if not isinstance(t, str):
                continue
            t = t.strip()
            if not t or len(t) > 64:
                continue
            clean_tags.append(t)
            if len(clean_tags) >= 20:
                break
        meta["tags"] = clean_tags
    # 备注更新(字符串, 上限 500 字符防 meta 臃肿; 空字符串表示清空)
    if note is not None:
        if not isinstance(note, str):
            return False, "note 必须是字符串"
        meta["note"] = note[:500]
    _atomic_json_dump(meta, _meta_path(snapshot_id))
    # 审计日志(高危操作: 快照元数据变更, 失败不阻断)
    try:
        import audit_log
        parts = []
        if tags is not None:
            parts.append("tags=%s" % ",".join(meta["tags"]))
        if note is not None:
            parts.append("note=%s" % (note[:40] + "..." if len(note) > 40 else note))
        audit_log.record("update_snapshot_meta", 0, "success",
                         detail="快照 %s: %s" % (snapshot_id, "; ".join(parts)))
    except Exception:
        pass
    return True, "快照 %s 元数据已更新" % snapshot_id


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

    shared_root = os.path.realpath(os.path.join(SNAPSHOT_ROOT, "_shared"))
    restored = 0
    skipped = 0
    for entry in meta.get("files", []):
        src = entry["snapshot_file"]
        dest = entry["path"]
        # 路径安全校验(防 meta 被篡改导致任意文件读/写):
        # 1. src 必须在快照 _shared 目录内(防读任意系统文件)
        # 2. dest 必须为绝对路径且不含 .. 穿越(防写任意位置)
        src_real = os.path.realpath(src)
        if not (src_real == shared_root or src_real.startswith(shared_root + os.sep)):
            skipped += 1
            continue
        if not os.path.isabs(dest) or ".." in dest.split(os.sep):
            skipped += 1
            continue
        if not os.path.exists(src):
            skipped += 1
            continue
        if dry_run:
            print("[DRY-RUN] 将还原 %s -> %s" % (src, dest))
            restored += 1
            continue
        # 父目录兜底创建(防目标路径所在目录已被删除导致 copy2 失败);
        # 单文件失败容错(权限/磁盘满): 记入 skipped 继续还原其余文件,
        # 避免一个失败崩掉整个还原循环(系统处于还了一半的不一致状态)
        try:
            dest_dir = os.path.dirname(dest)
            if dest_dir:
                os.makedirs(dest_dir, exist_ok=True)
            shutil.copy2(src, dest)
        except (IOError, OSError, shutil.Error) as e:
            print("[还原跳过] %s -> %s 失败: %s" % (src, dest, e))
            skipped += 1
            continue
        restored += 1
    # 高危操作告警(0.1.1-12 功能拓展): 快照还原(回滚系统到历史时点)立即通知运维;
    # 告警失败不阻断还原结果(还原已完成, 告警只是通知)
    if not dry_run and restored > 0:
        try:
            from sysadmin import trigger_alert
            trigger_alert("snapshot_change",
                          "快照已还原: %s" % snapshot_id,
                          "系统已回滚到快照 %s 的状态。\n\n还原文件 %d 个, 跳过 %d 个。系统配置已变更, 请确认这是预期操作。" % (
                              snapshot_id, restored, skipped),
                          source="snapshot")
        except Exception:
            pass
    return restored, skipped, meta
