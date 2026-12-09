"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 定时任务数据模型与持久化存储。
#
# 任务(job)定义:
#   job_id     唯一 ID(时间戳+序号生成)
#   action     动作类型: cancel(取消加固, 还原到加固前快照) / restore(恢复加固, 重新执行 fix)
#   item_ids   目标加固项 ID 列表, 空列表表示全部
#   run_at     执行时间(epoch 秒), 到期触发
#   snapshot   cancel 动作专用: 还原到哪个快照(默认 latest)
#   repeat     可选重复间隔(秒), 0/缺省表示一次性任务
#   created_at 创建时间(可读)
#   status     pending(待执行) / done(已执行) / failed(执行失败) / cancelled(已取消)
#   result     执行结果描述(done/failed 时填充)
import json
import os
import time
from config import CONFIG_DIR

SCHEDULE_DIR = CONFIG_DIR
SCHEDULE_FILE = os.path.join(SCHEDULE_DIR, "schedule.json")

# 任务状态
STATUS_PENDING = "pending"
STATUS_DONE = "done"
STATUS_FAILED = "failed"
STATUS_CANCELLED = "cancelled"

# 动作类型
ACTION_CANCEL = "cancel"    # 取消加固: 还原到加固前快照
ACTION_RESTORE = "restore"  # 恢复加固: 重新执行 fix

# 合法字段(用于 add 时过滤)
_JOB_FIELDS = (
    "job_id", "action", "item_ids", "run_at", "snapshot",
    "repeat", "created_at", "status", "result",
)


def _ensure_dir():
    os.makedirs(SCHEDULE_DIR, exist_ok=True)


def _new_job_id():
    """生成唯一任务 ID: 时间戳毫秒 + 随机后缀。"""
    import random
    return "job-%d-%04x" % (int(time.time() * 1000), random.randint(0, 0xFFFF))


def load_jobs():
    """加载全部任务, 返回 list[dict]。文件不存在/损坏返回空列表。"""
    if not os.path.exists(SCHEDULE_FILE):
        return []
    try:
        with open(SCHEDULE_FILE, encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, IOError, OSError):
        return []
    if not isinstance(data, list):
        return []
    return [j for j in data if isinstance(j, dict)]


def save_jobs(jobs):
    """持久化任务列表(原子写: 先写临时文件再替换)。"""
    _ensure_dir()
    tmp = SCHEDULE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(jobs, f, ensure_ascii=False, indent=2)
    os.replace(tmp, SCHEDULE_FILE)


def _sanitize_item_ids(item_ids):
    """清洗加固项 ID 列表: 只保留正整数, 其他类型静默丢弃。

    与 groups._sanitize_item_ids 同款数据卫生: 字符串/None/负数/bool
    元素原样持久化后与 items 字典(int 键)永不匹配, 任务执行时找不到项。
    """
    result = set()
    for iid in item_ids or []:
        if isinstance(iid, bool) or not isinstance(iid, int) or iid <= 0:
            continue
        result.add(iid)
    return sorted(result)


def add_job(action, item_ids, run_at, snapshot=None, repeat=0):
    """新增一个任务, 返回 job dict。

    参数:
      action    cancel / restore
      item_ids  加固项 ID 列表, 空列表表示全部
      run_at    执行时间(epoch 秒)
      snapshot  cancel 动作专用快照 ID
      repeat    重复间隔秒数, 0 表示一次性

    输入校验(修复校验缺口):
      run_at  必须为数字且 > 0(字符串 epoch 会在调度比较时 TypeError 崩调度器);
      repeat  必须为数字且 >= 0(负数间隔语义混乱, 会每轮疯转执行);
      item_ids 经 _sanitize_item_ids 清洗(防脏元素持久化后任务找不到项)。
    非法输入抛 ValueError(API 层已捕获转 400/500, CLI 层直接报错)。
    """
    if isinstance(run_at, bool) or not isinstance(run_at, (int, float)) or run_at <= 0:
        raise ValueError("非法 run_at: %r(必须为正数 epoch 秒)" % (run_at,))
    if isinstance(repeat, bool) or not isinstance(repeat, (int, float)) or repeat < 0:
        raise ValueError("非法 repeat: %r(必须为 >= 0 的秒数)" % (repeat,))
    jobs = load_jobs()
    job = {
        "job_id": _new_job_id(),
        "action": action,
        "item_ids": _sanitize_item_ids(item_ids),
        "run_at": run_at,
        "snapshot": snapshot,
        "repeat": int(repeat),
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "status": STATUS_PENDING,
        "result": "",
    }
    jobs.append(job)
    save_jobs(jobs)
    return job


def get_job(job_id):
    """按 ID 取任务, 不存在返回 None。"""
    for job in load_jobs():
        if job.get("job_id") == job_id:
            return job
    return None


def update_job(job_id, **changes):
    """更新任务字段, 返回是否找到并更新。"""
    jobs = load_jobs()
    for job in jobs:
        if job.get("job_id") == job_id:
            for key, value in changes.items():
                if key in _JOB_FIELDS:
                    job[key] = value
            save_jobs(jobs)
            return True
    return False


def cancel_job(job_id):
    """取消一个待执行任务(标记 cancelled), 返回是否成功。"""
    job = get_job(job_id)
    if job is None or job.get("status") != STATUS_PENDING:
        return False
    return update_job(job_id, status=STATUS_CANCELLED)


def remove_job(job_id):
    """彻底删除一个任务记录, 返回是否成功。"""
    jobs = load_jobs()
    remaining = [j for j in jobs if j.get("job_id") != job_id]
    if len(remaining) == len(jobs):
        return False
    save_jobs(remaining)
    return True


def due_jobs(now=None):
    """取到期待执行任务(pending 且 run_at <= now)。"""
    if now is None:
        now = time.time()
    return [
        j for j in load_jobs()
        if j.get("status") == STATUS_PENDING and j.get("run_at", 0) <= now
    ]


# ---- 任务执行历史 ----
HISTORY_FILE = os.path.join(SCHEDULE_DIR, "schedule_history.json")


def record_history(job, success, message):
    """记录一次任务执行历史(独立文件, 不覆盖任务列表)。

    与 update_job 更新任务状态互补: update_job 改任务当前状态,
    本函数把每次执行追加到历史文件, 供审计追溯任务执行轨迹。
    """
    _ensure_dir()
    history = []
    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, encoding="utf-8") as f:
                history = json.load(f)
            if not isinstance(history, list):
                history = []
        except (json.JSONDecodeError, IOError, OSError):
            history = []
    entry = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "job_id": job.get("job_id"),
        "action": job.get("action"),
        "item_ids": job.get("item_ids", []),
        "success": success,
        "message": message,
    }
    history.append(entry)
    # 轮转上限(修复历史文件无限增长): daemon 长期运行每天执行多次,
    # 历史 JSON 全量读-改-写, 不裁剪会越来越大(OOM 且读写越来越慢);
    # 与项目告警/性能历史同口径, 保留最近 500 条
    if len(history) > 500:
        history = history[-500:]
    tmp = HISTORY_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(history, f, ensure_ascii=False, indent=2)
    os.replace(tmp, HISTORY_FILE)


def load_history(limit=50):
    """读取任务执行历史(倒序, 最新在前)。"""
    if not os.path.exists(HISTORY_FILE):
        return []
    try:
        with open(HISTORY_FILE, encoding="utf-8") as f:
            history = json.load(f)
    except (json.JSONDecodeError, IOError, OSError):
        return []
    if not isinstance(history, list):
        return []
    return list(reversed(history))[:limit]
