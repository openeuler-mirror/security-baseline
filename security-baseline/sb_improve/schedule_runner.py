"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 调度执行器: 扫描到期的定时任务并实际执行。
#
# cancel 动作: 调用快照还原, 把目标加固项恢复到加固前状态
# restore 动作: 调用 fix 流程, 重新执行目标加固项
# 执行后更新任务状态与结果; 重复任务推进到下一个周期。
import time

import schedule_store as store
from log_setup import get_logger


def _execute_cancel(job, items, dry_run=False):
    """执行 cancel(取消加固): 还原快照到加固前状态。

    返回 (success, message)。
    """
    from snapshot import restore_snapshot

    snap_id = job.get("snapshot") or "latest"
    restored, skipped, meta = restore_snapshot(snap_id, dry_run=dry_run)
    if meta is None:
        return False, "快照 '%s' 不存在" % snap_id
    if dry_run:
        return True, "[DRY-RUN] 将用快照 %s 还原 %d 个文件" % (snap_id, restored)
    return True, "已用快照 %s 还原 %d 个文件(取消加固)" % (snap_id, restored)


def _execute_restore(job, items, dry_run=False):
    """执行 restore(恢复加固): 重新执行目标加固项的 fix。

    智能过滤: 当前已满足(check=True)的项跳过不执行, 只恢复
    真正不满足的项, 避免重复加固和无效操作。
    并行优化: 多于 1 个目标项时用 parallel_fix 并行执行提速。
    返回 (success, message)。
    """
    item_ids = job.get("item_ids") or []
    targets = item_ids if item_ids else sorted(items.keys())
    # 先 check 过滤出真正不满足的项
    real_targets = []
    skipped_satisfied = 0
    for fid in targets:
        if fid not in items:
            continue
        try:
            if items[fid][0].check():
                skipped_satisfied += 1
            else:
                real_targets.append(fid)
        except Exception:
            real_targets.append(fid)  # check 异常视为不满足, 尝试恢复

    if dry_run:
        msg = "[DRY-RUN] 将重新加固 %d 项" % len(real_targets)
        if skipped_satisfied:
            msg += ", 跳过已满足 %d 项" % skipped_satisfied
        return True, msg

    done = 0
    errors = []
    # 并行执行(多于 1 项时)
    if len(real_targets) > 1:
        try:
            from parallel_fix import parallel_fix
            pf_result = parallel_fix(items, real_targets, max_workers=4)
            done = len(pf_result.done)
            for fid, err, _ in pf_result.failed:
                errors.append("编号 %s: %s" % (fid, err))
        except Exception:
            # 并行异常回退串行
            for fid in real_targets:
                try:
                    items[fid][0].run()
                    done += 1
                except Exception as e:
                    errors.append("编号 %s: %s" % (fid, e))
    else:
        # 单项直接串行
        for fid in real_targets:
            try:
                items[fid][0].run()
                done += 1
            except Exception as e:
                errors.append("编号 %s: %s" % (fid, e))

    msg = "已重新加固 %d 项(恢复加固)" % done
    if skipped_satisfied:
        msg += ", 跳过已满足 %d 项" % skipped_satisfied
    if errors:
        return False, msg + ", 失败 %d 项: %s" % (len(errors), "; ".join(errors))
    return True, msg


def run_due_jobs(items, now=None, dry_run=False):
    """执行所有到期任务。

    参数:
      items    catch_items() 返回的加固项字典
      now      当前时间(epoch 秒), 默认 time.time()
      dry_run  只打印将执行的动作, 不真正执行/不更新状态

    返回:
      list[tuple(job, success, message)] 执行结果列表
    """
    logger = get_logger()
    jobs = store.due_jobs(now)
    results = []
    for job in jobs:
        job_id = job["job_id"]
        action = job.get("action")
        if dry_run:
            if action == store.ACTION_CANCEL:
                ok, msg = _execute_cancel(job, items, dry_run=True)
            else:
                ok, msg = _execute_restore(job, items, dry_run=True)
            results.append((job, ok, msg))
            continue

        if action == store.ACTION_CANCEL:
            ok, msg = _execute_cancel(job, items)
        elif action == store.ACTION_RESTORE:
            ok, msg = _execute_restore(job, items)
        else:
            ok, msg = False, "未知动作类型 '%s'" % action

        # 更新任务状态与结果 + 记录执行历史
        store.record_history(job, ok, msg)
        if ok:
            if job.get("repeat"):
                # 重复任务: 推进到下一个周期, 状态回 pending
                store.update_job(
                    job_id,
                    run_at=time.time() + job["repeat"],
                    result=msg,
                )
                logger.info("重复任务 %s 已执行并推进到下一周期: %s", job_id, msg)
            else:
                store.update_job(job_id, status=store.STATUS_DONE, result=msg)
                logger.info("任务 %s 执行成功: %s", job_id, msg)
        else:
            store.update_job(job_id, status=store.STATUS_FAILED, result=msg)
            logger.error("任务 %s 执行失败: %s", job_id, msg)
        results.append((job, ok, msg))
    return results
