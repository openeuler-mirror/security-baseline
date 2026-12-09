"""定时任务与状态追踪测试: 调度存储/执行器/状态记录。"""
import os
import sys
import tempfile
import shutil
import time

_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _dirpath, _dirnames, _files in os.walk(_SRC):
    _dirnames[:] = [d for d in _dirnames if d != "__pycache__"]
    sys.path.insert(0, _dirpath)
import schedule_store as store
import state_tracker as st


def test_schedule_store_crud():
    """调度存储 CRUD: 新增/读取/取消/删除。"""
    tmp = tempfile.mkdtemp()
    store.SCHEDULE_DIR = os.path.join(tmp, "sched")
    store.SCHEDULE_FILE = os.path.join(tmp, "sched", "schedule.json")
    try:
        job = store.add_job("cancel", [1, 4], time.time() + 3600)
        assert job["status"] == "pending"
        assert len(store.load_jobs()) == 1
        assert store.cancel_job(job["job_id"]) is True
        assert store.get_job(job["job_id"])["status"] == "cancelled"
        assert store.remove_job(job["job_id"]) is True
        assert store.get_job(job["job_id"]) is None
    finally:
        shutil.rmtree(tmp)


def test_schedule_due_filter():
    """到期任务筛选: 未到期的不在内。"""
    tmp = tempfile.mkdtemp()
    store.SCHEDULE_DIR = os.path.join(tmp, "sched")
    store.SCHEDULE_FILE = os.path.join(tmp, "sched", "schedule.json")
    try:
        store.add_job("cancel", [], time.time() + 3600)  # 未来
        past = store.add_job("restore", [], time.time() - 10)  # 已到期
        due = store.due_jobs()
        assert len(due) == 1
        assert due[0]["job_id"] == past["job_id"]
    finally:
        shutil.rmtree(tmp)


def test_state_tracker_record():
    """状态追踪: 记录/累计/查询/清除。"""
    tmp = tempfile.mkdtemp()
    st.STATE_DIR = os.path.join(tmp, "st")
    st.STATE_FILE = os.path.join(tmp, "st", "state.json")
    try:
        st.record_fix(4, "snap-1", "success")
        st.record_fix(4, "snap-2", "success")
        s = st.get_item_state(4)
        assert s["fix_count"] == 2
        assert s["last_snapshot"] == "snap-2"
        assert st.items_needing_restore() == [4]
        assert st.clear_item_state(4) is True
        assert st.get_item_state(4) is None
    finally:
        shutil.rmtree(tmp)
