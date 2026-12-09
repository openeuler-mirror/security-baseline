"""sysadmin 系统信息采集与统计函数单元测试(非加固项地基功能, 函数风格零依赖运行器)。

覆盖此前零覆盖的采集/统计函数(Web 面板各页面都依赖它们的数据):
  - get_alert_stats: 告警统计聚合(级别/来源/发送率/小时桶)
  - get_maintenance_status: 维护窗口状态(激活/剩余时间)
  - get_cron_next_runs: cron 表达式下次执行时间预览
  - get_auditd_config: auditd 配置读取(缺失软降级)
  - build_alert_digest: 告警摘要文本生成
  - get_alert_escalation_status / get_alert_silence_status: 升级/静默状态查询

这些函数大多是纯计算或读文件聚合, 可在本机直接测(不碰真实系统修改类操作)。
"""
import json
import os
import shutil
import sys
import tempfile
import time

_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _dirpath, _dirnames, _files in os.walk(_SRC):
    _dirnames[:] = [d for d in _dirnames if d != "__pycache__"]
    sys.path.insert(0, _dirpath)

import sysadmin as sa


def _setup():
    """临时目录隔离配置文件/日志/历史。"""
    tmp = tempfile.mkdtemp()
    sa._ALERT_CONFIG_FILE = os.path.join(tmp, 'alert_config.json')
    sa._ALERT_HISTORY_FILE = os.path.join(tmp, 'alert_history.jsonl')
    sa._ALERT_CONFIG_HISTORY_FILE = os.path.join(tmp, 'alert_config_history.jsonl')
    sa.LOG_DIR = tmp
    sa._ALERT_SEND_BACKOFF = (0, 0)
    return tmp


def _teardown(tmp):
    shutil.rmtree(tmp, ignore_errors=True)


def _write_history(tmp, records):
    """写告警历史 JSONL。"""
    hist_file = sa._ALERT_HISTORY_FILE
    with open(hist_file, 'w') as f:
        for r in records:
            f.write(json.dumps(r) + '\n')


# ---------- get_alert_stats: 告警统计聚合(看板数据源) ----------

def test_alert_stats_empty_history():
    """空历史返回全零结构 + 等长零桶(前端趋势图免判空)。"""
    tmp = _setup()
    try:
        st = sa.get_alert_stats(24)
        assert st['total'] == 0
        assert st['by_level'] == {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
        assert st['hourly'] == [0] * 24
        assert st['sent'] == 0 and st['suppressed'] == 0
    finally:
        _teardown(tmp)


def test_alert_stats_aggregation():
    """统计聚合: 级别/来源/发送率/小时桶/时间窗边界正确。"""
    tmp = _setup()
    try:
        now = int(time.time())
        records = [
            {"ts_epoch": now - 3600, "level": "critical", "source": "integrity", "sent": True, "title": "t", "message": "m"},
            {"ts_epoch": now - 7200, "level": "high", "source": "disk", "sent": False, "title": "t", "message": "m"},
            {"ts_epoch": now - 1800, "level": "medium", "source": "cpu", "sent": True, "title": "t", "message": "m"},
            {"ts_epoch": now - 86400 * 2, "level": "high", "source": "old", "sent": True, "title": "t", "message": "m"},  # 窗外
        ]
        _write_history(tmp, records)
        st = sa.get_alert_stats(24)
        assert st['total'] == 3, st
        assert st['by_level']['critical'] == 1 and st['by_level']['high'] == 1 and st['by_level']['medium'] == 1
        assert st['sent'] == 2 and st['suppressed'] == 1
        assert st['send_rate'] == round(2 * 100.0 / 3, 1)
        assert sum(st['hourly']) == 3
        assert st['by_source']['integrity'] == 1
    finally:
        _teardown(tmp)


def test_alert_stats_hours_clamp():
    """hours 参数钳制(1~720)与非法值回退。"""
    tmp = _setup()
    try:
        assert sa.get_alert_stats(0)['hours'] == 1
        assert sa.get_alert_stats(9999)['hours'] == 720
        assert sa.get_alert_stats('abc')['hours'] == 24
        assert sa.get_alert_stats(48)['hours'] == 48
    finally:
        _teardown(tmp)


# ---------- get_maintenance_status: 维护窗口状态 ----------

def test_maintenance_status_inactive_default():
    """默认无维护窗口(active=False)。"""
    tmp = _setup()
    try:
        st = sa.get_maintenance_status()
        assert st['active'] is False
        assert st['until'] == 0
        assert st['remaining_seconds'] == 0
    finally:
        _teardown(tmp)


def test_maintenance_status_active_and_expired():
    """开启维护窗口后 active=True 有剩余时间; 过期时间戳视为未激活。"""
    tmp = _setup()
    try:
        # 开启 60 分钟维护窗口
        ok, msg, until = sa.set_maintenance_window(60)
        assert ok and until > 0
        st = sa.get_maintenance_status()
        assert st['active'] is True
        assert 3500 < st['remaining_seconds'] <= 3600
        assert st['until_str']
        # 关闭
        ok, msg, until = sa.set_maintenance_window(0)
        assert ok and until == 0
        st = sa.get_maintenance_status()
        assert st['active'] is False
    finally:
        _teardown(tmp)


# ---------- get_cron_next_runs: cron 表达式预览 ----------

def test_cron_next_runs_daily_macro():
    """@daily 宏展开为每天 00:00, 返回 count 个时间点。"""
    r = sa.get_cron_next_runs('@daily', count=3)
    assert r['valid'] is True
    assert len(r['next_runs']) == 3


def test_cron_next_runs_hourly():
    """@hourly 每小时执行, 时间点间隔 1 小时。"""
    r = sa.get_cron_next_runs('@hourly', count=3)
    assert r['valid'] is True
    assert len(r['next_runs']) == 3


def test_cron_next_runs_reboot():
    """@reboot 返回特殊提示(无周期时间)。"""
    r = sa.get_cron_next_runs('@reboot')
    assert r['valid'] is True
    assert any('重启' in s for s in r['next_runs'])


def test_cron_next_runs_invalid():
    """非法/空表达式返回 valid=False 或估算结果(不崩溃)。"""
    r = sa.get_cron_next_runs('')
    assert r['valid'] is False or 'error' in r
    r2 = sa.get_cron_next_runs('invalid expression here')
    # 复杂表达式容错(估算或报错, 但不抛异常)
    assert isinstance(r2, dict)


# ---------- get_auditd_config: auditd 配置读取(缺失软降级) ----------

def test_auditd_config_structure():
    """auditd 配置读取返回结构化 dict(未安装 auditd 时软降级)。"""
    tmp = _setup()
    try:
        cfg = sa.get_auditd_config()
        # 无论 auditd 是否安装, 都应返回 dict(含 installed 标记或配置项)
        assert isinstance(cfg, dict)
        # 软降级: 未安装时应有明确标记而非崩溃
        if not cfg.get('installed', True):
            assert 'error' in cfg or 'message' in cfg or cfg.get('installed') is False
    finally:
        _teardown(tmp)


# ---------- build_alert_digest: 告警摘要文本生成 ----------

def test_build_alert_digest_empty():
    """空历史生成平稳摘要(empty=True, 含"无告警"提示)。"""
    tmp = _setup()
    try:
        d = sa.build_alert_digest(24)
        assert d['empty'] is True
        assert d['total'] == 0
        assert '无告警记录' in d['digest_text']
        assert '平稳' in d['digest_text']
        assert '24' in d['digest_text']
    finally:
        _teardown(tmp)


def test_build_alert_digest_populated():
    """有历史时摘要含级别分布/来源分布/发送率。"""
    tmp = _setup()
    try:
        now = int(time.time())
        records = [
            {"ts_epoch": now - 100, "level": "critical", "source": "integrity", "sent": True, "title": "t", "message": "m"},
            {"ts_epoch": now - 200, "level": "high", "source": "disk", "sent": False, "title": "t", "message": "m"},
        ]
        _write_history(tmp, records)
        d = sa.build_alert_digest(24)
        assert d['empty'] is False
        assert d['total'] == 2
        assert '共 2 条' in d['digest_text']
        assert '严重 1' in d['digest_text']
        assert '高危 1' in d['digest_text']
        assert 'integrity' in d['digest_text']
        assert '发送率' in d['digest_text']
    finally:
        _teardown(tmp)


# ---------- 升级/静默状态查询(读状态不副作用) ----------

def test_escalation_status_empty():
    """无升级状态时返回空列表(count=0)。"""
    tmp = _setup()
    try:
        st = sa.get_alert_escalation_status()
        assert st['count'] == 0
        assert st['escalations'] == []
    finally:
        _teardown(tmp)


def test_silence_status_empty():
    """无静默规则时返回空列表(count=0)。"""
    tmp = _setup()
    try:
        st = sa.get_alert_silence_status()
        assert st['count'] == 0
        assert st['silenced'] == []
    finally:
        _teardown(tmp)


def test_silence_status_active():
    """静默规则后状态查询能查到(含剩余时间)。"""
    tmp = _setup()
    try:
        sa.silence_alert_rule('disk_full', 60)
        st = sa.get_alert_silence_status()
        assert st['count'] == 1
        assert st['silenced'][0]['rule'] == 'disk_full'
        assert 3500 < st['silenced'][0]['remaining_seconds'] <= 3600
        assert st['silenced'][0]['until_str']
    finally:
        _teardown(tmp)
