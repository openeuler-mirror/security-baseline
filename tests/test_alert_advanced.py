"""告警高级功能回归测试(0.1.1-12 新增能力, 函数风格零依赖运行器)。

覆盖本轮新增但此前零测试的 6 个能力(同类风险: 681 面板 JS bug 曾逃过全部测试):
  - 规则静默(silence_alert_rule / get_alert_silence_status / trigger_alert 拦截)
  - 渠道级别路由(min_level 过滤)
  - 告警升级策略(escalate_after 连续触发升级)
  - 发送重试(_is_retryable_http_failure 分类)
  - 失败告警一键重发(resend_failed_alerts)
  - 规则试运行(test_alert_rule)
  - 配置变更历史(_diff_alert_config / get_alert_config_history)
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
    """每个测试前建临时目录并重置模块级状态文件路径。"""
    tmp = tempfile.mkdtemp()
    sa._ALERT_CONFIG_FILE = os.path.join(tmp, 'alert_config.json')
    sa._ALERT_HISTORY_FILE = os.path.join(tmp, 'alert_history.jsonl')
    # 配置变更历史文件是模块级常量(定义时基于 _ALERT_CONFIG_FILE),
    # 重置 _ALERT_CONFIG_FILE 后必须同步重置, 否则历史写到 /etc 真实路径
    sa._ALERT_CONFIG_HISTORY_FILE = os.path.join(tmp, 'alert_config_history.jsonl')
    sa.LOG_DIR = tmp
    # 重试退避归零(测试速度)
    sa._ALERT_SEND_BACKOFF = (0, 0)
    return tmp


def _teardown(tmp):
    shutil.rmtree(tmp, ignore_errors=True)


def _enable_wecom():
    # webhook key 需满足格式校验(足够长度), 否则 update_alert_channel 拒绝
    ok, msg = sa.update_alert_channel('wecom', {
        'enabled': True, 'webhook_keys': ['a30ddcea-b52a-4b2a-9103-659454c8ccbf']})
    assert ok, '启用 wecom 渠道失败: %s' % msg


# ---------- 规则静默 ----------

def test_silence_rule_suppresses_trigger():
    """静默规则后 trigger_alert 被拦截(仅记录历史, 返回 silenced 标记)。"""
    tmp = _setup()
    try:
        _enable_wecom()
        ok, msg, until = sa.silence_alert_rule('disk_full', 60)
        assert ok and until > 0
        r = sa.trigger_alert('disk_full', 't', 'm', source='test')
        assert r['triggered'] is False and r.get('silenced') is True
        assert r['sent'] == 0
    finally:
        _teardown(tmp)


def test_silence_other_rules_unaffected():
    """静默一条规则不影响其他规则正常触发。"""
    tmp = _setup()
    try:
        _enable_wecom()
        sa.silence_alert_rule('disk_full', 60)
        r = sa.trigger_alert('cpu_high', 't', 'm', source='test')
        assert not r.get('silenced'), r
        assert r['triggered'] is True
    finally:
        _teardown(tmp)


def test_silence_cancel_and_invalid_rule():
    """取消静默恢复发送; 非法规则名被拒绝。"""
    tmp = _setup()
    try:
        _enable_wecom()
        sa.silence_alert_rule('disk_full', 60)
        ok, msg, until = sa.silence_alert_rule('disk_full', 0)
        assert ok and until == 0
        st = sa.get_alert_silence_status()
        assert st['count'] == 0
        ok, msg, _ = sa.silence_alert_rule('nonexistent', 60)
        assert not ok and '非法告警规则' in msg
    finally:
        _teardown(tmp)


# ---------- 渠道级别路由 ----------

def test_min_level_filters_lower_alerts():
    """渠道 min_level=high 时, medium 告警被过滤(仅记录历史)。"""
    tmp = _setup()
    try:
        _enable_wecom()
        sa.update_alert_channel('wecom', {'min_level': 'high'})
        # security_update 基础级别 medium
        r = sa.trigger_alert('security_update', 't', 'm', source='test')
        assert r.get('filtered_by_level') is True
        assert r['sent'] == 0
    finally:
        _teardown(tmp)


def test_min_level_passes_higher_alerts():
    """critical 告警突破 high-only 渠道阈值(正常路由)。"""
    tmp = _setup()
    try:
        _enable_wecom()
        sa.update_alert_channel('wecom', {'min_level': 'high'})
        r = sa.trigger_alert('integrity_change', 't', 'm', source='test')  # critical
        assert r['triggered'] is True
        assert 'filtered_by_level' not in r
    finally:
        _teardown(tmp)


def test_min_level_invalid_rejected():
    """非法 min_level 值被 update_alert_channel 拒绝。"""
    tmp = _setup()
    try:
        ok, msg = sa.update_alert_channel('wecom', {'min_level': 'urgent'})
        assert not ok and '非法 min_level' in msg
    finally:
        _teardown(tmp)


# ---------- 告警升级策略 ----------

def test_escalation_bumps_level_at_threshold():
    """连续触发达 escalate_after 阈值自动升级级别并标注。"""
    tmp = _setup()
    try:
        _enable_wecom()
        sa.update_alert_rule('security_update', {'escalate_after': 3})
        # 前 2 次不升级(基础级别 medium)
        r1 = sa.trigger_alert('security_update', 't', 'm1', source='test')
        assert 'escalated' not in r1
        r2 = sa.trigger_alert('security_update', 't', 'm2', source='test')
        assert 'escalated' not in r2
        # 第 3 次达阈值升级 medium->high
        r3 = sa.trigger_alert('security_update', 't', 'm3', source='test')
        assert r3.get('escalated') is True
        assert r3.get('escalated_level') == 'high'
        assert r3.get('escalation_count') == 3
    finally:
        _teardown(tmp)


def test_escalation_reset_clears_count():
    """手动重置升级计数后重新从基础级别计。"""
    tmp = _setup()
    try:
        _enable_wecom()
        sa.update_alert_rule('security_update', {'escalate_after': 2})
        sa.trigger_alert('security_update', 't', 'm1', source='test')
        r = sa.trigger_alert('security_update', 't', 'm2', source='test')
        assert r.get('escalated') is True  # 第 2 次升级
        sa.reset_alert_escalation('security_update')
        r2 = sa.trigger_alert('security_update', 't', 'm3', source='test')
        assert 'escalated' not in r2  # 重置后重新计
    finally:
        _teardown(tmp)


# ---------- 发送重试 ----------

def test_retry_classifier():
    """重试分类: 网络失败(无状态码)重试, HTTP 错误/成功不重试。"""
    assert sa._is_retryable_http_failure(False, None) is True
    assert sa._is_retryable_http_failure(False, 500) is False
    assert sa._is_retryable_http_failure(False, 400) is False
    assert sa._is_retryable_http_failure(True, 200) is False


# ---------- 失败告警一键重发 ----------

def test_resend_only_unsent_non_suppressed():
    """一键重发只补未发送且非有意抑制的告警, 跳过已发送/冷却抑制。"""
    tmp = _setup()
    try:
        _enable_wecom()
        now = int(time.time())
        hist = [
            {"ts_epoch": now - 100, "level": "high", "source": "disk", "sent": False,
             "title": "磁盘满", "message": "95%", "ts": "t"},
            {"ts_epoch": now - 200, "level": "low", "source": "x", "sent": True,
             "title": "已发", "message": "m", "ts": "t"},
            {"ts_epoch": now - 150, "level": "medium", "source": "cpu", "sent": False,
             "title": "CPU", "message": "m", "ts": "t", "detail": "冷却期内跳过"},
        ]
        with open(sa._ALERT_HISTORY_FILE, 'w') as f:
            for r in hist:
                f.write(json.dumps(r) + '\n')
        sent = []
        sa._send_alert_to_channel = lambda ch, cfg, t, m: (sent.append(t), (True, 'ok'))[1]
        r = sa.resend_failed_alerts(limit=10, hours=24)
        assert r['resent'] == 1, r  # 只补"磁盘满"(未发送非抑制)
        assert len(sent) == 1 and '磁盘满' in sent[0]
    finally:
        _teardown(tmp)


# ---------- 规则试运行 ----------

def test_test_alert_rule_dry_run_no_send():
    """规则试运行真实检测但拦截发送(dry_run 标记, 不真发)。"""
    tmp = _setup()
    try:
        _enable_wecom()
        sent = []
        sa._send_alert_to_channel = lambda ch, cfg, t, m: (sent.append(t), (True, 'ok'))[1]
        r = sa.test_alert_rule('disk_full')
        assert r['dry_run'] is True
        assert 'triggered' in r
        # 试运行的拦截在外层 mock 之上, 外层 mock 记录为 0(试运行完全拦截)
        assert len(sent) == 0
    finally:
        _teardown(tmp)


def test_test_alert_rule_invalid():
    """非法规则名试运行返回错误。"""
    tmp = _setup()
    try:
        r = sa.test_alert_rule('nonexistent_rule')
        assert r.get('error') and '非法规则名' in r['error']
    finally:
        _teardown(tmp)


# ---------- 配置变更历史 ----------

def test_config_change_history_records_diff():
    """配置保存记录字段级 diff; 无实际变更不新增记录。"""
    tmp = _setup()
    try:
        cfg = sa._load_alert_config()
        cfg['channels']['wecom']['enabled'] = True
        sa._save_alert_config(cfg)
        h = sa.get_alert_config_history()
        assert h['total'] == 1
        paths = [c['path'] for c in h['history'][0]['changes']]
        assert 'channels.wecom.enabled' in paths
        # 无变更保存: 不新增
        cfg2 = sa._load_alert_config()
        sa._save_alert_config(cfg2)
        h2 = sa.get_alert_config_history()
        assert h2['total'] == 1
    finally:
        _teardown(tmp)


def test_config_diff_detects_nested_change():
    """_diff_alert_config 检测嵌套字段变化(rules.x.enabled)。"""
    old = {"rules": {"disk_full": {"enabled": True}}, "channels": {}}
    new = {"rules": {"disk_full": {"enabled": False}}, "channels": {}}
    diffs = sa._diff_alert_config(old, new)
    assert len(diffs) == 1
    assert diffs[0][0] == 'rules.disk_full.enabled'
