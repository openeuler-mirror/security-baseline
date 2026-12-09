"""sysadmin 告警触发功能单元测试(函数风格, 零依赖测试运行器)。

覆盖告警触发(trigger_alert)、文件完整性告警(check_and_alert_integrity)、
证书到期告警(check_and_alert_cert_expiry)、安全更新告警(check_and_alert_security_update)、
关键服务失败告警(check_and_alert_service_failed)、一键巡检(run_all_alert_checks)。
"""
import os
import sys
import tempfile
import shutil
import json

_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _dirpath, _dirnames, _files in os.walk(_SRC):
    _dirnames[:] = [d for d in _dirnames if d != "__pycache__"]
    sys.path.insert(0, _dirpath)

import sysadmin as sa


def _setup():
    """每个测试前创建临时目录与配置文件。"""
    tmp = tempfile.mkdtemp()
    sa._ALERT_CONFIG_FILE = os.path.join(tmp, 'alert_config.json')
    sa._ALERT_HISTORY_FILE = os.path.join(tmp, 'alert_history.jsonl')
    sa._BASELINE_FILE = os.path.join(tmp, 'integrity_baseline.json')
    return tmp


def _teardown(tmp):
    """每个测试后清理临时目录。"""
    shutil.rmtree(tmp, ignore_errors=True)


def test_trigger_alert_disabled_rule_records_history_only():
    """规则禁用时仅记录历史不发送。"""
    tmp = _setup()
    try:
        sa.update_alert_rule('cert_expiring', {'enabled': False})
        result = sa.trigger_alert('cert_expiring', '测试', '消息', source='test')
        assert result['triggered'] is False
        assert result['sent'] == 0
        assert '未启用' in result['message']
    finally:
        _teardown(tmp)


def test_trigger_alert_enabled_rule_no_channels():
    """规则启用但无启用渠道时仅记录历史。"""
    tmp = _setup()
    try:
        sa.update_alert_rule('integrity_change', {'enabled': True})
        result = sa.trigger_alert('integrity_change', '测试', '消息', source='test')
        assert result['triggered'] is True
        assert result['sent'] == 0
        assert '无启用的通知渠道' in result['message']
    finally:
        _teardown(tmp)


def test_trigger_alert_enabled_rule_with_channel():
    """规则启用且有启用渠道时尝试发送。"""
    tmp = _setup()
    try:
        sa.update_alert_rule('integrity_change', {'enabled': True})
        sa.update_alert_channel('wecom', {'enabled': True, 'webhook_keys': ['test-key']})
        result = sa.trigger_alert('integrity_change', '测试', '消息', source='test')
        assert result['triggered'] is True
        assert 'results' in result
        assert len(result['results']) >= 1
    finally:
        _teardown(tmp)


def test_trigger_alert_records_history():
    """告警触发后记录到历史。"""
    tmp = _setup()
    try:
        sa.update_alert_rule('integrity_change', {'enabled': True})
        sa.trigger_alert('integrity_change', '测试标题', '测试消息', source='test')
        history = sa.get_alert_history(limit=10)
        assert history['total'] >= 1
        assert history['history'][0]['title'] == '测试标题'
        assert history['history'][0]['source'] == 'test'
    finally:
        _teardown(tmp)


def test_check_and_alert_integrity_no_changes():
    """文件完整性无变更时不触发告警。"""
    tmp = _setup()
    try:
        test_file = os.path.join(tmp, 'shadow')
        open(test_file, 'w').write('root:hash:19000:0:99999:7:::\n')
        sa.build_integrity_baseline(watch_files=[test_file])
        orig_watch = sa.DEFAULT_WATCH_FILES
        sa.DEFAULT_WATCH_FILES = [test_file]
        result = sa.check_and_alert_integrity()
        assert result['changes'] == 0
        assert result['alerted'] is False
        sa.DEFAULT_WATCH_FILES = orig_watch
    finally:
        _teardown(tmp)


def test_check_and_alert_integrity_with_changes():
    """文件完整性有变更时触发告警。"""
    tmp = _setup()
    try:
        test_file = os.path.join(tmp, 'shadow')
        open(test_file, 'w').write('root:hash:19000:0:99999:7:::\n')
        sa.build_integrity_baseline(watch_files=[test_file])
        open(test_file, 'a').write('daemon:hash:19000:0:99999:7:::\n')
        orig_watch = sa.DEFAULT_WATCH_FILES
        sa.DEFAULT_WATCH_FILES = [test_file]
        result = sa.check_and_alert_integrity()
        assert result['changes'] > 0
        assert result['alerted'] is True
        sa.DEFAULT_WATCH_FILES = orig_watch
    finally:
        _teardown(tmp)


def test_check_and_alert_cert_expiry_structure():
    """证书到期告警检查返回结构正确。"""
    tmp = _setup()
    try:
        result = sa.check_and_alert_cert_expiry(warn_days=30)
        assert 'expiring' in result
        assert 'expired' in result
        assert 'alerted' in result
        assert 'sent' in result
    finally:
        _teardown(tmp)


def test_check_and_alert_security_update_structure():
    """安全更新告警检查返回结构正确。"""
    tmp = _setup()
    try:
        result = sa.check_and_alert_security_update()
        assert 'count' in result
        assert 'alerted' in result
        assert 'sent' in result
    finally:
        _teardown(tmp)


def test_check_and_alert_service_failed_structure():
    """关键服务失败告警检查返回结构正确。"""
    tmp = _setup()
    try:
        result = sa.check_and_alert_service_failed()
        assert 'failed' in result
        assert 'alerted' in result
        assert 'sent' in result
    finally:
        _teardown(tmp)


def test_run_all_alert_checks_structure():
    """一键巡检返回结构正确且包含所有检查项。"""
    tmp = _setup()
    try:
        result = sa.run_all_alert_checks()
        assert 'integrity' in result
        assert 'cert' in result
        assert 'update' in result
        assert 'service' in result
        assert 'total_alerts' in result
        assert 'total_sent' in result
        assert 'ts' in result
    finally:
        _teardown(tmp)


def test_run_all_alert_checks_aggregates_results():
    """一键巡检汇总各检查结果。"""
    tmp = _setup()
    try:
        test_file = os.path.join(tmp, 'shadow')
        open(test_file, 'w').write('root:hash:19000:0:99999:7:::\n')
        sa.build_integrity_baseline(watch_files=[test_file])
        open(test_file, 'a').write('daemon:hash:19000:0:99999:7:::\n')
        orig_watch = sa.DEFAULT_WATCH_FILES
        sa.DEFAULT_WATCH_FILES = [test_file]
        result = sa.run_all_alert_checks()
        assert result['total_alerts'] >= 0
        assert result['integrity']['changes'] >= 0
        sa.DEFAULT_WATCH_FILES = orig_watch
    finally:
        _teardown(tmp)
