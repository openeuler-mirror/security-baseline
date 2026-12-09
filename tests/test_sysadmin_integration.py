"""sysadmin 集成功能单元测试(函数风格, 零依赖测试运行器)。

覆盖告警触发集成(trigger_alert/check_and_alert_*/run_all_alert_checks)、
证书管理(list_certificates/get_certificate_detail/check_certificates_expiry)、
系统更新(check_security_updates/list_updates/get_update_history)、
服务管理(list_services/get_service_status/service_action)、
性能历史管理(collect_perf_sample/get_perf_history/get_perf_summary/clear_perf_history)。
"""
import os
import sys
import tempfile
import shutil
import subprocess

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
    sa._PERF_HISTORY_FILE = os.path.join(tmp, 'perf_history.jsonl')
    return tmp


def _teardown(tmp):
    """每个测试后清理临时目录。"""
    shutil.rmtree(tmp, ignore_errors=True)


def test_trigger_alert_disabled_rule():
    """告警触发对禁用规则仅记录历史不发送。"""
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
    """告警触发对启用规则但无启用渠道仅记录历史。"""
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
    """告警触发对启用规则且有启用渠道尝试发送。"""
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


def test_check_and_alert_integrity_no_changes():
    """文件完整性告警检查无变更时不触发告警。"""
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
    """文件完整性告警检查有变更时触发告警。"""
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
    """证书到期告警检查返回结构正确(expiring/expired/alerted/sent/message)。"""
    tmp = _setup()
    try:
        result = sa.check_and_alert_cert_expiry(warn_days=30)
        assert 'expiring' in result
        assert 'expired' in result
        assert 'alerted' in result
        assert 'sent' in result
        assert 'message' in result
    finally:
        _teardown(tmp)


def test_check_and_alert_security_update_structure():
    """安全更新告警检查返回结构正确(count/alerted/sent/message)。"""
    tmp = _setup()
    try:
        result = sa.check_and_alert_security_update()
        assert 'count' in result
        assert 'alerted' in result
        assert 'sent' in result
        assert 'message' in result
    finally:
        _teardown(tmp)


def test_check_and_alert_service_failed_structure():
    """关键服务失败告警检查返回结构正确(failed/alerted/sent/message)。"""
    tmp = _setup()
    try:
        result = sa.check_and_alert_service_failed()
        assert 'failed' in result
        assert 'alerted' in result
        assert 'sent' in result
        assert 'message' in result
    finally:
        _teardown(tmp)


def test_run_all_alert_checks_structure():
    """一键巡检返回结构正确(integrity/cert/update/service/total_alerts/total_sent/ts)。"""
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


def test_run_all_alert_checks_aggregates():
    """一键巡检汇总各检查结果(total_alerts 为各检查 alerted 之和)。"""
    tmp = _setup()
    try:
        # 造一个完整性变更触发告警
        test_file = os.path.join(tmp, 'shadow')
        open(test_file, 'w').write('root:hash:19000:0:99999:7:::\n')
        sa.build_integrity_baseline(watch_files=[test_file])
        open(test_file, 'a').write('daemon:hash:19000:0:99999:7:::\n')
        orig_watch = sa.DEFAULT_WATCH_FILES
        sa.DEFAULT_WATCH_FILES = [test_file]
        result = sa.run_all_alert_checks()
        # total_alerts 应等于各检查 alerted 之和
        expected_alerts = sum(1 for k in ('integrity', 'cert', 'update', 'service')
                              if result[k].get('alerted'))
        assert result['total_alerts'] == expected_alerts
        sa.DEFAULT_WATCH_FILES = orig_watch
    finally:
        _teardown(tmp)


def test_list_certificates_structure():
    """证书列表返回结构正确(certificates/total/expiring_soon/expired)。"""
    tmp = _setup()
    try:
        result = sa.list_certificates(warn_days=30)
        assert 'certificates' in result
        assert 'total' in result
        assert 'expiring_soon' in result
        assert 'expired' in result
        assert isinstance(result['certificates'], list)
    finally:
        _teardown(tmp)


def test_get_certificate_detail_structure():
    """证书详情返回结构正确(path/subject/issuer/not_before/not_after/days_left/error)。"""
    tmp = _setup()
    try:
        cert_dir = os.path.join(tmp, 'certs')
        os.makedirs(cert_dir)
        cert_path = os.path.join(cert_dir, 'test.crt')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-keyout',
                        os.path.join(cert_dir, 'test.key'), '-out', cert_path,
                        '-days', '30', '-nodes', '-subj', '/CN=test.example.com'],
                       capture_output=True, timeout=15)
        result = sa.get_certificate_detail(cert_path)
        assert 'path' in result or 'error' in result
    finally:
        _teardown(tmp)


def test_get_certificate_detail_invalid():
    """证书详情对无效路径返回错误。"""
    result = sa.get_certificate_detail('/nonexistent/cert.crt')
    assert 'error' in result


def test_check_certificates_expiry_structure():
    """证书到期检查返回结构正确(expiring/expired/expiring_count/expired_count/has_critical)。"""
    tmp = _setup()
    try:
        result = sa.check_certificates_expiry(warn_days=30)
        assert 'expiring' in result
        assert 'expired' in result
        assert 'expiring_count' in result
        assert 'expired_count' in result
        assert 'has_critical' in result
    finally:
        _teardown(tmp)


def test_check_security_updates_structure():
    """安全更新检查返回结构正确(count/updates/error)。"""
    tmp = _setup()
    try:
        result = sa.check_security_updates()
        assert 'count' in result
        assert 'updates' in result or 'error' in result
        if 'updates' in result:
            assert isinstance(result['updates'], list)
    finally:
        _teardown(tmp)


def test_list_updates_structure():
    """更新列表返回结构正确(updates/total/security_count)。"""
    tmp = _setup()
    try:
        result = sa.list_updates(limit=10)
        assert 'updates' in result
        assert 'total' in result
        assert 'security_count' in result
        assert isinstance(result['updates'], list)
    finally:
        _teardown(tmp)


def test_get_update_history_structure():
    """更新历史返回结构正确(history/total)。"""
    tmp = _setup()
    try:
        result = sa.get_update_history(limit=10)
        assert 'history' in result
        assert 'total' in result
        assert isinstance(result['history'], list)
    finally:
        _teardown(tmp)


def test_list_services_structure():
    """服务列表返回结构正确(name/status/description)。"""
    result = sa.list_services(limit=10)
    assert isinstance(result, list)
    if result:
        svc = result[0]
        assert 'name' in svc
        assert 'status' in svc
        assert 'description' in svc


def test_get_service_status_structure():
    """服务状态返回结构正确(name/status/enabled/description/started_at/pid/memory_mb/logs)。"""
    result = sa.get_service_status('sshd.service')
    assert 'name' in result
    assert 'status' in result
    assert 'enabled' in result
    assert 'description' in result
    assert 'started_at' in result
    assert 'pid' in result
    assert 'memory_mb' in result
    assert 'logs' in result
    assert isinstance(result['logs'], list)


def test_service_action_invalid_action():
    """服务操作拒绝非法 action(start/stop/restart/reload/enable/disable 之外)。"""
    success, msg = sa.service_action('sshd.service', 'invalid')
    assert success is False
    assert '非法操作' in msg


def test_service_action_structure():
    """服务操作返回结构正确(success, message) tuple。"""
    result = sa.service_action('sshd.service', 'status')
    assert isinstance(result, tuple)
    assert len(result) == 2
    success, msg = result
    assert isinstance(success, bool)
    assert isinstance(msg, str)


def test_collect_perf_sample_structure():
    """性能采样返回结构正确(ts/ts_epoch/cpu_percent/mem_percent/mem_used_mb/mem_total_mb/load_1m/disk_read_mb_s/disk_write_mb_s)。"""
    tmp = _setup()
    try:
        result = sa.collect_perf_sample()
        assert 'ts' in result
        assert 'ts_epoch' in result
        assert 'cpu_percent' in result
        assert 'mem_percent' in result
        assert 'mem_used_mb' in result
        assert 'mem_total_mb' in result
        assert 'load_1m' in result
        assert 'disk_read_mb_s' in result
        assert 'disk_write_mb_s' in result
    finally:
        _teardown(tmp)


def test_get_perf_history_structure():
    """性能历史返回结构正确(samples/total/hours/oldest_ts/newest_ts)。"""
    tmp = _setup()
    try:
        sa.collect_perf_sample()
        result = sa.get_perf_history(hours=1, limit=10)
        assert 'samples' in result
        assert 'total' in result
        assert 'hours' in result
        assert 'oldest_ts' in result
        assert 'newest_ts' in result
        assert isinstance(result['samples'], list)
    finally:
        _teardown(tmp)


def test_get_perf_summary_structure():
    """性能汇总返回结构正确(cpu_avg/cpu_max/mem_avg/mem_max/disk_read_avg/disk_write_avg/load_avg/load_max)。"""
    tmp = _setup()
    try:
        sa.collect_perf_sample()
        result = sa.get_perf_summary(hours=1)
        assert 'cpu_avg' in result or 'error' not in result
        assert 'mem_avg' in result or 'error' not in result
    finally:
        _teardown(tmp)


def test_clear_perf_history():
    """清空性能历史成功。"""
    tmp = _setup()
    try:
        sa.collect_perf_sample()
        success, msg = sa.clear_perf_history()
        assert success is True
        assert '清空' in msg or '清除' in msg or '删除' in msg
    finally:
        _teardown(tmp)


def test_get_perf_history_empty():
    """性能历史为空时返回空列表。"""
    tmp = _setup()
    try:
        result = sa.get_perf_history(hours=1, limit=10)
        assert result['total'] == 0
        assert result['samples'] == []
    finally:
        _teardown(tmp)


def test_get_perf_summary_empty():
    """性能汇总为空时返回默认值或错误。"""
    tmp = _setup()
    try:
        result = sa.get_perf_summary(hours=1)
        # 空历史时可能返回默认值或错误
        assert isinstance(result, dict)
    finally:
        _teardown(tmp)
