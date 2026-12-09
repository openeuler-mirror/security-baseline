"""sysadmin 管理功能单元测试(函数风格, 零依赖测试运行器)。

覆盖告警配置管理(get_alert_config/update_alert_channel/update_alert_rule/get_alert_history)、
文件完整性基线管理(build_integrity_baseline/check_integrity/add_watch_file/remove_watch_file/list_watch_files)、
磁盘 IO(get_disk_io_stats/get_disk_io_rates)、
网络连接(get_network_connections)、
软件包查询(query_package)。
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
    sa._WATCH_FILES_FILE = os.path.join(tmp, 'watch_files.json')
    return tmp


def _teardown(tmp):
    """每个测试后清理临时目录。"""
    shutil.rmtree(tmp, ignore_errors=True)


def test_get_alert_config_structure():
    """告警配置返回结构正确(channels/rules)。"""
    tmp = _setup()
    try:
        result = sa.get_alert_config()
        assert 'channels' in result
        assert 'rules' in result
        assert isinstance(result['channels'], dict)
        assert isinstance(result['rules'], dict)
    finally:
        _teardown(tmp)


def test_get_alert_config_default_channels():
    """告警配置默认包含 3 个渠道(wecom/webhook/script)。"""
    tmp = _setup()
    try:
        result = sa.get_alert_config()
        channels = result['channels']
        assert 'wecom' in channels
        assert 'webhook' in channels
        assert 'script' in channels
    finally:
        _teardown(tmp)


def test_get_alert_config_default_rules():
    """告警配置默认包含 7 个规则(fix_failed/check_failed_high/integrity_change/cert_expiring/security_update/disk_full/service_failed)。"""
    tmp = _setup()
    try:
        result = sa.get_alert_config()
        rules = result['rules']
        expected_rules = ['fix_failed', 'check_failed_high', 'integrity_change',
                          'cert_expiring', 'security_update', 'disk_full', 'service_failed']
        for rule in expected_rules:
            assert rule in rules, f"missing rule: {rule}"
    finally:
        _teardown(tmp)


def test_update_alert_channel_structure():
    """更新告警渠道返回结构正确(success/message)。"""
    tmp = _setup()
    try:
        success, msg = sa.update_alert_channel('wecom', {'enabled': True, 'webhook_keys': ['test-key']})
        assert isinstance(success, bool)
        assert isinstance(msg, str)
    finally:
        _teardown(tmp)


def test_update_alert_channel_invalid_channel():
    """更新告警渠道拒绝非法渠道名(wecom/webhook/script 之外)。"""
    tmp = _setup()
    try:
        success, msg = sa.update_alert_channel('invalid_channel', {'enabled': True})
        assert success is False
    finally:
        _teardown(tmp)


def test_update_alert_channel_whitelist_fields():
    """更新告警渠道白名单字段过滤(只允许 enabled/webhook_keys/webhook_url/script_path)。

    注: 0.1.1-11 起启用渠道需配置齐全(webcom 需 webhook_keys 非空),
    此测试提供合法 keys 以聚焦验证白名单过滤(非格式校验场景)。
    """
    tmp = _setup()
    try:
        # 尝试设置非白名单字段(应被过滤); 提供合法 webhook_keys 满足启用格式校验
        success, msg = sa.update_alert_channel('wecom', {
            'enabled': True, 'webhook_keys': ['a1b2c3d4e5f6g7h8'], 'malicious_field': 'evil'})
        assert success is True  # 白名单字段正常更新
        config = sa.get_alert_config()
        wecom = config['channels']['wecom']
        assert 'malicious_field' not in wecom  # 非白名单字段被过滤
        assert wecom['enabled'] is True  # 白名单字段正常更新
        assert wecom['webhook_keys'] == ['a1b2c3d4e5f6g7h8']  # 白名单字段正常保存
    finally:
        _teardown(tmp)


def test_update_alert_rule_structure():
    """更新告警规则返回结构正确(success/message)。"""
    tmp = _setup()
    try:
        success, msg = sa.update_alert_rule('integrity_change', {'enabled': False, 'level': 'critical'})
        assert isinstance(success, bool)
        assert isinstance(msg, str)
    finally:
        _teardown(tmp)


def test_update_alert_rule_invalid_rule():
    """更新告警规则拒绝非法规则名(7 个默认规则之外)。"""
    tmp = _setup()
    try:
        success, msg = sa.update_alert_rule('invalid_rule', {'enabled': True})
        assert success is False
    finally:
        _teardown(tmp)


def test_update_alert_rule_whitelist_fields():
    """更新告警规则白名单字段过滤(只允许 enabled/level)。"""
    tmp = _setup()
    try:
        # 尝试设置非白名单字段(应被过滤)
        success, msg = sa.update_alert_rule('integrity_change', {'enabled': False, 'malicious_field': 'evil'})
        assert success is True  # 白名单字段正常更新
        config = sa.get_alert_config()
        rule = config['rules']['integrity_change']
        assert 'malicious_field' not in rule  # 非白名单字段被过滤
        assert rule['enabled'] is False  # 白名单字段正常更新
    finally:
        _teardown(tmp)


def test_update_alert_rule_invalid_level():
    """更新告警规则对非法级别的行为(level 字段有白名单校验, 非法值被过滤不更新)。"""
    tmp = _setup()
    try:
        # 先获取原始 level
        config_before = sa.get_alert_config()
        original_level = config_before['rules']['integrity_change']['level']
        # 尝试设置非法 level(应被白名单过滤, 不更新)
        success, msg = sa.update_alert_rule('integrity_change', {'level': 'invalid'})
        assert success is True  # 返回成功(白名单字段正常更新)
        # 验证 level 未被更新(非法值被过滤)
        config_after = sa.get_alert_config()
        assert config_after['rules']['integrity_change']['level'] == original_level
    finally:
        _teardown(tmp)


def test_get_alert_history_structure():
    """告警历史返回结构正确(history/total/level_count/message)。"""
    tmp = _setup()
    try:
        result = sa.get_alert_history(limit=10)
        assert 'history' in result
        assert 'total' in result
        assert 'level_count' in result
        assert 'message' in result
        assert isinstance(result['history'], list)
    finally:
        _teardown(tmp)


def test_get_alert_history_with_level_filter():
    """告警历史支持级别过滤(level 参数)。"""
    tmp = _setup()
    try:
        # 触发一个告警记录历史
        sa.update_alert_rule('integrity_change', {'enabled': True})
        sa.trigger_alert('integrity_change', '测试', '消息', source='test')
        result = sa.get_alert_history(limit=10, level='high')
        assert 'history' in result
        # 过滤后的历史应只包含 high 级别(如果有)
        for entry in result['history']:
            assert entry['level'] == 'high'
    finally:
        _teardown(tmp)


def test_build_integrity_baseline_structure():
    """文件完整性基线建立返回结构正确(total_files/baseline_file/message)。"""
    tmp = _setup()
    try:
        test_file = os.path.join(tmp, 'shadow')
        open(test_file, 'w').write('root:hash:19000:0:99999:7:::\n')
        result = sa.build_integrity_baseline(watch_files=[test_file])
        assert 'total_files' in result or 'baseline_file' in result or 'message' in result
    finally:
        _teardown(tmp)


def test_check_integrity_no_baseline():
    """文件完整性检查无基线时返回错误提示。"""
    tmp = _setup()
    try:
        sa._BASELINE_FILE = os.path.join(tmp, 'nonexistent_baseline.json')
        result = sa.check_integrity()
        assert 'error' in result
    finally:
        _teardown(tmp)


def test_check_integrity_no_changes():
    """文件完整性检查无变更时返回 total_changes=0。"""
    tmp = _setup()
    try:
        test_file = os.path.join(tmp, 'shadow')
        open(test_file, 'w').write('root:hash:19000:0:99999:7:::\n')
        sa.build_integrity_baseline(watch_files=[test_file])
        orig_watch = sa.DEFAULT_WATCH_FILES
        sa.DEFAULT_WATCH_FILES = [test_file]
        result = sa.check_integrity()
        assert 'total_changes' in result
        assert result['total_changes'] == 0
        sa.DEFAULT_WATCH_FILES = orig_watch
    finally:
        _teardown(tmp)


def test_check_integrity_with_changes():
    """文件完整性检查有变更时返回 total_changes>0 且含 changes 列表。"""
    tmp = _setup()
    try:
        test_file = os.path.join(tmp, 'shadow')
        open(test_file, 'w').write('root:hash:19000:0:99999:7:::\n')
        sa.build_integrity_baseline(watch_files=[test_file])
        open(test_file, 'a').write('daemon:hash:19000:0:99999:7:::\n')
        orig_watch = sa.DEFAULT_WATCH_FILES
        sa.DEFAULT_WATCH_FILES = [test_file]
        result = sa.check_integrity()
        assert result['total_changes'] > 0
        assert 'changes' in result
        assert isinstance(result['changes'], list)
        assert len(result['changes']) > 0
        change = result['changes'][0]
        assert 'path' in change
        assert 'severity' in change
        assert 'detail' in change
        sa.DEFAULT_WATCH_FILES = orig_watch
    finally:
        _teardown(tmp)


def test_add_watch_file_structure():
    """添加监控文件返回结构正确(success/message)。"""
    tmp = _setup()
    try:
        test_file = os.path.join(tmp, 'test_watch.txt')
        open(test_file, 'w').write('test content\n')
        success, msg = sa.add_watch_file(test_file)
        assert isinstance(success, bool)
        assert isinstance(msg, str)
    finally:
        _teardown(tmp)


def test_add_watch_file_nonexistent():
    """添加监控文件对不存在路径的行为(返回 success=True, 但 exists=False 标记文件不存在)。"""
    tmp = _setup()
    try:
        success, msg = sa.add_watch_file('/nonexistent/path/file.txt')
        # 不存在的路径也能添加(标记 exists=False, 用于检测文件是否被创建)
        assert success is True
        assert '已添加' in msg
        # 验证基线中标记 exists=False
        baseline = sa._load_baseline()
        assert '/nonexistent/path/file.txt' in baseline
        assert baseline['/nonexistent/path/file.txt']['exists'] is False
    finally:
        _teardown(tmp)


def test_remove_watch_file_structure():
    """移除监控文件返回结构正确(success/message)。"""
    tmp = _setup()
    try:
        test_file = os.path.join(tmp, 'test_watch.txt')
        open(test_file, 'w').write('test content\n')
        sa.add_watch_file(test_file)
        success, msg = sa.remove_watch_file(test_file)
        assert isinstance(success, bool)
        assert isinstance(msg, str)
    finally:
        _teardown(tmp)


def test_remove_watch_file_nonexistent():
    """移除监控文件拒绝不存在的路径。"""
    tmp = _setup()
    try:
        success, msg = sa.remove_watch_file('/nonexistent/path/file.txt')
        assert success is False
    finally:
        _teardown(tmp)


def test_list_watch_files_structure():
    """监控文件列表返回结构正确(files/total/baseline_file/baseline_ts)。"""
    tmp = _setup()
    try:
        result = sa.list_watch_files()
        assert 'files' in result
        assert 'total' in result
        assert 'baseline_file' in result
        assert 'baseline_ts' in result
        assert isinstance(result['files'], list)
    finally:
        _teardown(tmp)


def test_list_watch_files_with_custom():
    """监控文件列表包含自定义添加的文件。"""
    tmp = _setup()
    try:
        test_file = os.path.join(tmp, 'test_watch.txt')
        open(test_file, 'w').write('test content\n')
        sa.add_watch_file(test_file)
        result = sa.list_watch_files()
        # 自定义文件应在列表中(files 列表包含添加的文件路径)
        file_paths = [f.get('path', '') for f in result['files']]
        assert test_file in file_paths or any(test_file in p for p in file_paths)
    finally:
        _teardown(tmp)


def test_get_disk_io_stats_structure():
    """磁盘 IO 统计返回结构正确(disks/total_reads/total_writes/total_read_mb/total_write_mb/ts)。"""
    result = sa.get_disk_io_stats()
    assert 'disks' in result
    assert 'total_reads' in result
    assert 'total_writes' in result
    assert 'total_read_mb' in result
    assert 'total_write_mb' in result
    assert 'ts' in result
    assert isinstance(result['disks'], list)


def test_get_disk_io_rates_structure():
    """磁盘 IO 速率返回结构正确(disks/total_read_mb_s/total_write_mb_s/total_read_iops/total_write_iops/interval_ms/ts)。"""
    result = sa.get_disk_io_rates(interval_ms=100)
    assert 'disks' in result
    assert 'total_read_mb_s' in result
    assert 'total_write_mb_s' in result
    assert 'total_read_iops' in result
    assert 'total_write_iops' in result
    assert 'interval_ms' in result
    assert 'ts' in result
    assert isinstance(result['disks'], list)


def test_get_network_connections_structure():
    """网络连接返回结构正确(listening/established/established_count)。"""
    result = sa.get_network_connections(limit=10)
    assert 'listening' in result
    assert 'established' in result
    assert 'established_count' in result
    assert isinstance(result['listening'], list)
    assert isinstance(result['established'], list)


def test_query_package_structure():
    """软件包查询返回结构正确(name/version/release/arch/summary/error)。"""
    result = sa.query_package('bash')
    assert 'name' in result or 'error' in result


def test_query_package_nonexistent():
    """软件包查询对不存在的包返回 name 字段(无 error, 表示未安装)。"""
    result = sa.query_package('nonexistent-package-12345')
    # 不存在的包返回 {'name': '...'} 而非 error(表示未安装)
    assert 'name' in result
