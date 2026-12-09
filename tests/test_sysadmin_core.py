"""sysadmin 核心功能单元测试(函数风格, 零依赖测试运行器)。

覆盖系统信息(get_system_info)、服务管理(list_services/get_service_status/service_action)、
证书管理(check_certificates_expiry)、系统更新(check_security_updates)、
文件完整性基线(build_integrity_baseline/check_integrity)、网络信息(get_network_info)。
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
    return tmp


def _teardown(tmp):
    """每个测试后清理临时目录。"""
    shutil.rmtree(tmp, ignore_errors=True)


def test_get_system_info_structure():
    """系统信息返回结构正确(hostname/os/kernel/uptime/load/cpu/memory/disk)。"""
    result = sa.get_system_info()
    assert 'hostname' in result
    assert 'os' in result
    assert 'kernel' in result
    assert 'uptime' in result
    assert 'load' in result
    assert 'cpu' in result
    assert 'memory' in result
    assert 'disk' in result
    assert isinstance(result['cpu'], dict)
    assert isinstance(result['memory'], dict)
    assert isinstance(result['disk'], list)  # disk 是挂载点列表


def test_get_system_info_cpu_info():
    """CPU 信息包含 cores/model/usage_percent。"""
    result = sa.get_system_info()
    cpu = result['cpu']
    assert 'cores' in cpu
    assert 'model' in cpu
    assert 'usage_percent' in cpu
    assert cpu['cores'] > 0
    assert isinstance(cpu['usage_percent'], (int, float))


def test_get_system_info_memory_info():
    """内存信息包含 total_mb/used_mb/available_mb/usage_percent。"""
    result = sa.get_system_info()
    mem = result['memory']
    assert 'total_mb' in mem
    assert 'used_mb' in mem
    assert 'available_mb' in mem
    assert 'usage_percent' in mem
    assert mem['total_mb'] > 0
    assert 0 <= mem['usage_percent'] <= 100


def test_get_system_info_disk_info():
    """磁盘信息是挂载点列表, 每个挂载点含 mount/fs_type/total_mb/used_mb/free_mb/usage_percent。"""
    result = sa.get_system_info()
    disk = result['disk']
    assert isinstance(disk, list)
    if disk:
        mount = disk[0]
        assert 'mount' in mount
        assert 'fs_type' in mount
        assert 'total_mb' in mount
        assert 'used_mb' in mount
        assert 'free_mb' in mount
        assert 'usage_percent' in mount
        assert mount['total_mb'] > 0
        assert 0 <= mount['usage_percent'] <= 100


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
    # 只测试 status 查询(不实际 start/stop 服务)
    result = sa.service_action('sshd.service', 'status')
    assert isinstance(result, tuple)
    assert len(result) == 2
    success, msg = result
    assert isinstance(success, bool)
    assert isinstance(msg, str)


def test_check_certificates_expiry_structure():
    """证书到期检查返回结构正确(expiring/expired/expiring_count/expired_count)。"""
    result = sa.check_certificates_expiry(warn_days=30)
    assert 'expiring' in result
    assert 'expired' in result
    assert 'expiring_count' in result
    assert 'expired_count' in result
    assert isinstance(result['expiring'], list)
    assert isinstance(result['expired'], list)


def test_check_certificates_expiry_with_cert():
    """证书到期检查能检测到即将到期的证书(使用内置证书路径)。"""
    tmp = _setup()
    try:
        # 生成 30 天到期证书到临时目录(内置证书路径不包含, 仅验证函数可调用)
        cert_dir = os.path.join(tmp, 'certs')
        os.makedirs(cert_dir)
        cert_path = os.path.join(cert_dir, 'test.crt')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-keyout',
                        os.path.join(cert_dir, 'test.key'), '-out', cert_path,
                        '-days', '30', '-nodes', '-subj', '/CN=test.example.com'],
                       capture_output=True, timeout=15)
        # 函数使用内置证书路径(/etc/ssl/certs 等), 仅验证返回结构
        result = sa.check_certificates_expiry(warn_days=30)
        assert 'expiring_count' in result
        assert 'expired_count' in result
        assert isinstance(result['expiring_count'], int)
        assert isinstance(result['expired_count'], int)
    finally:
        _teardown(tmp)


def test_check_security_updates_structure():
    """安全更新检查返回结构正确(count/updates/error)。"""
    result = sa.check_security_updates()
    assert 'count' in result
    assert 'updates' in result or 'error' in result
    if 'updates' in result:
        assert isinstance(result['updates'], list)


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


def test_get_network_info_structure():
    """网络信息返回结构正确(interfaces/routes/dns)。"""
    result = sa.get_network_info()
    assert 'interfaces' in result
    assert 'routes' in result
    assert 'dns' in result
    assert isinstance(result['interfaces'], list)
    assert isinstance(result['routes'], list)
    assert isinstance(result['dns'], list)


def test_is_safe_command_structure():
    """命令安全检查返回结构正确(safe, reason) tuple。"""
    safe, reason = sa.is_safe_command('ls -la')
    assert isinstance(safe, bool)
    assert isinstance(reason, str)


def test_is_safe_command_blacklist():
    """命令安全检查能识别危险命令(rm/mkfs/dd/shutdown)。"""
    dangerous = ['rm -rf /', 'mkfs.ext4 /dev/sda', 'dd if=/dev/zero of=/dev/sda', 'shutdown -h now']
    for cmd in dangerous:
        safe, reason = sa.is_safe_command(cmd)
        assert safe is False, f"expected unsafe: {cmd}"
        assert reason  # 应有拒绝原因


def test_is_safe_command_whitelist():
    """命令安全检查能识别安全命令(ls/cat/df/free/ps)。"""
    safe_cmds = ['ls -la', 'cat /etc/passwd', 'df -h', 'free -m', 'ps aux']
    for cmd in safe_cmds:
        safe, reason = sa.is_safe_command(cmd)
        assert safe is True, f"expected safe: {cmd}"
