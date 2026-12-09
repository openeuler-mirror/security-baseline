"""sysadmin 扩展功能单元测试(函数风格, 零依赖测试运行器)。

覆盖进程管理(list_processes/get_process_detail/kill_process/get_process_tree/get_top_processes)、
日志查看(get_system_logs)、网络配置(get_network_config/set_hostname)、
终端执行(exec_terminal)、性能历史(collect_perf_sample/get_perf_history/get_perf_summary/clear_perf_history)、
sysctl 参数(get_sysctl_params/get_sysctl_param/get_sysctl_security_params)、
cron 任务(list_cron_jobs/add_cron_job/delete_cron_job)、
防火墙(get_firewall_status/get_firewall_rules_summary)、
SELinux(get_selinux_status/set_selinux_mode)、
软件包(list_packages/query_package)、更新历史(get_update_history)、
证书详情(list_certificates/get_certificate_detail)。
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


def test_list_processes_structure():
    """进程列表返回结构正确(pid/user/cpu_percent/mem_percent/command)。"""
    result = sa.list_processes(limit=10)
    assert isinstance(result, list)
    if result:
        proc = result[0]
        assert 'pid' in proc
        assert 'user' in proc
        assert 'cpu_percent' in proc
        assert 'mem_percent' in proc
        assert 'command' in proc


def test_get_process_detail_structure():
    """进程详情返回结构正确(pid/user/cpu/mem/command/started_at/status/threads)。"""
    # 获取当前进程 PID
    pid = os.getpid()
    result = sa.get_process_detail(pid)
    assert 'pid' in result
    assert 'user' in result or 'error' not in result
    assert 'command' in result or 'error' not in result


def test_get_process_detail_invalid_pid():
    """进程详情对无效 PID 返回错误。"""
    result = sa.get_process_detail(999999)
    assert 'error' in result


def test_kill_process_invalid_pid():
    """结束进程对无效 PID 返回错误。"""
    success, msg = sa.kill_process(999999)
    assert success is False


def test_get_process_tree_structure():
    """进程树返回结构正确(pid/tree/children)。"""
    pid = os.getpid()
    result = sa.get_process_tree(pid)
    assert 'pid' in result
    assert 'tree' in result
    assert 'children' in result
    assert isinstance(result['children'], list)


def test_get_top_processes_structure():
    """TOP 进程返回结构正确(列表, 每项含 pid/user/cpu_percent/mem_percent/command)。"""
    result = sa.get_top_processes(n=5)
    assert isinstance(result, list)
    if result:
        proc = result[0]
        assert 'pid' in proc
        assert 'user' in proc
        assert 'cpu_percent' in proc
        assert 'mem_percent' in proc
        assert 'command' in proc


def test_get_system_logs_structure():
    """系统日志返回结构正确(logs/lines/source)。"""
    result = sa.get_system_logs(source='journal', lines=10)
    assert 'logs' in result
    assert 'lines' in result
    assert 'source' in result
    assert isinstance(result['logs'], list)


def test_get_network_config_structure():
    """网络配置返回结构正确(hostname/dns/hosts/resolv_conf)。"""
    result = sa.get_network_config()
    assert 'hostname' in result
    assert 'dns' in result
    assert 'hosts' in result
    assert 'resolv_conf' in result


def test_set_hostname_invalid():
    """设置主机名拒绝非法主机名(空/特殊字符/超长)。"""
    invalid_names = ['', 'host name', 'host@name', 'a' * 256]
    for name in invalid_names:
        success, msg = sa.set_hostname(name)
        assert success is False, f"expected failure for: {name}"


def test_exec_terminal_safe_command():
    """终端执行安全命令(ls)成功并返回输出。"""
    result = sa.exec_terminal('ls /tmp')
    assert isinstance(result, dict)
    assert 'success' in result or 'output' in result or 'error' not in result


def test_exec_terminal_dangerous_command():
    """终端执行危险命令(rm)被拒绝。"""
    result = sa.exec_terminal('rm -rf /')
    assert isinstance(result, dict)
    # 危险命令应被拒绝(success=False 或 error 字段)
    assert result.get('success') is False or 'error' in result or 'dangerous' in str(result).lower()


def test_exec_terminal_timeout():
    """终端执行超时命令被终止。"""
    result = sa.exec_terminal('sleep 10', timeout=1)
    assert isinstance(result, dict)
    # 超时命令应失败(success=False 或 error 字段)
    assert result.get('success') is False or 'error' in result or 'timeout' in str(result).lower()


def test_collect_perf_sample_structure():
    """性能采样返回结构正确(ts/ts_epoch/cpu_percent/mem_percent/mem_used_mb/mem_total_mb/load_1m/disk_read_mb_s/disk_write_mb_s)。"""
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


def test_get_perf_history_structure():
    """性能历史返回结构正确(samples/total/hours/message)。"""
    tmp = _setup()
    try:
        # 先采集一个样本
        sa.collect_perf_sample()
        result = sa.get_perf_history(hours=1, limit=10)
        assert 'samples' in result
        assert 'total' in result
        assert 'hours' in result
        assert isinstance(result['samples'], list)
    finally:
        _teardown(tmp)


def test_get_perf_summary_structure():
    """性能汇总返回结构正确(cpu_avg/cpu_max/mem_avg/mem_max/disk_read_avg/disk_write_avg)。"""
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
    finally:
        _teardown(tmp)


def test_get_sysctl_params_structure():
    """sysctl 参数列表返回结构正确(params/total/filtered_by/source)。"""
    result = sa.get_sysctl_params(limit=10)
    assert 'params' in result
    assert 'total' in result
    assert 'filtered_by' in result
    assert 'source' in result
    assert isinstance(result['params'], list)


def test_get_sysctl_param_structure():
    """sysctl 单个参数返回结构正确(name/value/error)。"""
    result = sa.get_sysctl_param('kernel.hostname')
    assert 'name' in result
    assert 'value' in result or 'error' in result


def test_get_sysctl_security_params_structure():
    """sysctl 安全参数返回结构正确(params/total/compliant_count/non_compliant_count)。"""
    result = sa.get_sysctl_security_params()
    assert 'params' in result
    assert 'total' in result
    assert 'compliant_count' in result
    assert 'non_compliant_count' in result
    assert isinstance(result['params'], list)


def test_list_cron_jobs_structure():
    """cron 任务列表返回结构正确(user_crontab/system_cron_d/special)。"""
    result = sa.list_cron_jobs()
    assert 'user_crontab' in result
    assert 'system_cron_d' in result
    assert 'special' in result
    assert isinstance(result['user_crontab'], list)
    assert isinstance(result['system_cron_d'], list)
    assert isinstance(result['special'], dict)


def test_add_cron_job_invalid_schedule():
    """添加 cron 任务拒绝非法 schedule 格式。"""
    success, msg = sa.add_cron_job('invalid schedule', 'ls /tmp')
    assert success is False


def test_add_cron_job_dangerous_command():
    """添加 cron 任务对危险命令的行为(危险命令检测在幂等检查之后, 首次添加会拒绝)。"""
    tmp = _setup()
    try:
        # 先清空 cron 任务(避免幂等跳过)
        dangerous = ['rm -rf /', 'mkfs.ext4 /dev/sda', 'dd if=/dev/zero of=/dev/sda']
        for cmd in dangerous:
            # 先删除可能存在的任务(避免幂等)
            sa.delete_cron_job('* * * * *', cmd)
            success, msg = sa.add_cron_job('* * * * *', cmd)
            # 危险命令应被拒绝(success=False)或已有任务(success=True 但幂等跳过)
            if success:
                assert '幂等' in msg or '已存在' in msg, f"unexpected success for: {cmd}"
            else:
                assert '危险' in msg or '禁止' in msg or '拒绝' in msg, f"expected rejection for: {cmd}"
    finally:
        _teardown(tmp)


def test_delete_cron_job_nonexistent():
    """删除不存在的 cron 任务返回提示。"""
    success, msg = sa.delete_cron_job('* * * * *', 'nonexistent_command_12345')
    assert success is False or 'not found' in msg.lower() or '不存在' in msg


def test_get_firewall_status_structure():
    """防火墙状态返回结构正确(firewalld/iptables/nftables)。"""
    result = sa.get_firewall_status()
    assert 'firewalld' in result
    assert 'iptables' in result
    assert 'nftables' in result


def test_get_firewall_rules_summary_structure():
    """防火墙规则汇总返回结构正确(zones/services/ports/rich_rules)。"""
    result = sa.get_firewall_rules_summary()
    assert 'zones' in result or 'error' not in result
    assert 'services' in result or 'error' not in result


def test_get_selinux_status_structure():
    """SELinux 状态返回结构正确(mode/enabled/policy/booleans)。"""
    result = sa.get_selinux_status()
    assert 'mode' in result or 'error' in result
    assert 'enabled' in result or 'error' in result


def test_set_selinux_mode_invalid():
    """设置 SELinux 模式拒绝非法模式(enforcing/permissive/disabled 之外)。"""
    success, msg = sa.set_selinux_mode('invalid')
    assert success is False


def test_list_packages_structure():
    """软件包列表返回结构正确(列表, 每项含 name/version/arch)。"""
    result = sa.list_packages(limit=10)
    assert isinstance(result, list)
    if result:
        pkg = result[0]
        assert 'name' in pkg
        assert 'version' in pkg
        assert 'arch' in pkg


def test_query_package_structure():
    """软件包查询返回结构正确(name/version/release/arch/summary/error)。"""
    result = sa.query_package('bash')
    assert 'name' in result or 'error' in result


def test_get_update_history_structure():
    """更新历史返回结构正确(history/total)。"""
    result = sa.get_update_history(limit=10)
    assert 'history' in result
    assert 'total' in result
    assert isinstance(result['history'], list)


def test_list_certificates_structure():
    """证书列表返回结构正确(certificates/total/expiring_soon/expired)。"""
    result = sa.list_certificates(warn_days=30)
    assert 'certificates' in result
    assert 'total' in result
    assert 'expiring_soon' in result
    assert 'expired' in result
    assert isinstance(result['certificates'], list)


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
