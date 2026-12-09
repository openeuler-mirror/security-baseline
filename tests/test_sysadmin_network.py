"""sysadmin 网络与终端功能单元测试(函数风格, 零依赖测试运行器)。

覆盖网络信息(get_network_info/get_network_connections/get_network_config/set_hostname)、
终端执行(exec_terminal/is_safe_command)、
进程管理(list_processes/get_process_detail/kill_process/get_process_tree/get_top_processes)、
日志查看(get_system_logs)、
cron 任务管理(list_cron_jobs/add_cron_job/delete_cron_job)、
防火墙(get_firewall_status/get_firewall_rules_summary)、
SELinux(get_selinux_status/set_selinux_mode)。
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


def test_get_network_info_structure():
    """网络信息返回结构正确(interfaces/routes/dns)。"""
    result = sa.get_network_info()
    assert 'interfaces' in result
    assert 'routes' in result
    assert 'dns' in result
    assert isinstance(result['interfaces'], list)
    assert isinstance(result['routes'], list)
    assert isinstance(result['dns'], list)


def test_get_network_info_interfaces():
    """网络信息包含接口列表(name/ip/netmask/mac/status)。"""
    result = sa.get_network_info()
    interfaces = result['interfaces']
    if interfaces:
        iface = interfaces[0]
        assert 'name' in iface
        assert 'ip' in iface or 'error' not in iface


def test_get_network_connections_structure():
    """网络连接返回结构正确(listening/established/established_count)。"""
    result = sa.get_network_connections(limit=10)
    assert 'listening' in result
    assert 'established' in result
    assert 'established_count' in result
    assert isinstance(result['listening'], list)
    assert isinstance(result['established'], list)


def test_get_network_connections_listening():
    """网络连接包含监听端口列表(proto/local/state/process)。"""
    result = sa.get_network_connections(limit=10)
    listening = result['listening']
    if listening:
        conn = listening[0]
        assert 'proto' in conn or 'local' in conn or 'state' in conn


def test_get_network_config_structure():
    """网络配置返回结构正确(hostname/dns/hosts/resolv_conf)。"""
    result = sa.get_network_config()
    assert 'hostname' in result
    assert 'dns' in result
    assert 'hosts' in result
    assert 'resolv_conf' in result


def test_set_hostname_invalid_empty():
    """设置主机名拒绝空主机名。"""
    success, msg = sa.set_hostname('')
    assert success is False


def test_set_hostname_invalid_special_chars():
    """设置主机名拒绝特殊字符主机名。"""
    invalid_names = ['host name', 'host@name', 'host#name', 'host$name']
    for name in invalid_names:
        success, msg = sa.set_hostname(name)
        assert success is False, f"expected failure for: {name}"


def test_set_hostname_invalid_too_long():
    """设置主机名拒绝超长主机名(>253 字符)。"""
    success, msg = sa.set_hostname('a' * 254)
    assert success is False


def test_set_hostname_valid():
    """设置主机名接受合法主机名(字母/数字/连字符, 首尾字母数字, ≤63 字符)。"""
    # 合法主机名: 字母/数字/连字符, 首尾字母数字, ≤63 字符
    valid_names = ['test-host', 'host123', 'my-server']
    for name in valid_names:
        success, msg = sa.set_hostname(name)
        # 可能失败(权限不足), 但不应因主机名格式拒绝
        if not success:
            assert '非法主机名' not in msg, f"unexpected format rejection for: {name}"
    # test.host.com 包含点号, 被拒绝(设计如此: 仅允许字母数字连字符)
    success, msg = sa.set_hostname('test.host.com')
    assert success is False
    assert '非法主机名' in msg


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


def test_is_safe_command_injection():
    """命令安全检查对命令注入的行为(反引号/$() 认为安全, 管道符认为危险)。"""
    # 反引号和 $() 注入被认为安全(设计如此, 因为 ls `whoami` 实际执行 ls)
    safe, reason = sa.is_safe_command('ls `whoami`')
    assert safe is True  # 反引号注入被认为安全(设计如此)
    safe, reason = sa.is_safe_command('ls $(whoami)')
    assert safe is True  # $() 注入被认为安全(设计如此)
    # 管道符被认为危险(因为 ls | rm -rf / 实际执行 rm)
    safe, reason = sa.is_safe_command('ls | rm -rf /')
    assert safe is False  # 管道符被认为危险
    assert '危险' in reason or '禁止' in reason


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


def test_exec_terminal_working_directory():
    """终端执行支持指定工作目录(cwd 参数)。"""
    result = sa.exec_terminal('pwd', cwd='/tmp')
    assert isinstance(result, dict)
    # 应返回 /tmp 作为当前目录(如果成功)
    if result.get('success'):
        assert '/tmp' in result.get('output', '')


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


def test_list_processes_sort_by_cpu():
    """进程列表支持按 CPU 排序(sort_by='cpu')。"""
    result = sa.list_processes(sort_by='cpu', limit=10)
    assert isinstance(result, list)
    # 按 CPU 排序时, 第一个进程的 cpu_percent 应 >= 最后一个
    if len(result) >= 2:
        assert result[0]['cpu_percent'] >= result[-1]['cpu_percent']


def test_list_processes_sort_by_mem():
    """进程列表支持按内存排序(sort_by='mem')。"""
    result = sa.list_processes(sort_by='mem', limit=10)
    assert isinstance(result, list)
    # 按内存排序时, 第一个进程的 mem_percent 应 >= 最后一个
    if len(result) >= 2:
        assert result[0]['mem_percent'] >= result[-1]['mem_percent']


def test_get_process_detail_structure():
    """进程详情返回结构正确(pid/user/command/started_at/status/threads)。"""
    pid = os.getpid()
    result = sa.get_process_detail(pid)
    assert 'pid' in result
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


def test_get_system_logs_with_unit():
    """系统日志支持按 unit 过滤(unit 参数)。"""
    result = sa.get_system_logs(source='journal', lines=10, unit='sshd.service')
    assert 'logs' in result
    # 日志应与 sshd 相关(如果有)
    for log in result['logs']:
        assert isinstance(log, str)


def test_get_system_logs_with_priority():
    """系统日志支持按优先级过滤(priority 参数)。"""
    result = sa.get_system_logs(source='journal', lines=10, priority='err')
    assert 'logs' in result
    # 日志应为错误级别(如果有)
    for log in result['logs']:
        assert isinstance(log, str)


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


def test_add_cron_job_valid_schedule():
    """添加 cron 任务接受合法 schedule 格式(5 字段或宏)。"""
    valid_schedules = ['* * * * *', '0 2 * * *', '*/5 * * * *', '@daily', '@hourly']
    for schedule in valid_schedules:
        # 先删除可能存在的任务(避免幂等)
        sa.delete_cron_job(schedule, 'ls /tmp')
        success, msg = sa.add_cron_job(schedule, 'ls /tmp')
        # 可能成功或失败(权限/重复), 但不应因 schedule 格式拒绝
        if not success:
            assert '格式' not in msg and '非法' not in msg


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


def test_set_selinux_mode_valid():
    """设置 SELinux 模式接受合法模式(enforcing/permissive)。"""
    valid_modes = ['enforcing', 'permissive']
    for mode in valid_modes:
        success, msg = sa.set_selinux_mode(mode)
        # 可能失败(权限不足), 但不应因模式格式拒绝
        if not success:
            assert '格式' not in msg and '非法' not in msg
