# -*- coding: utf-8 -*-
"""加固项参数化回归测试(0.1.1-11)。

覆盖需求: 加固项的可变参数(端口/超时/限制)从 policy 文件读取, 代码写默认值,
配置不一致时按配置执行, 且 check 与 run 用同一参数源。

防回归点: 若某次改动把参数化改回硬编码(如 _tmout 不再读 policy), 或
run 用 policy 参数而 check 仍用硬编码(判定不一致), 此测试会失败。

测试方式: 用临时 policy.json 写入非默认值, 验证各参数读取函数返回新值
(证明确实从 policy 读取而非硬编码), 并验证 suggestion 含配置值。
"""

import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "security-baseline"))
for _sub in ("sb_base", "sb_extra", "sb_improve", "sb_site"):
    _p = os.path.join(os.path.dirname(__file__), "..", "security-baseline", _sub)
    if os.path.isdir(_p):
        sys.path.insert(0, _p)


def _with_tmp_policy(policy_dict, fn):
    """在临时 policy.json 环境下执行 fn(隔离 /etc 写入, 测后恢复)。"""
    import policy_config
    tmp = tempfile.mkdtemp()
    tmp_policy = os.path.join(tmp, "policy.json")
    orig_file = policy_config.POLICY_FILE
    orig_cache = getattr(policy_config, "_POLICY_CACHE", None)
    try:
        policy_config.POLICY_FILE = tmp_policy
        if policy_dict is not None:
            with open(tmp_policy, "w", encoding="utf-8") as f:
                json.dump(policy_dict, f)
        policy_config._POLICY_CACHE = None  # 强制重读
        fn()
    finally:
        policy_config.POLICY_FILE = orig_file
        policy_config._POLICY_CACHE = orig_cache
        shutil.rmtree(tmp, ignore_errors=True)


def test_login_tmout_parameterized():
    """LOGIN_TMOUT(#10) 超时参数从 policy session.tmout 读取。"""
    from account_fixed import LOGIN_TMOUT
    # 默认值
    def _default():
        assert LOGIN_TMOUT._tmout() == 300, "默认应 300"
    _with_tmp_policy(None, _default)
    # 配置覆盖
    def _override():
        assert LOGIN_TMOUT._tmout() == 600, "配置 600 应生效"
        assert "600s" in LOGIN_TMOUT().suggestion, "suggestion 应按配置显示"
    _with_tmp_policy({"session": {"tmout": 600}}, _override)


def test_rebuild_file_parameterized():
    """REBUILD_FILE(#4) 密码 4 参数从 policy password.* 读取。"""
    from account_fixed import REBUILD_FILE
    def _override():
        p = REBUILD_FILE._passwd_policy()
        assert p["max_days"] == 60 and p["min_length"] == 12, "覆盖失败: %s" % p
        assert p["min_days"] == 1 and p["warn_age"] == 7, "未配置键应用默认"
    _with_tmp_policy({"password": {"max_days": 60, "min_length": 12}}, _override)


def test_login_lock_parameterized():
    """LOGIN_USER_FALSE(#6) 锁定参数从 policy login_lock.* 读取。"""
    from account_fixed import LOGIN_USER_FALSE
    def _override():
        p = LOGIN_USER_FALSE._lock_policy()
        assert p["deny"] == 3 and p["unlock_time"] == 180, "覆盖失败: %s" % p
        line = LOGIN_USER_FALSE._build_line(p)
        assert "deny=3" in line and "unlock_time=180" in line
    _with_tmp_policy({"login_lock": {"deny": 3, "unlock_time": 180}}, _override)


def test_umask_parameterized():
    """REBUILD_UMASK(#7) umask 从 policy session.umask 读取。"""
    from account_fixed import REBUILD_UMASK
    def _override():
        assert REBUILD_UMASK._umask() == "077", "配置 077 应生效"
    _with_tmp_policy({"session": {"umask": "077"}}, _override)


def test_ssh_port_parameterized():
    """SSH_PORT(#23) 目标端口从 policy ssh.port 读取。"""
    from service_fixed import SSH_PORT
    def _override():
        assert SSH_PORT._ssh_port() == 2200, "配置 2200 应生效"
        assert "2200" in SSH_PORT().suggestion, "suggestion 应按配置显示"
    _with_tmp_policy({"ssh": {"port": 2200}}, _override)


def test_ssh_extra_parameterized():
    """SSH_MAX_AUTH_TRIES(#241)/SSH_IDLE_TIMEOUT(#243) 从 policy ssh.* 读取。"""
    from service_fixed_ext import _ssh_int_policy
    def _override():
        assert _ssh_int_policy("max_auth_tries", 4, 2, 10) == 3
        assert _ssh_int_policy("idle_interval", 300, 60, 3600) == 600
        assert _ssh_int_policy("idle_count_max", 0, 0, 10) == 5
    _with_tmp_policy({"ssh": {"max_auth_tries": 3, "idle_interval": 600,
                              "idle_count_max": 5}}, _override)


def test_audit_rotate_parameterized():
    """AUDIT_LOG_ROTATE(#291) 轮转参数从 policy audit.* 读取。"""
    from audit_fixed_ext import _audit_int_policy
    def _override():
        assert _audit_int_policy("max_log_file", 100, 10, 1024) == 200
        assert _audit_int_policy("num_logs", 180, 2, 1024) == 50
    _with_tmp_policy({"audit": {"max_log_file": 200, "num_logs": 50}}, _override)


def test_parameterized_clamps_hold():
    """参数化读取的范围钳制生效(防越界值写入系统配置)。"""
    from service_fixed import SSH_PORT
    from service_fixed_ext import _ssh_int_policy
    from account_fixed import LOGIN_TMOUT
    def _check():
        # 下限钳制
        assert SSH_PORT._ssh_port() == 1024, "端口下限应 1024"
        assert LOGIN_TMOUT._tmout() == 60, "超时下限应 60"
        assert _ssh_int_policy("max_auth_tries", 4, 2, 10) == 2, "认证次数下限应 2"
    _with_tmp_policy({"ssh": {"port": 80, "max_auth_tries": 1},
                      "session": {"tmout": 5}}, _check)


def test_parameterized_invalid_fallback():
    """参数化读取的非法值回退默认(防脏配置导致崩溃或写入非法值)。"""
    from service_fixed import SSH_PORT
    from account_fixed import REBUILD_UMASK, LOGIN_TMOUT
    def _check():
        assert SSH_PORT._ssh_port() == 22222, "非法端口应回退 22222"
        assert LOGIN_TMOUT._tmout() == 300, "非法超时应回退 300"
        assert REBUILD_UMASK._umask() == "027", "非法 umask 应回退 027"
    _with_tmp_policy({"ssh": {"port": "not-a-port"},
                      "session": {"tmout": "bad", "umask": "999"}}, _check)
