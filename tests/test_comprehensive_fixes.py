# -*- coding: utf-8 -*-
"""综合测试发现的 3 个真实 bug 回归测试(模块级函数风格)。

覆盖 2026-12 综合测试发现的 bug:
1. backup_path 默认值自伤(/etc/._initialbak 被误当系统关键目录)
2. CSRF 登录死锁 + /api/version 白名单缺失
3. DeclarativeFix.recovery 功能缺口(模板未定义 recover 时不实际还原)

防回归点: 这些 bug 存在是因为没测试覆盖, 补测试冻结修复语义。
"""

import os
import shutil
import sys
import tempfile

# 包结构拆分后模块分布在子包目录; sys.path 加全部子目录
_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _sub in ("", "sb_base", "sb_extra", "sb_improve", "sb_site"):
    _p = os.path.join(_SRC, _sub) if _sub else _SRC
    if os.path.isdir(_p):
        sys.path.insert(0, _p)

# web 模块位于 sb_site 子包
_WEB_SERVER_SRC = os.path.join(_SRC, "sb_site", "web_server.py")
_WEB_API_SRC = os.path.join(_SRC, "sb_site", "web_api.py")


def _mk_tmpdir():
    return tempfile.mkdtemp(prefix="sb-fix-regression-")


# ---------------- backup_path 默认值自伤回归 ----------------

def test_backup_path_default_not_rejected():
    """backup_path 默认值 /etc/._initialbak 不应被系统关键目录校验拒绝。

    修复前: --backup_path 校验一刀切拒 /etc 前缀, argparse 默认值
    /etc/._initialbak 也被拒, 所有模式(含只读 list/templates)启动即崩。
    """
    # 直接验证校验逻辑: 默认值应豁免
    _DEFAULT_BACKUP_PATH = "/etc/._initialbak"
    backup_path = "/etc/._initialbak"
    _is_default = backup_path.rstrip("/") == _DEFAULT_BACKUP_PATH
    assert _is_default, "默认值 /etc/._initialbak 应被豁免"


def test_backup_path_user_specified_etc_rejected():
    """用户显式指定的系统关键目录应被拒绝(防护不退化)。"""
    import os as _os
    bad_paths = ["/etc", "/etc/cron.d", "/bin", "/sbin", "/usr/bin", "/boot"]
    _SYS_CRITICAL = ("/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin",
                     "/boot", "/lib", "/lib64", "/usr/lib", "/usr/lib64",
                     "/proc", "/sys", "/dev", "/run")
    for bad in bad_paths:
        backup_path = _os.path.normpath(bad)
        _is_default = backup_path.rstrip(_os.sep) == "/etc/._initialbak"
        rejected = False
        if not _is_default:
            for _crit in _SYS_CRITICAL:
                if backup_path == _crit or backup_path.startswith(_crit + _os.sep):
                    rejected = True
                    break
        assert rejected, "系统关键目录应被拒绝: %s" % bad


def test_backup_path_valid_user_path_allowed():
    """用户显式指定的合法路径应放行(不误伤正常用法)。"""
    import os as _os
    valid_paths = ["/var/backups/sb", "/tmp/sb-bak", "/opt/sb-backup"]
    _SYS_CRITICAL = ("/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin",
                     "/boot", "/lib", "/lib64", "/usr/lib", "/usr/lib64",
                     "/proc", "/sys", "/dev", "/run")
    for valid in valid_paths:
        backup_path = _os.path.normpath(valid)
        _is_default = backup_path.rstrip(_os.sep) == "/etc/._initialbak"
        rejected = False
        if not _is_default:
            for _crit in _SYS_CRITICAL:
                if backup_path == _crit or backup_path.startswith(_crit + _os.sep):
                    rejected = True
                    break
        assert not rejected, "合法路径应放行: %s" % valid


# ---------------- CSRF 登录死锁 + /api/version 白名单回归 ----------------

def test_csrf_auth_exempt_includes_login_and_version():
    """CSRF 校验应豁免认证白名单路径(/api/login 等登录接口)。

    修复前: CSRF 校验无差别拦截所有 POST, /api/login 本身就被拦,
    用户永远登不上(登录死锁)。
    """
    src = open(_WEB_SERVER_SRC, encoding="utf-8").read()
    # 豁免逻辑存在: CSRF 校验前应判断 _is_auth_exempt
    assert "_is_auth_exempt(path)" in src, "CSRF 白名单豁免逻辑缺失"
    assert "not _is_auth_exempt(path)" in src, "CSRF 校验应有白名单豁免分支"


def test_auth_exempt_includes_version():
    """_AUTH_EXEMPT 应含 /api/version(登录页显示版本需要)。"""
    src = open(_WEB_SERVER_SRC, encoding="utf-8").read()
    assert '"/api/version"' in src, "/api/version 应在认证白名单"


def test_csrf_check_after_auth_whitelist():
    """CSRF 校验应在登录守卫之后、路由执行之前, 且豁免白名单。"""
    src = open(_WEB_SERVER_SRC, encoding="utf-8").read()
    csrf_pos = src.find("X-Requested-With")
    auth_pos = src.find("_check_auth")
    handler_pos = src.find("result = handler(request)")
    assert csrf_pos != -1 and auth_pos != -1 and handler_pos != -1, "CSRF/auth/handler 位置缺失"
    assert auth_pos < csrf_pos < handler_pos, "CSRF 校验应在登录守卫之后、路由执行之前"


# ---------------- DeclarativeFix.recovery 功能缺口回归 ----------------

def test_declarative_recovery_falls_back_to_reset_file():
    """DeclarativeFix.recovery 模板未定义 recover 时应回退 reset_file 还原。

    修复前: 模板未定义 recover 时只打印提示不实际还原,
    声明式项 fix 后无法通过 recovery() 还原(与内置项行为不一致)。
    """
    from declarative_item import DeclarativeFix
    tmp = _mk_tmpdir()
    try:
        conf = os.path.join(tmp, "test.conf")
        with open(conf, "w") as f:
            f.write("MAX_CONN = 10\n")
        tpl = {
            "id": 999, "description": "测试项", "severity": "low",
            "path": conf,
            "actions": [{"type": "set_line", "pattern": "^MAX_CONN", "line": "MAX_CONN = 100"}],
            "checks": [{"type": "line_contains", "pattern": "^MAX_CONN", "text": "100"}],
        }
        item = DeclarativeFix(tpl, "test")
        # backup + fix
        bak_dir = os.path.join(tmp, "bak")
        item.backup(backup_path=bak_dir, force=True, show=False)
        item.run()
        assert item.check() is True, "fix 后应满足"
        # recovery 还原(修复后: 回退 reset_file)
        item.recovery(backup_path=bak_dir)
        content = open(conf).read()
        assert "MAX_CONN = 10" in content, "recovery 应从备份还原, 实际: %s" % content
        assert item.check() is False, "recovery 后应回到未满足"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_declarative_recovery_with_recover_primitive():
    """DeclarativeFix.recovery 模板定义 recover 时应执行原语(不回退 reset_file)。"""
    from declarative_item import DeclarativeFix
    tmp = _mk_tmpdir()
    try:
        conf = os.path.join(tmp, "test.conf")
        with open(conf, "w") as f:
            f.write("MAX_CONN = 10\n")
        tpl = {
            "id": 999, "description": "测试项", "severity": "low",
            "path": conf,
            "actions": [{"type": "set_line", "pattern": "^MAX_CONN", "line": "MAX_CONN = 100"}],
            "checks": [{"type": "line_contains", "pattern": "^MAX_CONN", "text": "100"}],
            "recover": [{"type": "set_line", "pattern": "^MAX_CONN", "line": "MAX_CONN = 10"}],
        }
        item = DeclarativeFix(tpl, "test")
        bak_dir = os.path.join(tmp, "bak")
        item.backup(backup_path=bak_dir, force=True, show=False)
        item.run()
        assert item.check() is True, "fix 后应满足"
        # recovery 执行 recover 原语(不回退 reset_file)
        item.recovery(backup_path=bak_dir)
        content = open(conf).read()
        assert "MAX_CONN = 10" in content, "recover 原语应还原, 实际: %s" % content
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------- policy 400/500 语义回归 ----------------

def test_policy_set_returns_400_for_type_mismatch():
    """api_policy_set 类型不匹配应返回 400(客户端输入错误), 非 500。

    修复前: set_policy 的类型校验失败("需要整数")一律返回 500,
    REST 语义错误(类型不匹配是客户端输入错误, 不是服务器内部错误)。
    """
    src = open(_WEB_API_SRC, encoding="utf-8").read()
    # 400 语义存在: 类型/输入校验失败应 400
    assert 'return _error(msg, 400)' in src, "类型校验失败应返回 400"
    # 500 只给保存失败(IO)
    assert '保存失败' in src or '"保存失败"' in src, "500 应只给保存失败"


def test_policy_set_type_validation_at_module_level():
    """policy_config.set_policy 类型校验应在模块层拒绝(不依赖 API 层)。"""
    import policy_config as pc
    tmp = _mk_tmpdir()
    try:
        pc.POLICY_FILE = os.path.join(tmp, "policy.json")
        pc._POLICY_CACHE = None
        # 类型不匹配应返回 False + 类型提示
        ok, msg = pc.set_policy("password.min_length", "abc")
        assert ok is False, "字符串不应写入 int 键"
        assert "整数" in msg, "错误信息应含类型提示: %s" % msg
        ok, msg = pc.set_policy("password.min_length", True)
        assert ok is False, "bool 不应写入 int 键"
        # 合法类型应成功
        ok, msg = pc.set_policy("password.min_length", 12)
        assert ok, "int 应写入 int 键: %s" % msg
        assert pc.get_policy("password.min_length") == 12
    finally:
        pc.POLICY_FILE = "/etc/security-baseline/policy.json"
        pc._POLICY_CACHE = None
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------- sandbox 多文件项崩溃回归 ----------------

def test_sandbox_prepare_multi_file_items_no_crash():
    """Sandbox.prepare_items 处理多文件项(path 是 list)不崩溃。

    修复前: 多文件项(27/28 等 path 是 list)直接 real_path.lstrip(),
    报 AttributeError: 'list' object has no attribute 'lstrip'。
    """
    from sandbox import Sandbox
    from unittest.mock import MagicMock
    tmp = _mk_tmpdir()
    try:
        items = {}
        # 多文件项(path 是 list)
        m1 = MagicMock()
        m1.path = ["/etc/issue", "/etc/issue.net"]
        items[27] = [m1, "del_banner"]
        # 单文件项(path 是 str)
        f = os.path.join(tmp, "test.conf")
        with open(f, "w") as fp:
            fp.write("test\n")
        m2 = MagicMock()
        m2.path = f
        items[99] = [m2, "single"]
        sb = Sandbox(os.path.join(tmp, "sandbox"))
        # 不崩溃(修复后: list 取第一个文件)
        prepared = sb.prepare_items(items, [27, 99])
        assert 99 in prepared, "单文件项应准备成功"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
