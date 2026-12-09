# -*- coding: utf-8 -*-
"""policy_config.set_policy 类型校验回归测试(模块级函数风格)。

覆盖 2026-12 修复: set_policy 接受任意类型 value 污染策略文件,
加固项运行期类型比较崩掉(password.min_length 写 "abc" -> int 比较 TypeError)。

规则: DEFAULT_POLICY 已知键按默认值类型校验; bool 是 int 子类单独处理;
默认值 None 的键(grub.password/lean.items)放行任意类型; 未知键放行。
"""

import os
import shutil
import sys
import tempfile

_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _dirpath, _dirnames, _files in os.walk(_SRC):
    _dirnames[:] = [d for d in _dirnames if d != "__pycache__"]
    sys.path.insert(0, _dirpath)


def _mk_policy(tmp):
    """构造使用临时 POLICY_FILE 的 policy_config 模块(并清缓存)。"""
    import policy_config as pc
    pc.POLICY_FILE = os.path.join(tmp, "policy.json")
    pc._POLICY_CACHE = None
    return pc


# ---------------- 已知键类型校验 ----------------

def test_set_policy_int_key_accepts_int():
    """int 键(password.min_length)接受整数。"""
    tmp = tempfile.mkdtemp()
    try:
        pc = _mk_policy(tmp)
        ok, msg = pc.set_policy("password.min_length", 12)
        assert ok, msg
        assert pc.get_policy("password.min_length") == 12
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_set_policy_int_key_rejects_string():
    """int 键拒绝字符串(防 'abc' 污染让 int 比较崩)。"""
    tmp = tempfile.mkdtemp()
    try:
        pc = _mk_policy(tmp)
        ok, msg = pc.set_policy("password.min_length", "abc")
        assert ok is False, "字符串不应写入 int 键"
        assert "整数" in msg, "错误信息应指明需要整数: %s" % msg
        # 默认值未被污染
        assert pc.get_policy("password.min_length") == 8
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_set_policy_int_key_rejects_bool():
    """int 键拒绝 bool(True 是 int 子类, 但语义上不应写入 int 阈值)。"""
    tmp = tempfile.mkdtemp()
    try:
        pc = _mk_policy(tmp)
        ok, msg = pc.set_policy("password.min_length", True)
        assert ok is False, "bool 不应写入 int 键"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_set_policy_bool_key_accepts_bool():
    """bool 键(login_lock.even_deny_root)接受布尔。"""
    tmp = tempfile.mkdtemp()
    try:
        pc = _mk_policy(tmp)
        ok, msg = pc.set_policy("login_lock.even_deny_root", False)
        assert ok, msg
        assert pc.get_policy("login_lock.even_deny_root") is False
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_set_policy_bool_key_rejects_int():
    """bool 键拒绝 int(1 不应写入布尔键, 防语义混淆)。"""
    tmp = tempfile.mkdtemp()
    try:
        pc = _mk_policy(tmp)
        ok, msg = pc.set_policy("login_lock.even_deny_root", 1)
        assert ok is False, "int 不应写入 bool 键"
        assert "布尔" in msg, "错误信息应指明需要布尔值: %s" % msg
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_set_policy_str_key_accepts_str():
    """str 键(session.umask)接受字符串。"""
    tmp = tempfile.mkdtemp()
    try:
        pc = _mk_policy(tmp)
        ok, msg = pc.set_policy("session.umask", "022")
        assert ok, msg
        assert pc.get_policy("session.umask") == "022"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_set_policy_str_key_rejects_int():
    """str 键拒绝 int(umask 写数字会字符串操作崩)。"""
    tmp = tempfile.mkdtemp()
    try:
        pc = _mk_policy(tmp)
        ok, msg = pc.set_policy("session.umask", 22)
        assert ok is False, "int 不应写入 str 键"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------- None 默认值键放行 ----------------

def test_set_policy_none_default_accepts_string():
    """grub.password(None 默认)接受字符串。"""
    tmp = tempfile.mkdtemp()
    try:
        pc = _mk_policy(tmp)
        ok, msg = pc.set_policy("grub.password", "Str0ng!Pass")
        assert ok, msg
        assert pc.get_policy("grub.password") == "Str0ng!Pass"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_set_policy_none_default_accepts_list():
    """lean.items(None 默认)接受列表(自定义精简范围)。"""
    tmp = tempfile.mkdtemp()
    try:
        pc = _mk_policy(tmp)
        ok, msg = pc.set_policy("lean.items", [1, 2, 340])
        assert ok, msg
        assert pc.get_policy("lean.items") == [1, 2, 340]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_set_policy_none_default_accepts_none():
    """None 默认键也接受 None(回退默认语义)。"""
    tmp = tempfile.mkdtemp()
    try:
        pc = _mk_policy(tmp)
        ok, msg = pc.set_policy("lean.items", None)
        assert ok, msg
        assert pc.get_policy("lean.items") is None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------- 未知键放行(扩展性) ----------------

def test_set_policy_unknown_key_passes():
    """未知键(自定义扩展点)不做类型校验, 任意类型放行。"""
    tmp = tempfile.mkdtemp()
    try:
        pc = _mk_policy(tmp)
        ok, msg = pc.set_policy("custom.new_feature", {"nested": [1, "x"]})
        assert ok, "未知键应放行: %s" % msg
        assert pc.get_policy("custom.new_feature") == {"nested": [1, "x"]}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_set_policy_nested_known_key():
    """嵌套已知键(audit.max_log_file)同样校验类型。"""
    tmp = tempfile.mkdtemp()
    try:
        pc = _mk_policy(tmp)
        ok, msg = pc.set_policy("audit.max_log_file", 200)
        assert ok, msg
        ok, msg = pc.set_policy("audit.max_log_file", "big")
        assert ok is False, "嵌套 int 键也应拒绝字符串"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
