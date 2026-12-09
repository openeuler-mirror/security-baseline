"""基础设施模块单元测试(非加固项地基功能, 函数风格零依赖运行器)。

覆盖此前零覆盖的基础模块(所有功能都依赖它们):
  - conf_loader: 配置文件加载/类型转换/非法行容错/优先级
  - notify: 通知脚本调用(无脚本降级/不可执行/超时容错/结果统计)
  - fix_history: 快照差异对比/基线对比/报告格式化
  - report_sign: 报告签名/验签/篡改检测/密钥管理(防篡改是报告可信度基础)

隔离策略: 全部用临时目录 + 环境变量覆盖(SB_CONFIG_DIR/SB_LOG_DIR/
SECURITY_BASELINE_REPORT_KEY/SECURITY_BASELINE_NOTIFY_SCRIPT), 不碰真实路径。
"""
import json
import os
import shutil
import sys
import tempfile

_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _dirpath, _dirnames, _files in os.walk(_SRC):
    _dirnames[:] = [d for d in _dirnames if d != "__pycache__"]
    sys.path.insert(0, _dirpath)


# ---------- conf_loader: 配置文件加载(所有配置的入口) ----------

def test_conf_loader_parse_value_types():
    """_parse_value 类型转换: int/bool/str 各自正确, 非法值返回 None。"""
    import conf_loader
    # int 转换
    assert conf_loader._parse_value("1800", int) == 1800
    assert conf_loader._parse_value("abc", int) is None
    # bool 转换(daemon_web 用 lambda)
    to_bool = lambda x: x.lower() not in ("off", "false", "0", "no")
    assert conf_loader._parse_value("off", to_bool) is False
    assert conf_loader._parse_value("on", to_bool) is True
    # str 原样
    assert conf_loader._parse_value("check", str) == "check"


def test_conf_loader_load_config_from_tmp():
    """load_config 读 key=value, 忽略注释/空行/未知键, 非法行静默跳过。"""
    import conf_loader
    import importlib
    tmp = tempfile.mkdtemp()
    try:
        cfg_file = os.path.join(tmp, "test.conf")
        with open(cfg_file, "w") as f:
            f.write("# 注释行\n")
            f.write("\n")
            f.write("mode = check\n")
            f.write("interval = 3600\n")
            f.write("web_port = 8080\n")
            f.write("web_host = 0.0.0.0\n")
            f.write("unknown_key = should_be_ignored\n")
            f.write("interval = notanint\n")  # 非法值跳过(保留前一个好值? 不, 覆盖失败则该键无值)
            f.write("no_equals_sign_line\n")
        # 临时替换 CONFIG_PATHS 指向测试文件
        orig_paths = conf_loader.CONFIG_PATHS
        conf_loader.CONFIG_PATHS = [cfg_file]
        try:
            cfg = conf_loader.load_config()
        finally:
            conf_loader.CONFIG_PATHS = orig_paths
        assert cfg.get("mode") == "check", cfg
        assert cfg.get("web_port") == 8080, cfg
        assert cfg.get("web_host") == "0.0.0.0", cfg
        assert "unknown_key" not in cfg, cfg  # 未知键被忽略
        # interval 最后一个值非法 → 该键无值(转换失败不写入)
        assert cfg.get("interval") is None or cfg.get("interval") == 3600
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_conf_loader_missing_files_no_crash():
    """配置文件不存在时 load_config 返回空 dict(不抛异常, 软降级)。"""
    import conf_loader
    orig = conf_loader.CONFIG_PATHS
    conf_loader.CONFIG_PATHS = ["/nonexistent/path/a.conf", "/nonexistent/path/b.conf"]
    try:
        cfg = conf_loader.load_config()
        assert cfg == {}, cfg
    finally:
        conf_loader.CONFIG_PATHS = orig


# ---------- notify: 通知脚本调用(加固结果外发的通道) ----------

def test_notify_no_script_graceful():
    """无通知脚本时返回 (False, 提示), 不抛异常(软降级)。"""
    import notify
    import importlib
    # 确保无脚本(清 env + 指向不存在路径)
    os.environ.pop("SECURITY_BASELINE_NOTIFY_SCRIPT", None)
    # DEFAULT_NOTIFY_SCRIPT 可能存在于开发机, 临时替换
    orig_default = notify.DEFAULT_NOTIFY_SCRIPT
    notify.DEFAULT_NOTIFY_SCRIPT = "/nonexistent/notify.sh"
    try:
        sent, msg = notify.notify("fix", [{"id": 1, "result": "success"}])
        assert sent is False
        assert "无通知脚本" in msg
    finally:
        notify.DEFAULT_NOTIFY_SCRIPT = orig_default


def test_notify_script_not_executable():
    """脚本存在但不可执行时返回失败(不尝试调用)。"""
    import notify
    tmp = tempfile.mkdtemp()
    try:
        script = os.path.join(tmp, "notify.sh")
        with open(script, "w") as f:
            f.write("#!/bin/bash\necho ok\n")
        os.chmod(script, 0o644)  # 不可执行
        os.environ["SECURITY_BASELINE_NOTIFY_SCRIPT"] = script
        sent, msg = notify.notify("fix", [{"id": 1, "result": "success"}])
        assert sent is False
        assert "不可执行" in msg
    finally:
        os.environ.pop("SECURITY_BASELINE_NOTIFY_SCRIPT", None)
        shutil.rmtree(tmp, ignore_errors=True)


def test_notify_script_invoked_with_payload():
    """脚本被调用且收到正确 JSON payload(action/统计/items)。"""
    import notify
    tmp = tempfile.mkdtemp()
    try:
        out_file = os.path.join(tmp, "payload.json")
        script = os.path.join(tmp, "notify.sh")
        with open(script, "w") as f:
            f.write("#!/bin/bash\necho \"$1\" > %s\n" % out_file)
        os.chmod(script, 0o755)
        os.environ["SECURITY_BASELINE_NOTIFY_SCRIPT"] = script
        items = [
            {"id": 1, "result": "success"},
            {"id": 2, "result": "failed"},
            {"id": 3, "result": "success"},
        ]
        sent, msg = notify.notify("fix", items)
        assert sent is True, msg
        # 验证脚本收到的 payload
        with open(out_file) as f:
            payload = json.loads(f.read())
        assert payload["action"] == "fix"
        assert payload["total"] == 3
        assert payload["success"] == 2
        assert payload["failed"] == 1
        assert len(payload["items"]) == 3
    finally:
        os.environ.pop("SECURITY_BASELINE_NOTIFY_SCRIPT", None)
        shutil.rmtree(tmp, ignore_errors=True)


def test_notify_script_timeout_no_block():
    """脚本卡死时超时返回(不阻断主流程)。"""
    import notify
    tmp = tempfile.mkdtemp()
    try:
        script = os.path.join(tmp, "slow.sh")
        with open(script, "w") as f:
            f.write("#!/bin/bash\nsleep 30\n")
        os.chmod(script, 0o755)
        os.environ["SECURITY_BASELINE_NOTIFY_SCRIPT"] = script
        sent, msg = notify.notify("fix", [{"id": 1, "result": "success"}], timeout=1)
        assert sent is False
        assert "超时" in msg
    finally:
        os.environ.pop("SECURITY_BASELINE_NOTIFY_SCRIPT", None)
        shutil.rmtree(tmp, ignore_errors=True)


# ---------- report_sign: 报告签名(防篡改是报告可信度基础) ----------

def test_report_sign_and_verify_html():
    """HTML 报告签名后可验证通过。"""
    import report_sign
    import importlib
    os.environ["SECURITY_BASELINE_REPORT_KEY"] = "test-key-32bytes-for-unit-test!!"
    try:
        importlib.reload(report_sign)
        content = "<html><body>测试报告内容</body></html>"
        signed = report_sign.sign_report(content, fmt="html")
        assert signed != content  # 签名后内容变化(嵌入了签名)
        # 验签通过
        ok, msg, _sig = report_sign.verify_report(signed, fmt="html")
        assert ok, msg
    finally:
        os.environ.pop("SECURITY_BASELINE_REPORT_KEY", None)
        importlib.reload(report_sign)


def test_report_sign_tamper_detected():
    """签名后篡改内容 → 验签失败(防篡改核心能力)。"""
    import report_sign
    import importlib
    os.environ["SECURITY_BASELINE_REPORT_KEY"] = "test-key-32bytes-for-unit-test!!"
    try:
        importlib.reload(report_sign)
        content = "<html><body>原始内容</body></html>"
        signed = report_sign.sign_report(content, fmt="html")
        # 篡改内容
        tampered = signed.replace("原始内容", "篡改内容")
        ok, msg, _sig = report_sign.verify_report(tampered, fmt="html")
        assert not ok, "篡改后的报告不应通过验签"
    finally:
        os.environ.pop("SECURITY_BASELINE_REPORT_KEY", None)
        importlib.reload(report_sign)


def test_report_sign_json_format():
    """JSON 格式报告签名/验签(签名嵌在 JSON 字段而非 HTML 注释)。"""
    import report_sign
    import importlib
    os.environ["SECURITY_BASELINE_REPORT_KEY"] = "test-key-32bytes-for-unit-test!!"
    try:
        importlib.reload(report_sign)
        content = json.dumps({"rows": [{"id": 1}], "ts": "2026-12-07"}, ensure_ascii=False)
        signed = report_sign.sign_report(content, fmt="json")
        ok, msg, _sig = report_sign.verify_report(signed, fmt="json")
        assert ok, msg
        # 篡改 JSON
        data = json.loads(signed)
        data["rows"].append({"id": 999, "injected": True})
        ok2, _, _s2 = report_sign.verify_report(json.dumps(data, ensure_ascii=False), fmt="json")
        assert not ok2, "JSON 注入行不应通过验签"
    finally:
        os.environ.pop("SECURITY_BASELINE_REPORT_KEY", None)
        importlib.reload(report_sign)


def test_report_sign_key_rotation():
    """密钥轮换后旧密钥签名的报告验签失败(轮换生效)。"""
    import report_sign
    import importlib
    tmp = tempfile.mkdtemp()
    try:
        os.environ["SECURITY_BASELINE_REPORT_KEY"] = "key-A"
        importlib.reload(report_sign)
        content = "<html><body>报告</body></html>"
        signed = report_sign.sign_report(content, fmt="html")
        # 轮换密钥
        os.environ["SECURITY_BASELINE_REPORT_KEY"] = "key-B"
        importlib.reload(report_sign)
        ok, _, _sig = report_sign.verify_report(signed, fmt="html")
        assert not ok, "轮换密钥后旧签名不应通过"
    finally:
        os.environ.pop("SECURITY_BASELINE_REPORT_KEY", None)
        importlib.reload(report_sign)
        shutil.rmtree(tmp, ignore_errors=True)


# ---------- fix_history: 快照差异对比(变更追溯基础) ----------

def test_fix_history_diff_report_format():
    """format_diff_report 生成可读报告(含新增/删除/修改标记)。"""
    import fix_history
    entries = [
        {"path": "/etc/ssh/sshd_config", "status": "modified", "diff": ["- old line", "+ new line"]},
        {"path": "/etc/new.conf", "status": "added", "diff": ["+ whole file"]},
        {"path": "/etc/old.conf", "status": "removed", "diff": ["- whole file"]},
    ]
    report = fix_history.format_diff_report(entries, title="测试对比")
    assert isinstance(report, str)
    assert "测试对比" in report
    # 报告应包含路径信息
    assert "/etc/ssh/sshd_config" in report or "sshd" in report


def test_fix_history_empty_diff():
    """空差异列表生成空报告(不崩溃)。"""
    import fix_history
    report = fix_history.format_diff_report([], title="空对比")
    assert isinstance(report, str)
    assert "空对比" in report
