# -*- coding: utf-8 -*-
"""CSRF/CORS 防护回归测试(模块级函数风格)。

覆盖 2026-12 修复: web_server 对所有响应发 Access-Control-Allow-Origin: *
(调试遗留, 跨站可读 API); 写操作仅靠 SameSite cookie 防 CSRF(老浏览器忽略)。

防回归点:
- 服务端不再发 Access-Control-Allow-Origin 通配头
- 写操作(POST/PUT/DELETE/PATCH)校验 X-Requested-With: XMLHttpRequest
- GET/HEAD 读操作不校验该头(不破坏正常读取)
- 前端 api() 助手统一带 X-Requested-With 头
"""

import os
import sys

# 包结构拆分后 web 模块位于 sb_site 子包; sys.path 加全部子目录
_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _sub in ("", "sb_base", "sb_extra", "sb_improve", "sb_site"):
    _p = os.path.join(_SRC, _sub) if _sub else _SRC
    if os.path.isdir(_p):
        sys.path.insert(0, _p)

_WEB_SERVER_PATH = os.path.join(_SRC, "sb_site", "web_server.py")
_WEB_UI_PATH = os.path.join(_SRC, "sb_site", "web_ui.py")


def _load(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def test_no_wildcard_cors_header():
    """服务端不得发 Access-Control-Allow-Origin: *(跨站可读 API 风险)。"""
    src = _load(_WEB_SERVER_PATH)
    assert 'Access-Control-Allow-Origin", "*"' not in src, \
        "仍存在 CORS 通配头(跨站可读 API)"
    assert "Access-Control-Allow-Origin', '*'" not in src, \
        "仍存在 CORS 通配头(跨站可读 API)"


def test_write_methods_require_xrw_header():
    """写操作(POST/PUT/DELETE/PATCH)必须校验 X-Requested-With 头。"""
    src = _load(_WEB_SERVER_PATH)
    # 校验逻辑存在: 方法集合 + 头名校验
    assert '"POST", "PUT", "DELETE", "PATCH"' in src, \
        "写操作方法集合缺失"
    assert "X-Requested-With" in src, "X-Requested-With 头校验缺失"
    assert "XMLHttpRequest" in src, "XMLHttpRequest 值校验缺失"


def test_read_methods_not_blocked():
    """GET/HEAD 读操作不应被 CSRF 校验拦截(读不修改状态)。"""
    src = _load(_WEB_SERVER_PATH)
    # CSRF 校验在 method in (写方法) 条件下, GET 不在其中
    import re
    m = re.search(r'if method in \("POST", "PUT", "DELETE", "PATCH"\):', src)
    assert m, "CSRF 校验条件缺失"
    # GET 不应出现在该校验集合
    assert '"GET"' not in m.group(0), "GET 不应被 CSRF 校验拦截"


def test_csrf_check_returns_403():
    """缺头的写操作应返回 403(非 401/500, 语义清晰)。"""
    src = _load(_WEB_SERVER_PATH)
    # 403 + CSRF 文案
    assert "403" in src and "CSRF" in src, "缺头写操作应返回 403 + CSRF 文案"


def test_frontend_api_sends_xrw_header():
    """前端 api() 必须统一带 X-Requested-With: XMLHttpRequest(否则面板自己被 403)。"""
    src = _load(_WEB_UI_PATH)
    assert "X-Requested-With" in src, "前端 api() 未带 X-Requested-With 头"
    assert "XMLHttpRequest" in src, "前端 api() 未带 XMLHttpRequest 值"


def test_csrf_check_before_handler():
    """CSRF 校验必须在路由 handler 执行前(防已进入业务逻辑)。"""
    src = _load(_WEB_SERVER_PATH)
    csrf_pos = src.find("X-Requested-With")
    handler_pos = src.find("result = handler(request)")
    assert csrf_pos != -1 and handler_pos != -1, "CSRF 校验或 handler 调用缺失"
    assert csrf_pos < handler_pos, "CSRF 校验必须先于 handler 执行"
