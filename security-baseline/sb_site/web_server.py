"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 零依赖 Web 服务器: 基于 http.server 的轻量实现。
#
# 设计原则:
#   - 零第三方依赖(只用标准库 http.server/json/threading)
#   - 路由注册表模式: @route(method, path) 装饰器注册处理器
#   - 请求/响应抽象: Request 封装查询参数与请求体, Response 封装状态与数据
#   - 静态资源: 内置 HTML/CSS/JS 直接由路由返回(不依赖外部文件)
#   - 生命周期: start_in_thread 后台启动, stop 优雅停止, 支持定时自动关闭
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# 路由注册表: {(method, path): handler}
# handler 签名: handler(request) -> Response 或 dict(自动转 JSON 200)
_ROUTES = {}

# 认证白名单: 不需要登录即可访问的路径(登录页/登录接口/健康检查/静态资源/首页)
# 前缀匹配, 以 / 结尾表示前缀; 否则精确匹配
_AUTH_EXEMPT = {
    "/",                # 首页 HTML(未登录时返回, 前端 JS 显示登录覆盖层;
                        # 所有数据 API 仍需登录, 首页本身不含敏感数据)
    "/api/login",
    "/api/logout",
    "/api/auth/authorize",  # 浏览器授权验证(0.1.1-12 功能拓展: 一次性码换长期 token,
                            #  本身必须免认证, 否则拿不到 token 死循环; 授权码一次性
                            #  + 5 分钟过期 + 用过即焚, 即使泄露也只能用一次)
    "/api/health",      # 健康探活(负载均衡/监控, 不含敏感信息)
    "/api/capabilities", # 能力清单(登录页需要展示功能入口)
    "/api/version",     # 版本信息(登录页需要展示版本, 不含敏感信息)
    "/login",
    "/static/",
    "/favicon.ico",
}

# 是否启用认证(默认启用; 可用 --no-auth 或 SECURITY_BASELINE_NO_AUTH=1 禁用,
# 兼容旧部署/测试环境; 生产环境必须启用)
_AUTH_ENABLED = True


def set_auth_enabled(enabled):
    """设置是否启用认证(默认 True)。"""
    global _AUTH_ENABLED
    _AUTH_ENABLED = bool(enabled)


def _is_auth_exempt(path):
    """判断路径是否在认证白名单(不需要登录)。

    精确匹配优先; 前缀匹配仅限以 / 结尾的白名单(如 /static/)。
    修复前缀匹配缺陷: 白名单含 "/" 时, exempt.endswith("/") 对所有
    以 / 开头的路径(包括 /api/items)都误判为前缀白名单放行;
    "/" 是特殊路径(仅首页), 只能精确匹配不做前缀匹配。
    """
    if path in _AUTH_EXEMPT:
        return True
    for exempt in _AUTH_EXEMPT:
        # "/" 只能精确匹配(已在上面处理), 不做前缀匹配
        if exempt == "/":
            continue
        if exempt.endswith("/") and path.startswith(exempt):
            return True
    return False


def _check_auth(request):
    """检查请求是否已认证(登录)。

    返回 None 表示已认证(放行), 或 Response(401 未授权, 拦截)。
    认证白名单路径直接放行; 未启用认证时全部放行(兼容旧部署)。
    """
    if not _AUTH_ENABLED:
        return None
    if _is_auth_exempt(request.path):
        return None
    try:
        import auth
        token = request.get_token()
        username = None
        if token:
            # 先查内存态会话(8h 滑动过期), 未中再查长期 token(30 天持久化,
            # 浏览器授权后"后续登录不失效"的载体, 0.1.1-12 功能拓展)
            username = auth.validate_session(token)
            if not username and hasattr(auth, "validate_long_token"):
                username = auth.validate_long_token(token)
        if username:
            # 把登录用户名挂到 request 上(供后续处理用, 如操作审计)
            request.auth_user = username
            return None
    except Exception:
        pass  # auth 模块异常时按未授权处理(安全兜底)
    from web_server import _json_dumps as _jd
    resp = Response(401, _jd({"error": "未登录或会话已过期, 请先登录", "need_login": True}),
                    "application/json; charset=utf-8")
    return resp


# 服务器状态(用于监控与测试)
_server_instance = None


class Request:
    """HTTP 请求封装。"""

    def __init__(self, method, path, query, body, headers):
        self.method = method
        self.path = path
        self.query = query  # dict: {key: [values]}
        self.body = body
        self.headers = headers
        # 解析 Cookie 头为字典(登录会话 token 存 Cookie)
        self.cookies = self._parse_cookies()

    def _parse_cookies(self):
        """解析 Cookie 请求头为 {name: value} 字典。"""
        cookies = {}
        cookie_header = self.headers.get("Cookie", "") if self.headers else ""
        for part in cookie_header.split(";"):
            part = part.strip()
            if "=" in part:
                name, value = part.split("=", 1)
                cookies[name.strip()] = value.strip()
        return cookies

    def query_get(self, key, default=None):
        """取查询参数第一个值。"""
        values = self.query.get(key)
        return values[0] if values else default

    def json(self):
        """解析 JSON 请求体, 失败返回 None。"""
        if not self.body:
            return None
        try:
            return json.loads(self.body)
        except (json.JSONDecodeError, TypeError):
            return None

    def get_token(self):
        """取登录会话 token(优先 Authorization: Bearer, 其次 Cookie sb_token)。"""
        auth_header = self.headers.get("Authorization", "") if self.headers else ""
        if auth_header.startswith("Bearer "):
            return auth_header[7:].strip()
        return self.cookies.get("sb_token", "")

    def client_ip(self):
        """取客户端 IP(优先 X-Forwarded-For 代理头, 否则直连地址)。"""
        xff = self.headers.get("X-Forwarded-For", "") if self.headers else ""
        if xff:
            return xff.split(",")[0].strip()
        return self.headers.get("X-Real-IP", "") if self.headers else ""


class Response:
    """HTTP 响应封装。"""

    def __init__(self, status=200, body="", content_type="text/html; charset=utf-8",
                 headers=None):
        self.status = status
        self.body = body
        self.content_type = content_type
        # 额外响应头(如 Set-Cookie 登录 token, Cache-Control 等)
        self.headers = headers or {}

    def set_cookie(self, name, value, max_age=None, http_only=True, path="/", secure=False):
        """设置 Set-Cookie 响应头(登录会话 token 用, HttpOnly 防 XSS 窃取)。

        secure=True 时附加 Secure 属性(仅 HTTPS 传输, 防中间人窃取);
        仅当面板经反向代理以 HTTPS 暴露时使用(纯 HTTP 部署下 Secure
        会让浏览器完全拒绝存储 cookie, 比不加更糟)。
        """
        parts = ["%s=%s" % (name, value), "Path=%s" % path]
        if max_age is not None:
            parts.append("Max-Age=%d" % max_age)
        if http_only:
            parts.append("HttpOnly")
        parts.append("SameSite=Strict")  # 防 CSRF(跨站请求不带 Cookie)
        if secure:
            parts.append("Secure")  # 仅 HTTPS 传输(经反代暴露时启用)
        existing = self.headers.get("Set-Cookie")
        cookie_str = "; ".join(parts)
        if existing:
            self.headers["Set-Cookie"] = existing + "\r\nSet-Cookie: " + cookie_str
        else:
            self.headers["Set-Cookie"] = cookie_str
        return self

    def delete_cookie(self, name, path="/"):
        """删除 Cookie(登出时设置 Max-Age=0 立即过期)。"""
        return self.set_cookie(name, "", max_age=0, path=path)


def route(method, path):
    """路由注册装饰器: @route("GET", "/api/items")"""
    def decorator(fn):
        _ROUTES[(method.upper(), path)] = fn
        return fn
    return decorator


def _make_handler():
    """构建 BaseHTTPRequestHandler 子类, 把请求分发到注册的路由。"""

    class Handler(BaseHTTPRequestHandler):
        # 静默访问日志(避免刷屏, 由统一 logging 接管)
        def log_message(self, format, *args):
            pass

        def _dispatch(self, method):
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            query = parse_qs(parsed.query)
            # 读请求体(大小上限防 DoS): 无限制读取会在 json.loads/解析处
            # 耗内存和 CPU(超大 body 直接撑爆内存); 报告验证上限 10MB,
            # 全局 body 上限取 32MB(覆盖所有端点, 远大于正常 API 请求)
            body = ""
            try:
                content_length = int(self.headers.get("Content-Length", 0) or 0)
            except (ValueError, TypeError):
                content_length = 0
            if content_length > 32 * 1024 * 1024:
                self._send(Response(413, _json_dumps({
                    "error": "请求体过大(最大 32MB, 实际 %d 字节)" % content_length}),
                    "application/json; charset=utf-8"))
                return
            if content_length > 0:
                body = self.rfile.read(content_length).decode("utf-8", errors="replace")
            request = Request(method, path, query, body, self.headers)

            # 路由匹配: 先精确匹配, 再前缀匹配(支持 /api/items/100 这类)
            handler = _ROUTES.get((method, path))
            if handler is None:
                # rstrip 后 /api/items/ 与 /api/items 键相同会覆盖,
                # 先试 path + "/" 精确匹配(保留带尾部 / 的注册路径)
                handler = _ROUTES.get((method, path + "/"))
            if handler is None:
                handler = _match_prefix(method, path)
            if handler is None:
                self._send(Response(404, _json_dumps({"error": "Not Found: %s" % path}),
                                    "application/json; charset=utf-8"))
                return
            # 登录守卫: 认证白名单外且未登录时拦截(401)
            auth_resp = _check_auth(request)
            if auth_resp is not None:
                self._send(auth_resp)
                return
            # CSRF 防护(写操作校验自定义头): 跨站 form/fetch 不带凭证时
            # 无法附加自定义请求头(浏览器同源策略限制), 面板 api() 统一带
            # X-Requested-With: XMLHttpRequest; GET/HEAD 读操作不校验
            # 豁免认证白名单路径(修复登录死锁): /api/login 等登录接口本身
            # 就需要在未登录状态可访问, CSRF 校验把它们拦了等于把门焊死
            if method in ("POST", "PUT", "DELETE", "PATCH"):
                if not _is_auth_exempt(path):
                    if (self.headers.get("X-Requested-With") or "") != "XMLHttpRequest":
                        self._send(Response(403, _json_dumps({
                            "error": "CSRF 校验失败: 写操作必须带 X-Requested-With 头"}),
                            "application/json; charset=utf-8"))
                        return
            try:
                result = handler(request)
                if isinstance(result, Response):
                    response = result
                else:
                    # dict/list 自动转 JSON 200
                    response = Response(200, _json_dumps(result),
                                        "application/json; charset=utf-8")
            except Exception as e:
                # 信息泄露防护: 异常消息含服务器绝对路径/内部结构/配置细节,
                # 直接回显会辅助攻击者侦察; 客户端只给异常类型名,
                # 详细堆栈记服务端日志供运维排查
                try:
                    from log_setup import get_logger
                    get_logger().error("API handler 异常: %s: %s", type(e).__name__, e, exc_info=True)
                except Exception:
                    pass
                response = Response(500, _json_dumps({
                    "error": "内部错误(%s), 详见服务端日志" % type(e).__name__}),
                    "application/json; charset=utf-8")
            self._send(response)

        def _send(self, response):
            body = response.body
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(response.status)
            self.send_header("Content-Type", response.content_type)
            self.send_header("Content-Length", str(len(body)))
            # CORS: 面板同源部署, 不开跨域通配(防跨站带凭证读 API);
            # 无 Access-Control-Allow-Origin 头 = 浏览器默认拒绝跨域读取响应
            # 额外响应头(Set-Cookie 登录 token, Cache-Control 等)
            extra = getattr(response, "headers", None) or {}
            for name, value in extra.items():
                if name == "Set-Cookie" and "\r\nSet-Cookie: " in value:
                    # 多个 Set-Cookie 分别发送(HTTP 不允许合并为一行)
                    for cookie in value.split("\r\nSet-Cookie: "):
                        self.send_header("Set-Cookie", cookie)
                else:
                    self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def do_PUT(self):
            self._dispatch("PUT")

        def do_DELETE(self):
            self._dispatch("DELETE")

    return Handler


def _match_prefix(method, path):
    """前缀匹配: /api/items/100 匹配 /api/items(注册时以 / 结尾的路由)。"""
    for (m, p), handler in _ROUTES.items():
        if m == method and p.endswith("/") and path.startswith(p):
            return handler
    return None


def _json_dumps(obj):
    return json.dumps(obj, ensure_ascii=False)


def start_server(host="127.0.0.1", port=8080):
    """启动 Web 服务器(阻塞式, 在调用线程运行)。"""
    global _server_instance
    handler_class = _make_handler()
    server = ThreadingHTTPServer((host, port), handler_class)
    _server_instance = server
    return server


def start_in_thread(host="127.0.0.1", port=8080, on_started=None):
    """在后台线程启动 Web 服务器。

    返回 (server, thread): server 可用于 stop(), thread 是运行线程。
    on_started(server) 在服务器启动后回调(用于打印访问地址)。
    """
    server = start_server(host, port)

    def _serve():
        if on_started:
            try:
                on_started(server)
            except Exception:
                pass
        server.serve_forever()

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    return server, thread


def stop_server(server=None):
    """优雅停止 Web 服务器。"""
    global _server_instance
    target = server or _server_instance
    if target is None:
        return False
    target.shutdown()
    target.server_close()
    if target is _server_instance:
        _server_instance = None
    return True


def get_server():
    """获取当前服务器实例(用于状态查询)。"""
    return _server_instance
