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


class Response:
    """HTTP 响应封装。"""

    def __init__(self, status=200, body="", content_type="text/html; charset=utf-8"):
        self.status = status
        self.body = body
        self.content_type = content_type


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
            # 读请求体
            body = ""
            content_length = int(self.headers.get("Content-Length", 0) or 0)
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
            try:
                result = handler(request)
                if isinstance(result, Response):
                    response = result
                else:
                    # dict/list 自动转 JSON 200
                    response = Response(200, _json_dumps(result),
                                        "application/json; charset=utf-8")
            except Exception as e:
                response = Response(500, _json_dumps({
                    "error": "%s: %s" % (type(e).__name__, e)}),
                    "application/json; charset=utf-8")
            self._send(response)

        def _send(self, response):
            body = response.body
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(response.status)
            self.send_header("Content-Type", response.content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")  # 便于调试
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
