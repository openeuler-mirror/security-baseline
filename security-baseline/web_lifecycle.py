"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# Web 服务器生命周期管理: 一直开/30分钟/60分钟定时自动关闭。
#
# 使用方式:
#   manager = WebLifecycleManager()
#   manager.start(mode="always")      # 一直开
#   manager.start(mode="30min")       # 30 分钟后自动关闭
#   manager.start(mode="60min")       # 60 分钟后自动关闭
#   manager.stop()                    # 手动停止
#   manager.status()                  # 查询运行状态与剩余时间
import threading
import time

import web_server

# 开启模式 -> 持续秒数(0 表示一直开)
DURATIONS = {
    "always": 0,
    "30min": 30 * 60,
    "60min": 60 * 60,
}


class WebLifecycleManager:
    """Web 服务器生命周期管理器(单例使用)。"""

    def __init__(self):
        self._server = None
        self._thread = None
        self._timer = None
        self._started_at = None
        self._duration = 0
        self._lock = threading.Lock()

    def start(self, host="127.0.0.1", port=8080, mode="always", on_started=None):
        """启动 Web 服务器。

        参数:
          host/port  监听地址
          mode       always(一直开) / 30min(30分钟) / 60min(60分钟)
          on_started 启动后回调(server)
        返回:
          (server, url): server 实例与访问地址
        """
        with self._lock:
            if self._server is not None:
                raise RuntimeError("Web 服务器已在运行, 先 stop 再启动")
            duration = DURATIONS.get(mode, 0)
            self._server, self._thread = web_server.start_in_thread(
                host, port, on_started=on_started)
            self._started_at = time.time()
            self._duration = duration

            # 定时自动关闭
            if duration > 0:
                self._timer = threading.Timer(duration, self._auto_stop)
                self._timer.daemon = True
                self._timer.start()

            url = "http://%s:%d" % (host, port)
            return self._server, url

    def _auto_stop(self):
        """定时器回调: 自动停止服务器。"""
        try:
            self.stop()
        except Exception:
            pass

    def stop(self):
        """手动停止服务器, 返回是否停止过。"""
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            if self._server is None:
                return False
            web_server.stop_server(self._server)
            self._server = None
            self._thread = None
            self._started_at = None
            self._duration = 0
            return True

    def status(self):
        """查询运行状态, 返回 dict 或 None(未运行)。

        返回字段: running/host/port/mode/started_at/elapsed/remaining
        """
        with self._lock:
            if self._server is None:
                return None
            host, port = self._server.server_address
            elapsed = int(time.time() - self._started_at)
            remaining = max(0, self._duration - elapsed) if self._duration > 0 else None
            return {
                "running": True,
                "host": host,
                "port": port,
                "duration": self._duration,
                "started_at": time.strftime(
                    "%Y-%m-%d %H:%M:%S", time.localtime(self._started_at)),
                "elapsed": elapsed,
                "remaining": remaining,
            }

    def is_running(self):
        """是否正在运行。"""
        with self._lock:
            return self._server is not None


# 模块级单例(便于 main.py 与 daemon 共用)
_manager = None


def get_manager():
    """获取模块级单例管理器。"""
    global _manager
    if _manager is None:
        _manager = WebLifecycleManager()
    return _manager
