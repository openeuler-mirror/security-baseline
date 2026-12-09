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
import os
import json

from config import LOG_DIR
import web_server

# Web 状态文件(跨进程共享): 记录 PID/端口/启动时间/模式,
# 使 --web-stop/--web-status 能跨进程操作(主进程启动, 另一进程查询/停止)
STATE_FILE = os.path.join(LOG_DIR, "web_state.json")


def _write_state(pid, host, port, mode, duration, started_at):
    """把 Web 状态写入文件(跨进程共享)。"""
    try:
        os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
        state = {
            "pid": pid,
            "host": host,
            "port": port,
            "mode": mode,
            "duration": duration,
            "started_at": started_at,
        }
        # 原子写: 跨进程共享的 Web 状态文件, 损坏会导致状态查询误判服务未运行
        from file_utils import atomic_json_dump
        atomic_json_dump(state, STATE_FILE)
    except (IOError, OSError):
        pass


def _read_state():
    """从文件读取 Web 状态, 不存在/损坏返回 None。"""
    if not os.path.exists(STATE_FILE):
        return None
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError, OSError):
        return None


def _clear_state():
    """清除 Web 状态文件。"""
    try:
        if os.path.exists(STATE_FILE):
            os.remove(STATE_FILE)
    except OSError:
        pass


def _is_process_alive(pid):
    """检查进程是否存在(跨进程判断 Web 是否还在运行)。"""
    try:
        os.kill(pid, 0)
        return True
    except (OSError, ProcessLookupError):
        return False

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
            self._mode = mode

            # 写状态文件供跨进程查询/停止
            _write_state(os.getpid(), host, port, mode, duration,
                         time.strftime("%Y-%m-%d %H:%M:%S"))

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
        """手动停止服务器(仅进程内), 返回是否停止过。

        注意: 进程内无服务器时不清状态文件——那可能是别的进程启动的 Web,
        应由 stop_remote() 读取并处理。否则 --web-stop 先走 stop() 把文件清了,
        stop_remote() 再读时文件已没了。
        """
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
            _clear_state()
            return True

    def status(self):
        """查询运行状态, 返回 dict 或 None(未运行)。

        返回字段: running/host/port/mode/started_at/elapsed/remaining
        优先读进程内状态(启动者自己), 否则读状态文件(跨进程查询)。
        """
        with self._lock:
            if self._server is not None:
                host, port = self._server.server_address
                elapsed = int(time.time() - self._started_at)
                remaining = max(0, self._duration - elapsed) if self._duration > 0 else None
                return {
                    "running": True,
                    "host": host,
                    "port": port,
                    "mode": getattr(self, "_mode", "always"),
                    "duration": self._duration,
                    "started_at": time.strftime(
                        "%Y-%m-%d %H:%M:%S", time.localtime(self._started_at)),
                    "elapsed": elapsed,
                    "remaining": remaining,
                }
        # 进程内无服务器: 读状态文件判断跨进程运行状态
        state = _read_state()
        if state is None:
            return None
        if not _is_process_alive(state.get("pid", 0)):
            _clear_state()  # 进程已死但状态文件残留, 清理
            return None
        started_ts = _parse_time_str(state.get("started_at", ""))
        elapsed = int(time.time() - started_ts) if started_ts else 0
        duration = state.get("duration", 0)
        remaining = max(0, duration - elapsed) if duration > 0 else None
        return {
            "running": True,
            "host": state.get("host"),
            "port": state.get("port"),
            "mode": state.get("mode", "always"),
            "duration": duration,
            "started_at": state.get("started_at"),
            "elapsed": elapsed,
            "remaining": remaining,
        }

    def is_running(self):
        """是否正在运行(进程内或跨进程)。"""
        with self._lock:
            if self._server is not None:
                return True
        state = _read_state()
        if state is None:
            return False
        return _is_process_alive(state.get("pid", 0))

    def stop_remote(self):
        """跨进程停止: 读取状态文件中的 PID 并终止该进程。

        用于 --web-stop 从另一进程停止主进程启动的 Web 服务器。
        返回 (success, message)。
        """
        state = _read_state()
        if state is None:
            return False, "Web 监控面板未在运行"
        pid = state.get("pid", 0)
        if not _is_process_alive(pid):
            _clear_state()
            return False, "Web 进程已不存在(状态文件已清理)"
        try:
            import signal
            os.kill(pid, signal.SIGTERM)
            # 等进程退出
            for _ in range(30):
                if not _is_process_alive(pid):
                    break
                time.sleep(0.1)
            _clear_state()
            return True, "Web 监控面板已停止(PID %d)" % pid
        except (OSError, ProcessLookupError) as e:
            return False, "停止失败: %s" % e


def _parse_time_str(text):
    """解析时间字符串为 epoch 秒, 失败返回 None。"""
    try:
        return time.mktime(time.strptime(text, "%Y-%m-%d %H:%M:%S"))
    except (ValueError, TypeError):
        return None


# 模块级单例(便于 main.py 与 daemon 共用)
_manager = None


def get_manager():
    """获取模块级单例管理器。"""
    global _manager
    if _manager is None:
        _manager = WebLifecycleManager()
    return _manager
