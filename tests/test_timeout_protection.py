# -*- coding: utf-8 -*-
"""超时保护机制回归测试(模块级函数风格)。

覆盖历史真实 bug: ThreadPoolExecutor 的 with 语句退出时
shutdown(wait=True) 会等卡住的 worker 自然结束, 超时保护形同虚设。
修复后必须按时返回(timeout + 少量调度余量), 卡住的 worker 后台消亡。

测试点:
- run_with_timeout 子线程分支: 卡住函数在 ~timeout 秒抛 TimeoutError
- run_with_timeout 子线程分支: 正常函数不受影响
- run_with_timeout 主线程分支: signal.alarm 路径正常
- web_api._safe_check: 卡住的 check 在 ~timeout 秒返回 False
"""

import os
import sys
import threading
import time

_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _dirpath, _dirnames, _files in os.walk(_SRC):
    _dirnames[:] = [d for d in _dirnames if d != "__pycache__"]
    sys.path.insert(0, _dirpath)

import base_function as bf


def _run_in_subthread(fn):
    """在子线程中执行 fn, 收集 (结果, 异常)。"""
    box = {"result": None, "error": None}

    def _target():
        try:
            box["result"] = fn()
        except BaseException as e:
            box["error"] = e

    t = threading.Thread(target=_target)
    t.start()
    t.join(timeout=15)
    assert not t.is_alive(), "子线程本身不应被拖死(15s 上限)"
    return box["result"], box["error"]


def test_run_with_timeout_subthread_returns_on_time():
    """子线程分支: 卡住 3s 的函数, timeout=1, 必须在 ~1s 抛 TimeoutError。

    修复前: with ThreadPoolExecutor 退出时 shutdown(wait=True) 等满 3s,
    总耗时 ~3s(超时名存实亡); 修复后 shutdown(wait=False) ~1s 返回。
    """
    fix = bf.BaseFix()

    def _stuck():
        time.sleep(3)
        return "should-not-reach"

    start = time.time()

    def _call():
        return fix.run_with_timeout(1, _stuck)

    result, error = _run_in_subthread(_call)
    elapsed = time.time() - start
    assert isinstance(error, TimeoutError), "应抛 TimeoutError, 实际: %r" % error
    assert elapsed < 2.5, "必须按时返回(<2.5s), 实际 %.2fs(超时保护失效)" % elapsed


def test_run_with_timeout_subthread_normal_function():
    """子线程分支: 快速函数正常返回结果, 不误判超时。"""
    fix = bf.BaseFix()

    def _fast():
        return "ok-result"

    result, error = _run_in_subthread(lambda: fix.run_with_timeout(5, _fast))
    assert error is None, "快速函数不应抛异常: %r" % error
    assert result == "ok-result", "快速函数应返回真实结果: %r" % result


def test_run_with_timeout_main_thread_branch():
    """主线程分支(signal.alarm): 卡住函数被中断抛 TimeoutError。"""
    fix = bf.BaseFix()

    def _stuck():
        time.sleep(3)
        return "should-not-reach"

    start = time.time()
    err = None
    try:
        fix.run_with_timeout(1, _stuck)
    except TimeoutError as e:
        err = e
    elapsed = time.time() - start
    assert err is not None, "主线程分支应抛 TimeoutError"
    assert elapsed < 2.5, "主线程分支必须按时中断(<2.5s), 实际 %.2fs" % elapsed


def test_run_with_timeout_zero_disables():
    """timeout<=0 表示不限制: 函数完整执行。"""
    fix = bf.BaseFix()

    def _slow():
        time.sleep(0.2)
        return "done"

    assert fix.run_with_timeout(0, _slow) == "done"


def test_safe_check_stuck_item_returns_false_on_time():
    """web_api._safe_check: 卡住的 check 在 ~3s 返回 False(不拖死 API)。

    修复前: with ThreadPoolExecutor 等卡住 worker 结束, 总耗时随 worker;
    修复后: shutdown(wait=False) 按时返回 False。
    """
    import web_api

    class _StuckItem:
        def check(self):
            time.sleep(6)
            return True

    start = time.time()
    result = web_api._safe_check(_StuckItem(), timeout=1)
    elapsed = time.time() - start
    assert result is False, "超时项应降级为 False"
    assert elapsed < 2.5, "_safe_check 必须按时返回(<2.5s), 实际 %.2fs" % elapsed


def test_safe_check_normal_item():
    """web_api._safe_check: 正常 check 返回真实布尔值。"""

    class _OkItem:
        def check(self):
            return True

    class _FailItem:
        def check(self):
            return False

    import web_api
    assert web_api._safe_check(_OkItem()) is True
    assert web_api._safe_check(_FailItem()) is False
