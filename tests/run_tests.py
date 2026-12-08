#!/usr/bin/env python3
"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# security-baseline 零依赖测试运行器
#
# 用法:
#   python3 tests/run_tests.py            # 运行全部测试
#   python3 tests/run_tests.py -v         # 详细输出
#   python3 tests/run_tests.py -k append  # 只跑名字含 append 的测试
#
# 测试文件放在 tests/ 目录, 命名 test_*.py, 每个测试函数 test_*。
# 运行器自动发现并执行, 输出通过/失败统计, 失败时打印 traceback。
import os
import sys
import traceback

# 把被测代码目录加入 path(security-baseline/security-baseline/)。
# 包结构拆分后(4 个子包目录 sb_base/sb_extra/sb_improve/sb_site),
# 模块按功能分布在子目录中, 平铺 import 不变, 需全部加入 path。
_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _sub in ("", "sb_base", "sb_extra", "sb_improve", "sb_site"):
    _p = os.path.join(_SRC, _sub) if _sub else _SRC
    if os.path.isdir(_p):
        sys.path.insert(0, _p)


class TestResult:
    def __init__(self):
        self.passed = []
        self.failed = []

    def ok(self, name):
        self.passed.append(name)

    def fail(self, name, err):
        self.failed.append((name, err))


def discover_tests(test_dir):
    """发现 tests/ 下所有 test_*.py 文件中的 test_* 函数。"""
    tests = []
    for name in sorted(os.listdir(test_dir)):
        if not (name.startswith("test_") and name.endswith(".py")):
            continue
        module_name = name[:-3]
        module_path = os.path.join(test_dir, name)
        # 用 importlib 动态加载测试模块
        import importlib.util
        spec = importlib.util.spec_from_file_location(module_name, module_path)
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
        except Exception as e:
            # 模块加载失败也记为一个失败项
            tests.append((module_name + " (import)", None, e))
            continue
        for attr in sorted(dir(module)):
            if attr.startswith("test_") and callable(getattr(module, attr)):
                tests.append(("%s::%s" % (module_name, attr), getattr(module, attr), None))
    return tests


def main():
    verbose = "-v" in sys.argv
    keyword = None
    if "-k" in sys.argv:
        idx = sys.argv.index("-k")
        if idx + 1 < len(sys.argv):
            keyword = sys.argv[idx + 1]

    test_dir = os.path.dirname(os.path.abspath(__file__))
    all_tests = discover_tests(test_dir)
    if keyword:
        all_tests = [t for t in all_tests if keyword in t[0]]

    result = TestResult()
    print("发现 %d 个测试%s" % (len(all_tests), ", 过滤: %s" % keyword if keyword else ""))
    print("=" * 70)

    for name, fn, load_err in all_tests:
        if load_err is not None:
            result.fail(name, load_err)
            print("✗ %s (加载失败)" % name)
            if verbose:
                traceback.print_exception(
                    type(load_err), load_err, load_err.__traceback__)
            continue
        try:
            fn()
            result.ok(name)
            print("✓ %s" % name)
        except Exception as e:
            result.fail(name, e)
            print("✗ %s" % name)
            if verbose:
                traceback.print_exc()

    print("=" * 70)
    print("通过: %d, 失败: %d, 共: %d" % (
        len(result.passed), len(result.failed), len(all_tests)))
    if result.failed:
        print("\n失败明细:")
        for name, err in result.failed:
            print("  ✗ %s: %s" % (name, err))
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
