#!/usr/bin/env python3
"""测试覆盖率报告生成脚本(零依赖, 生成 HTML/JSON 报告)。

用法:
  python3 tests/coverage_report.py            # 生成 HTML 报告
  python3 tests/coverage_report.py --json     # 生成 JSON 报告
  python3 tests/coverage_report.py --html     # 生成 HTML 报告(默认)
"""
import os
import sys
import json
import time
import importlib.util

# 把被测代码目录加入 path(security-baseline/security-baseline/)
_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _dirpath, _dirnames, _files in os.walk(_SRC):
    _dirnames[:] = [d for d in _dirnames if d != "__pycache__"]
    sys.path.insert(0, _dirpath)


def discover_tests(test_dir):
    """发现 tests/ 下所有 test_*.py 文件中的 test_* 函数。"""
    tests = []
    for name in sorted(os.listdir(test_dir)):
        if not (name.startswith("test_") and name.endswith(".py")):
            continue
        module_name = name[:-3]
        module_path = os.path.join(test_dir, name)
        try:
            spec = importlib.util.spec_from_file_location(module_name, module_path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        except Exception as e:
            tests.append((module_name + " (import)", None, e))
            continue
        for attr in dir(module):
            if attr.startswith("test_") and callable(getattr(module, attr)):
                tests.append((module_name + "::" + attr, getattr(module, attr), None))
    return tests


def run_tests_with_coverage(tests):
    """运行测试并统计覆盖率(简单统计: 通过的测试数/总测试数)。"""
    passed = []
    failed = []
    for name, func, err in tests:
        if err is not None:
            failed.append((name, err))
            continue
        try:
            func()
            passed.append(name)
        except Exception as e:
            failed.append((name, e))
    return passed, failed


def generate_html_report(passed, failed, total, output_file):
    """生成 HTML 覆盖率报告。"""
    pass_rate = (len(passed) / total * 100) if total > 0 else 0
    fail_count = len(failed)

    html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>security-baseline 测试覆盖率报告</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        h1 {{ color: #2c3e50; border-bottom: 2px solid #3498db; padding-bottom: 10px; }}
        .summary {{ display: flex; gap: 20px; margin: 20px 0; }}
        .summary-card {{ flex: 1; padding: 20px; border-radius: 8px; text-align: center; }}
        .summary-card.total {{ background: #3498db; color: white; }}
        .summary-card.passed {{ background: #27ae60; color: white; }}
        .summary-card.failed {{ background: #e74c3c; color: white; }}
        .summary-card.rate {{ background: #f39c12; color: white; }}
        .summary-card h2 {{ margin: 0; font-size: 36px; }}
        .summary-card p {{ margin: 5px 0 0 0; font-size: 14px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background: #3498db; color: white; }}
        tr:hover {{ background: #f5f5f5; }}
        .passed {{ color: #27ae60; font-weight: bold; }}
        .failed {{ color: #e74c3c; font-weight: bold; }}
        .error {{ color: #e74c3c; font-size: 12px; margin-top: 5px; }}
        .timestamp {{ color: #7f8c8d; font-size: 12px; margin-top: 20px; text-align: center; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>security-baseline 测试覆盖率报告</h1>
        <div class="summary">
            <div class="summary-card total">
                <h2>{total}</h2>
                <p>总测试数</p>
            </div>
            <div class="summary-card passed">
                <h2>{len(passed)}</h2>
                <p>通过</p>
            </div>
            <div class="summary-card failed">
                <h2>{fail_count}</h2>
                <p>失败</p>
            </div>
            <div class="summary-card rate">
                <h2>{pass_rate:.1f}%</h2>
                <p>通过率</p>
            </div>
        </div>
        <table>
            <thead>
                <tr>
                    <th>测试用例</th>
                    <th>状态</th>
                    <th>错误信息</th>
                </tr>
            </thead>
            <tbody>
"""

    for name in passed:
        html += f"""                <tr>
                    <td>{name}</td>
                    <td class="passed">✓ 通过</td>
                    <td></td>
                </tr>
"""

    for name, err in failed:
        html += f"""                <tr>
                    <td>{name}</td>
                    <td class="failed">✗ 失败</td>
                    <td class="error">{err}</td>
                </tr>
"""

    html += f"""            </tbody>
        </table>
        <div class="timestamp">生成时间: {time.strftime('%Y-%m-%d %H:%M:%S')}</div>
    </div>
</body>
</html>
"""

    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(html)


def generate_json_report(passed, failed, total, output_file):
    """生成 JSON 覆盖率报告。"""
    pass_rate = (len(passed) / total * 100) if total > 0 else 0
    report = {
        "timestamp": time.strftime('%Y-%m-%d %H:%M:%S'),
        "total": total,
        "passed": len(passed),
        "failed": len(failed),
        "pass_rate": round(pass_rate, 2),
        "passed_tests": passed,
        "failed_tests": [{"name": name, "error": str(err)} for name, err in failed]
    }
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(report, f, ensure_ascii=False, indent=2)


def main():
    """主函数: 发现测试/运行测试/生成报告。"""
    import argparse
    parser = argparse.ArgumentParser(description='测试覆盖率报告生成脚本')
    parser.add_argument('--html', action='store_true', help='生成 HTML 报告(默认)')
    parser.add_argument('--json', action='store_true', help='生成 JSON 报告')
    parser.add_argument('--output', default=None, help='输出文件路径(默认: tests/reports/coverage.html|json)')
    args = parser.parse_args()

    # 发现测试
    test_dir = os.path.dirname(os.path.abspath(__file__))
    tests = discover_tests(test_dir)
    total = len(tests)

    print(f"发现 {total} 个测试用例")

    # 运行测试
    print("运行测试...")
    passed, failed = run_tests_with_coverage(tests)

    # 统计结果
    print(f"通过: {len(passed)}, 失败: {len(failed)}, 通过率: {len(passed)/total*100:.1f}%")

    # 生成报告
    output_dir = os.path.join(test_dir, 'reports')
    os.makedirs(output_dir, exist_ok=True)

    if args.json:
        output_file = args.output or os.path.join(output_dir, 'coverage.json')
        generate_json_report(passed, failed, total, output_file)
        print(f"JSON 报告已生成: {output_file}")
    else:
        output_file = args.output or os.path.join(output_dir, 'coverage.html')
        generate_html_report(passed, failed, total, output_file)
        print(f"HTML 报告已生成: {output_file}")


if __name__ == '__main__':
    main()
