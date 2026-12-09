# !/usr/bin/python3
"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

import argparse
import sys
from config import LOG_DIR as _SB_LOG_DIR
from mapping import catch_items
from base_function import print_config, print_desc, print_line, cprint, print_progress
from i18n import T, init_language, get_language
import time


# 危险加固项黑名单: 执行 run()/recovery() 会重启 sshd 或改动 SSH 接入配置,
# 一旦误跑可能导致当前管理通道(SSH)中断、运维人员被锁在机器外。
# 默认情况下这些项不允许通过 fix/recovery/daemon 执行,
# 除非显式传入 --allow-dangerous 确认风险。
DANGEROUS_ITEMS = {
    22: "禁止root账户ssh登录 (会禁用root SSH,可能锁死当前会话)",
    23: "openssh端口修改为非22号端口 (会改动sshd端口并重启服务, "
        "且 run/recovery 会 setenforce 0 并禁用 SELINUX, 双重高危)",
}


def filter_dangerous(requested_ids, config):
    """根据模式和用户输入,筛掉危险加固项。

    返回 (allowed_ids, blocked_ids):
      - allowed_ids: 允许执行的加固项 id 列表, None 表示"按用户原始输入",
        即 fix_things 为空(全量)时不做白名单裁剪, 由调用方继续走默认逻辑。
      - blocked_ids: 被拦截的危险项 id 列表, 用于上层打印警告。

    行为:
      1. 用户 --opt 显式点名危险项 且未加 --allow-dangerous -> 直接拒绝并退出。
      2. 用户未指定 --opt (全量执行) -> 自动跳过危险项, 打印警告。
      3. 指定 --allow-dangerous -> 不拦截任何项, 但非 TTY 环境(脚本/pipe)
         需显式交互确认, 防脚本误伤。
    """
    if getattr(config, "allow_dangerous", False):
        # --allow-dangerous 显式放行, 但非 TTY 环境(脚本/pipe 无人值守)
        # 再要求一次确认, 防止脚本误触高危项
        explicit = [i for i in (requested_ids or []) if i in DANGEROUS_ITEMS]
        if explicit and not _confirm_dangerous_non_tty(explicit):
            cprint("错误: 非交互环境执行高危项需显式确认, 已拒绝", "red")
            sys.exit(2)
        return None, []

    fix_things = config.fixed_things or []
    explicit = [i for i in fix_things if i in DANGEROUS_ITEMS]
    if explicit:
        cprint("错误: 以下加固项属于高危项, 可能导致SSH中断/锁死, 拒绝执行:", "red")
        for i in explicit:
            cprint("  [%d] %s" % (i, DANGEROUS_ITEMS[i]), "red")
        cprint("如确认要在本机执行, 请显式添加 --allow-dangerous 参数。", "yellow")
        sys.exit(2)

    if fix_things == []:
        # 全量模式: 把危险项从待执行集合里剔除
        blocked = [i for i in DANGEROUS_ITEMS if i in items_all_ids()]
        if blocked:
            cprint("警告: 全量执行模式, 已自动跳过以下高危加固项:", "yellow")
            for i in blocked:
                cprint("  [%d] %s" % (i, DANGEROUS_ITEMS[i]), "yellow")
        return None, blocked
    return None, []


def _confirm_dangerous_non_tty(explicit_ids):
    """非 TTY 环境执行高危项的确认。

    TTY(有人值守终端): 打印警告后直接放行(--allow-dangerous 已是显式确认)。
    非 TTY(脚本/pipe/cron 无人值守): 要求环境变量
    SECURITY_BASELINE_CONFIRM_DANGEROUS=yes 才放行, 否则拒绝。
    返回 True 表示允许执行。
    """
    import os
    if sys.stdin.isatty():
        # 有人值守终端: --allow-dangerous 已是显式确认, 打印警告后放行
        cprint("警告: 即将在交互终端执行高危项 %s, 请确认已知晓风险" % explicit_ids, "yellow")
        return True
    # 非 TTY: 必须环境变量显式确认
    if os.environ.get("SECURITY_BASELINE_CONFIRM_DANGEROUS", "").lower() == "yes":
        return True
    cprint("非交互环境执行高危项 %s 需要:" % explicit_ids, "red")
    cprint("  export SECURITY_BASELINE_CONFIRM_DANGEROUS=yes", "yellow")
    cprint("  或在交互终端中执行", "yellow")
    return False


# items_all_ids 在 run() 内被赋值, 供 filter_dangerous 在全量模式下查询
_ITEMS_ALL_IDS = []


def items_all_ids():
    return _ITEMS_ALL_IDS


# 版本号与 security-baseline.spec 的 Version/Release 保持同步;
# 发布新版时两处必须同时改, spec 头部也有同样注释提醒。
VERSION = "0.1.1-11"


def _run_hook(script, hook_name, item_ids):
    """执行自定义钩子脚本(加固前后)。

    参数:
      script    钩子脚本路径(可执行)
      hook_name 钩子名称(pre_fix/post_fix, 传给脚本作 argv[1])
      item_ids  目标加固项 ID 列表(传给脚本作 argv[2], 逗号分隔)
    """
    import os
    import subprocess
    from log_setup import get_logger
    logger = get_logger()
    if not os.path.isfile(script) or not os.access(script, os.X_OK):
        cprint("警告: 钩子脚本不存在或不可执行, 跳过: %s" % script, "yellow")
        return
    ids_str = ",".join(str(i) for i in item_ids)
    try:
        proc = subprocess.run(
            [script, hook_name, ids_str],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if proc.returncode == 0:
            cprint("钩子 %s 执行成功: %s" % (hook_name, script), "blue")
            logger.info("钩子 %s 执行成功: %s, 输出: %s", hook_name, script, proc.stdout.strip()[:100])
        else:
            cprint("警告: 钩子 %s 返回非零(%d): %s" % (hook_name, proc.returncode, script), "yellow")
            logger.warning("钩子 %s 返回非零(%d): %s, stderr: %s", hook_name, proc.returncode, script, proc.stderr.strip()[:100])
    except subprocess.TimeoutExpired:
        cprint("警告: 钩子 %s 执行超时(60s): %s" % (hook_name, script), "yellow")
        logger.error("钩子 %s 执行超时(60s): %s", hook_name, script)
    except (OSError, ValueError) as e:
        cprint("警告: 钩子 %s 执行失败: %s: %s" % (hook_name, script, e), "yellow")
        logger.error("钩子 %s 执行失败: %s: %s", hook_name, script, e)


def _parse_time(text):
    """解析时间字符串为 epoch 秒。

    支持:
      +3600 / +1h / +30m / +60s  相对当前时间的偏移
      '2026-12-03 15:00:00'      绝对时间
    解析失败返回 None。
    """
    text = text.strip()
    # 相对时间
    if text.startswith("+"):
        body = text[1:]
        try:
            if body.endswith("h"):
                return time.time() + float(body[:-1]) * 3600
            if body.endswith("m"):
                return time.time() + float(body[:-1]) * 60
            if body.endswith("s"):
                return time.time() + float(body[:-1])
            return time.time() + float(body)  # 纯数字按秒
        except ValueError:
            return None
    # 绝对时间
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return time.mktime(time.strptime(text, fmt))
        except ValueError:
            continue
    return None


def _interactive_select(items, config):
    """交互式勾选加固项与模式, 返回 (items, config)(可能修改 config.mode/fixed_things)。

    流程:
      1. 勾选加固项(多选列表, 预选当前 fix_things)
      2. 选择模式(单选列表)
      3. 返回修改后的 items 与 config
    取消时返回 (None, None)。
    """
    from cli_interactive import checkbox_list, radio_list, InteractiveError
    from i18n import is_chinese

    # 1. 勾选加固项
    item_options = []
    for fid in sorted(items.keys()):
        item = items[fid][0]
        label = "[%3d] %s (%s)" % (
            fid,
            item.description,
            getattr(item, "severity", "medium"),
        )
        item_options.append((label, fid))
    preselected = set()
    if config.fixed_things:
        for i, (_label, fid) in enumerate(item_options):
            if fid in config.fixed_things:
                preselected.add(i)

    title = "选择要操作的加固项(空格勾选, 回车确认):" if is_chinese() else \
        "Select hardening items (Space to toggle, Enter to confirm):"
    selected_ids = checkbox_list(title, item_options, preselected)
    if selected_ids is None:
        return None, None
    if not selected_ids:
        print("未选择任何加固项。" if is_chinese() else "No items selected.")
        return None, None
    config.fixed_things = selected_ids

    # 2. 选择模式
    mode_options = [
        (("检测 (check)", "check") if is_chinese() else ("Check", "check")),
        (("加固 (fix)", "fix") if is_chinese() else ("Fix", "fix")),
        (("预览 (preview)", "preview") if is_chinese() else ("Preview", "preview")),
        (("还原 (restore)", "restore") if is_chinese() else ("Restore", "restore")),
    ]
    mode_title = "选择操作模式:" if is_chinese() else "Select mode:"
    default_mode = 0
    for i, (_label, value) in enumerate(mode_options):
        if value == config.mode:
            default_mode = i
            break
    selected_mode = radio_list(mode_title, mode_options, default_mode)
    if selected_mode is None:
        return None, None
    config.mode = selected_mode

    print()
    print("已选择 %d 个加固项, 模式: %s" % (len(selected_ids), selected_mode))
    return items, config


def import_items_from_dir(src_dir):
    """从目录批量导入声明式模板到 items.d(CLI import-items 与 Web API 共用)。

    参数:
      src_dir  模板源目录(.json 文件)

    返回:
      (imported, skipped, errors, dest_dir): 导入数/跳过数/错误列表/目标目录。
      导入前校验模板合法性, 不合法则不导入(errors 非空)。
    """
    from item_template import load_templates, TEMPLATE_DIRS
    from template_schema import validate_all
    import shutil as _shutil
    import os

    errors = []
    if not os.path.isdir(src_dir):
        return 0, 0, ["模板目录不存在: %s" % src_dir], None
    tpl_files = [os.path.join(src_dir, f) for f in os.listdir(src_dir) if f.endswith('.json')]
    if not tpl_files:
        return 0, 0, ["目录 %s 下无 .json 模板文件" % src_dir], None
    templates, load_errors = load_templates(tpl_files)
    valid, schema_errors = validate_all(templates)
    errors.extend(load_errors)
    errors.extend(schema_errors)
    if not valid:
        return 0, 0, errors + ["无合法模板可导入"], None
    dest_dir = TEMPLATE_DIRS[0]
    os.makedirs(dest_dir, exist_ok=True)
    imported = 0
    skipped = 0
    for tpl in valid:
        dest_file = os.path.join(dest_dir, os.path.basename(tpl["path"]))
        if os.path.exists(dest_file):
            skipped += 1
            continue
        # 原子复制(与 extension_manager._atomic_copy 同款): 模板文件复制中断
        # 会留半个损坏模板(下次加载 json.load 失败), 先复制临时文件再替换
        import tempfile
        fd, tmp_path = tempfile.mkstemp(prefix=".import-", dir=dest_dir)
        try:
            os.close(fd)
            _shutil.copy2(tpl["path"], tmp_path)
            os.replace(tmp_path, dest_file)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        imported += 1
    return imported, skipped, errors, dest_dir


def export_items_to_dir(items, keys, out_dir):
    """批量导出内置加固项为声明式 JSON 模板(CLI export-items 与 Web API 共用)。

    只导出内置项(声明式项已是模板无需导出); 无静态计划的内置项跳过
    (无法精确导出)。内置静态计划翻译成声明式 actions/checks(近似, 供定制)。

    参数:
      items    加固项字典 {id: (item, name)}
      keys     要导出的加固项 ID 列表
      out_dir  输出目录(自动创建)

    返回:
      (exported, skipped, files): 导出数/跳过数/导出文件路径列表。
    """
    from builtin_change_plans import get_builtin_plan
    from declarative_item import DeclarativeFix
    import os
    import json

    os.makedirs(out_dir, exist_ok=True)
    exported = 0
    skipped = 0
    files = []
    for key in keys:
        item = items[key][0]
        if isinstance(item, DeclarativeFix):
            skipped += 1
            continue
        plan = get_builtin_plan(key)
        if plan is None:
            skipped += 1
            continue
        actions = []
        checks = []
        for p in plan:
            if p["action"] == "set_line":
                actions.append({"type": "set_line", "pattern": "^", "line": p["detail"]})
                checks.append({"type": "line_exists", "pattern": p["detail"].split("=")[0] if "=" in p["detail"] else p["detail"]})
            elif p["action"] == "append_line":
                actions.append({"type": "append_line", "line": p["detail"]})
                checks.append({"type": "line_exists", "pattern": p["detail"]})
            elif p["action"] == "chmod":
                actions.append({"type": "chmod", "mode": p["detail"].split(" ")[0]})
                checks.append({"type": "mode_equals", "mode": p["detail"].split(" ")[0]})
            elif p["action"] in ("shell", "service"):
                actions.append({"type": "shell", "command": p["detail"]})
        tpl = {
            "name": "builtin_%d" % key,
            "id": key + 10000,
            "description": item.description,
            "severity": getattr(item, "severity", "medium"),
            "suggestion": getattr(item, "suggestion", ""),
            "path": item.path or "/etc/example.conf",
            "actions": actions,
            "checks": checks if checks else [{"type": "shell_ok", "command": "true"}],
        }
        out_file = os.path.join(out_dir, "builtin_%d.json" % key)
        from file_utils import atomic_json_dump
        atomic_json_dump(tpl, out_file)
        files.append(out_file)
        exported += 1
    return exported, skipped, files


def verify_rollback_items(items, keys, dry_run=False):
    """回滚完整性验证核心逻辑(CLI --mode verify-rollback 与 Web API 共用)。

    对每个加固项执行 fix -> check -> recovery -> check,
    验证 recovery 后 check 是否回到初始状态(回滚真的还原了配置)。

    并发安全: 按配置文件路径分组, 同文件操作的项串行验证,
    避免批量验证时多个项同时操作同一文件导致状态竞争误判。

    参数:
      items    加固项字典 {id: (item, name)}
      keys     要验证的加固项 ID 列表
      dry_run  True 时只列出将验证的项, 不真正执行 fix/recovery

    返回:
      (rows, passed, failed): rows 为 [编号, 描述, 结果, 说明, 备注] 列表,
      passed/failed 为通过/失败计数; 结果值为 通过/失败/异常/跳过/[DRY-RUN]。
    """
    from collections import defaultdict
    import inspect

    path_groups = defaultdict(list)
    for key in keys:
        path = getattr(items[key][0], "path", "")
        path_groups[path].append(key)
    ordered_verify = []
    for path in sorted(path_groups.keys()):
        ordered_verify.extend(sorted(path_groups[path]))

    rows = []
    passed = 0
    failed = 0
    for key in ordered_verify:
        item = items[key][0]
        try:
            src = inspect.getsource(item.recovery)
            # 精确判断"无实现": 函数体(去掉 def 行/注释/docstring)只有单独的 pass 语句
            # 不能用 'pass' in src 子串匹配 —— recovery 里的 "password"/"passwd"
            # 等字样会被误判为 pass(5号 SET_CRACK 的 pam_pwquality 行踩此坑)
            body_lines = [l.strip() for l in src.strip().split('\n')[1:] if l.strip() and not l.strip().startswith('#')]
            body_lines = [l for l in body_lines if not (l.startswith('"""') or l.startswith("'''")
                          or l.endswith('"""') or l.endswith("'''"))]
            real_lines = [l for l in body_lines if l != 'pass' and not (l.startswith('"') and l.endswith('"'))]
            if not real_lines:
                rows.append([key, item.description, "跳过", "无 recovery 实现", "-"])
                continue
        except (OSError, TypeError):
            pass
        if dry_run:
            rows.append([key, item.description, "[DRY-RUN]", "将验证 fix/recovery 回滚", "-"])
            continue
        try:
            initial_ok = item.check()
            item.run()
            item.recovery()
            after_recovery_ok = item.check()
            if after_recovery_ok == initial_ok:
                passed += 1
                rows.append([key, item.description, "通过", "回滚后状态与初始一致", "-"])
            else:
                failed += 1
                rows.append([key, item.description, "失败", "回滚后状态不一致(初始 %s -> 回滚后 %s)" % (initial_ok, after_recovery_ok), "-"])
        except Exception as e:
            failed += 1
            rows.append([key, item.description, "异常", str(e)[:40], "-"])
    return rows, passed, failed


def _run_checks(items, keys):
    """串行执行 check 并返回结果, 输出捕获后由调用方按编号顺序回放。

    check() 语义: True=满足加固要求。部分 check 会 print 明细(如密码策略值),
    统一用 StringIO 捕获, 避免与状态输出交错。

    设计说明: 初版曾按"源码是否含 run_shell"分类做并行加速,
    但源码静态分析无法覆盖嵌套调用(如 check 内调 run(), RSYSLOG 曾踩此坑),
    误判后果是 check 模式动真实系统——并行几秒的收益不值得这个风险,
    故固定串行执行, 仅保留输出捕获回放。

    返回 dict: {key: bool, (key, "output"): str}
    """
    import io
    import contextlib

    results = {}
    for key in keys:
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                ok = items[key][0].check()
        except Exception:
            ok = False
        results[key] = bool(ok)
        results[(key, "output")] = buf.getvalue()
    return results


def _run_daemon_once(items, should_skip):
    """daemon 模式的单轮检测/加固。

    拆出来是为了让 while 循环只负责调度(间隔/退出), 便于后续
    加信号处理/单轮超时/指标采集。
    每项自动加固结果写入 daemon 修改日志(daemon_log)。
    程序运行日志(异常/关键节点)走统一 logging(log_setup)。

    并行优化: 先串行检测收集不满足项, 再用 parallel_fix 并行加固
    (依赖分组调度), 比逐项串行加固显著提速(项数多时)。
    """
    import daemon_log
    from log_setup import get_logger
    logger = get_logger()
    print("开启系统加固守护模式")
    print_line()
    checked = 0
    # 第一步: 串行检测, 收集不满足项
    # check_results 收集每项检测结果(供 0.1.1-12 自动报告生成基线合规全景)
    check_results = {}
    unsatisfied = []
    for key in items.keys():
        if should_skip(key):
            continue
        checked += 1
        print_line()
        print("检测加固项,编号", key, ",名称：", items[key][0].description)
        print_line(False)
        # check() 语义: True=满足加固要求, False=不满足
        if items[key][0].check():
            check_results[key] = True
            print("满足加固要求。")
        else:
            check_results[key] = False
            unsatisfied.append(key)
            cprint("不满足, 待加固。", "yellow")
        # 每项检测间隔 5s, 避免瞬时集中改动系统配置
        time.sleep(5)

    # 第二步: 并行加固不满足项(多于 1 项时用并行执行器)
    fixed = 0
    failed = 0
    if unsatisfied:
        print_line()
        print("发现 %d 个不满足项, 开始并行加固..." % len(unsatisfied))
        if len(unsatisfied) > 1:
            try:
                from parallel_fix import parallel_fix
                pf_result = parallel_fix(items, unsatisfied, max_workers=4)
                for fid, elapsed in pf_result.done:
                    fixed += 1
                    daemon_log.log_fix(fid, items[fid][0].description, "success")
                    logger.info("daemon 自动加固成功: 编号 %d %s", fid, items[fid][0].description)
                    print("  [%3d] %s 加固完成 (%.1fs)" % (fid, items[fid][0].description, elapsed))
                for fid, error, elapsed in pf_result.failed:
                    failed += 1
                    daemon_log.log_fix(fid, items[fid][0].description, "failed", error)
                    logger.error("daemon 加固失败: 编号 %d: %s", fid, error)
                    cprint("  [%3d] %s 加固失败: %s" % (fid, items[fid][0].description, error), "red")
            except Exception as e:
                logger.error("并行加固异常, 回退串行: %s", e)
                # 并行异常回退串行
                for key in unsatisfied:
                    try:
                        items[key][0].run()
                        fixed += 1
                        daemon_log.log_fix(key, items[key][0].description, "success")
                    except Exception as e2:
                        failed += 1
                        daemon_log.log_fix(key, items[key][0].description, "failed", str(e2))
        else:
            # 单项直接串行
            key = unsatisfied[0]
            try:
                items[key][0].run()
                fixed += 1
                daemon_log.log_fix(key, items[key][0].description, "success")
                logger.info("daemon 自动加固成功: 编号 %d %s", key, items[key][0].description)
                print("加固完成。")
            except Exception as e:
                failed += 1
                daemon_log.log_fix(key, items[key][0].description, "failed", str(e))
                logger.error("daemon 加固失败: 编号 %d: %s", key, e)
                cprint("加固失败: %s" % e, "red")

    daemon_log.log_round(checked, fixed, failed)
    # 写状态文件供外部(监控/脚本)查询最近一轮结果
    maintained = [k for k in items.keys() if not should_skip(k)]
    daemon_log.write_state(checked, fixed, failed, maintained)
    logger.info(
        "daemon 巡检完成: 检测 %d, 加固 %d, 失败 %d, 维护 %d 项",
        checked, fixed, failed, len(maintained),
    )

    # 顺带执行到期的定时任务(取消加固/恢复加固)
    try:
        import schedule_runner as runner
        results = runner.run_due_jobs(items)
        for job, ok, msg in results:
            mark = "成功" if ok else "失败"
            print("定时任务 %s [%s] 执行%s: %s" % (job["job_id"], job["action"], mark, msg))
    except Exception as e:
        logger.error("定时任务执行异常: %s", e)

    # 自动基线报告(0.1.1-12 功能拓展): 按 policy report.* 配置判断是否到期,
    # 到期自动生成报告并推送渠道("运维晨报"); 全部失败软降级, 绝不阻断巡检。
    try:
        import auto_report
        ar = auto_report.maybe_auto_report(items, check_results)
        if ar.get("acted"):
            if ar.get("generated"):
                print("自动报告: %s" % ar["message"])
                logger.info("自动报告生成: %s", ar.get("path", "?"))
            else:
                logger.error("自动报告生成失败: %s", ar.get("message", "?"))
    except Exception as e:
        logger.error("自动报告异常(不影响巡检): %s", e)

    print_line()
    print("本轮巡检完成: 检测 %d 项, 自动加固 %d 项, 失败 %d 项" % (checked, fixed, failed))
    print("详细日志: --mode daemon-log 或 %s" % daemon_log.LOG_FILE)


def _web_host_from_config(config):
    """从配置读取并校验 Web 面板监听地址(0.1.1-12 功能拓展)。

    默认 127.0.0.1(仅本机访问, 最安全); 0.0.0.0 监听所有接口(供内网浏览器直连)。
    合法性校验: 仅接受 IPv4 点分十进制(每段 0~255)或合法主机名/localhost,
    非法值回退默认 127.0.0.1(防配置错误导致 ThreadingHTTPServer 绑定失败
    或意外监听公网接口)。
    """
    import re
    host = getattr(config, "web_host", "127.0.0.1")
    if not isinstance(host, str) or not host.strip():
        return "127.0.0.1"
    host = host.strip()
    # IPv4 点分十进制: 长得像 IP(4 段全数字) 就按 IP 严格判(每段 0~255),
    # 不能落到主机名分支(999.999.999.999 也是合法主机名字符, 顺序错了会放行)
    ip_parts = host.split(".")
    if len(ip_parts) == 4 and all(p.isdigit() for p in ip_parts):
        if all(int(p) <= 255 for p in ip_parts):
            return host
        cprint("警告: web_host %r 非法 IPv4 地址(每段需 0~255), 已回退 127.0.0.1" % host, "yellow")
        return "127.0.0.1"
    # localhost / 合法主机名(字母数字/横线/点, 不以横线开头结尾)
    if host == "localhost" or re.match(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,62}[A-Za-z0-9])?$", host):
        return host
    cprint("警告: web_host %r 非法(仅支持 IPv4/localhost/主机名), 已回退 127.0.0.1" % host, "yellow")
    return "127.0.0.1"


def _run_daemon_loop(items, should_skip, interval, fix_things=None, once=False,
                     daemon_web=True, web_port=8080, web_host="127.0.0.1"):
    """daemon 模式主循环: 单轮执行 + 间隔调度, 支持 Ctrl+C 优雅退出。

    once=True 时只执行单轮巡检即返回, 便于 cron/脚本集成与手动触发。
    daemon_web=True 时启动时自动开启 Web 监控面板(一直开, 随 daemon 生命周期)。
    web_host 为面板监听地址(默认 127.0.0.1 仅本机; 0.0.0.0 监听所有接口)。"""
    # 启动时打印本次维护的加固项清单
    maintained = [k for k in items.keys() if not should_skip(k)]
    print("守护模式启动, 维护加固项 %d 个: %s" % (
        len(maintained),
        ",".join(str(k) for k in maintained) if maintained else "(无)",
    ))
    if fix_things:
        print("(由 --opt/--template 指定; 危险项 22/23 仍受护栏拦截)")

    # daemon 启动时自动开启 Web 监控面板(一直开, 随 daemon 生命周期);
    # 可通过 --no-web 参数 / 配置文件 daemon_web=off / 环境变量
    # SECURITY_BASELINE_DAEMON_WEB=off 禁用自动开启
    web_manager = None
    if not once:
        if daemon_web:
            try:
                import web_lifecycle
                import web_api  # noqa: F401
                import web_ui  # noqa: F401
                web_manager = web_lifecycle.get_manager()
                if not web_manager.is_running():
                    def _on_web_started(server):
                        host, port = server.server_address
                        print("Web 监控面板已随 daemon 启动: http://%s:%d" % (host, port))
                    web_manager.start(host=web_host, port=web_port, mode="always",
                                      on_started=_on_web_started)
            except Exception as e:
                print("Web 监控面板启动失败(不影响 daemon): %s" % e)
        else:
            print("Web 监控面板自动开启已禁用(--no-web / daemon_web=off)")

    if once:
        print("单轮巡检模式(--once): 执行一轮后退出")
    else:
        print("巡检间隔: %ds, 日志: --mode daemon-log" % interval)
    print_line()
    if once:
        _run_daemon_once(items, should_skip)
        return

    # SIGTERM 优雅停止(修复 kill/systemd stop 直接终止导致加固写到一半):
    # systemd stop 或 kill <pid> 发的是 SIGTERM 而非 KeyboardInterrupt,
    # 之前只捕获 KeyboardInterrupt, SIGTERM 会直接终止进程,
    # 正在加固的项可能配置文件写到一半(损坏/状态不一致);
    # 注册 SIGTERM 处理器, 置停止标志让主循环在当前轮完成后优雅退出
    import signal
    _stop_flag = {"stop": False}

    def _on_sigterm(signum, frame):
        _stop_flag["stop"] = True

    old_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        # 单轮异常不崩守护进程: 一轮巡检抛异常(如某项 check/run 实现缺陷、
        # 磁盘错误)只记录日志并跳过, 进程继续按间隔巡检; 无此防护时
        # 非 systemd 部署下进程直接死亡, 守护名存实亡
        from log_setup import get_logger as _get_logger
        _loop_logger = _get_logger()
        consecutive_errors = 0
        while True:
            if _stop_flag["stop"]:
                break
            try:
                _run_daemon_once(items, should_skip)
                consecutive_errors = 0
            except Exception as e:
                consecutive_errors += 1
                _loop_logger.error("单轮巡检异常(已跳过, 连续第 %d 次): %s", consecutive_errors, e, exc_info=True)
                # 连续异常防疯转: 每多一次多等 10s(上限 300s), 避免异常循环打满 CPU
                backoff = min(10 * consecutive_errors, 300)
                _loop_logger.warning("连续异常, 额外退避 %ds 后继续巡检", backoff)
                for _ in range(backoff):
                    if _stop_flag["stop"]:
                        break
                    time.sleep(1)
            # 间隔等待分小片 sleep(每秒检查停止标志), SIGTERM 响应更快
            # (旧实现 time.sleep(interval) 睡到一半才响应, 最坏等 interval 秒)
            for _ in range(interval):
                if _stop_flag["stop"]:
                    break
                time.sleep(1)
            if _stop_flag["stop"]:
                break
    except KeyboardInterrupt:
        pass  # Ctrl+C 与 SIGTERM 同处理(统一走下方优雅停止)
    finally:
        signal.signal(signal.SIGTERM, old_sigterm)
        print("\n收到停止信号(SIGTERM/Ctrl+C), 守护模式已停止(当前轮已完整执行)。")
        # daemon 退出时停止 Web 监控面板(随 daemon 生命周期)
        if web_manager is not None:
            try:
                if web_manager.stop():
                    print("Web 监控面板已随 daemon 停止。")
            except Exception:
                pass


def run(items, config):
    if config.need_version:
        print(VERSION + "\n")
        return

    # 语言初始化: run() 被 import 调用时(如测试)绕过 __main__ 段的
    # init_language, 这里补一次幂等初始化, 保证 --lang 在直接调 run() 时也生效
    init_language(force=getattr(config, "lang", None))

    # 交互式勾选: --interactive 时在 TTY 终端勾选加固项与模式
    if getattr(config, "interactive", False):
        try:
            items, config = _interactive_select(items, config)
        except Exception as e:
            cprint("交互式勾选失败: %s" % e, "red")
            sys.exit(2)
        if items is None:
            print("已取消。")
            return
    mode = config.mode
    fix_things = config.fixed_things
    force = config.force_backup
    backup_path = config.backup_path
    # backup_path 路径卫生校验(防备份写到系统关键目录):
    # '--backup_path /etc' 会让 backup_file 往 /etc 直接写备份文件
    # (makedirs + copy2 可能覆盖真实配置), 相对路径语义混乱;
    # 必须是绝对路径, 规范化后拒绝 .. 穿越段, 拒绝系统关键目录。
    # 修复默认值自伤 bug: argparse 默认值 /etc/._initialbak 在 /etc 下,
    # 一刀切拒 /etc 前缀会让所有模式(含只读 list/templates 等)启动即崩;
    # 默认值豁免(只对用户显式指定的非默认值校验系统关键目录)
    _DEFAULT_BACKUP_PATH = "/etc/._initialbak"
    if backup_path:
        import os as _os
        backup_path = _os.path.normpath(str(backup_path))
        # 默认值豁免: /etc/._initialbak 是项目默认备份目录(历史设计,
        # 备份文件写到该目录内而非覆盖 /etc 本身), 跳过系统关键目录校验
        _is_default = backup_path.rstrip(_os.sep) == _DEFAULT_BACKUP_PATH
        if not _is_default:
            if not _os.path.isabs(backup_path):
                cprint("错误: --backup_path 必须是绝对路径, 实际: %s" % backup_path, "red")
                sys.exit(2)
            if ".." in backup_path.split(_os.sep):
                cprint("错误: --backup_path 不允许包含 ..(路径穿越)", "red")
                sys.exit(2)
            _SYS_CRITICAL = ("/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin",
                             "/boot", "/lib", "/lib64", "/usr/lib", "/usr/lib64",
                             "/proc", "/sys", "/dev", "/run")
            for _crit in _SYS_CRITICAL:
                if backup_path == _crit or backup_path.startswith(_crit + _os.sep):
                    cprint("错误: --backup_path 不允许系统关键目录 %s(防覆盖真实配置), "
                           "实际: %s" % (_crit, backup_path), "red")
                    sys.exit(2)
    daemon = config.daemon
    # interval 范围防护(1~86400 秒, 超范围回退默认 3600):
    # 负数/0 会让 daemon 循环 range(interval) 变空(每轮后立即下一轮,
    # CPU 疯转), 超大值会让巡检间隔失效(等于不巡检)
    interval = config.interval
    if isinstance(interval, bool) or not isinstance(interval, (int, float)):
        interval = 3600
    interval = max(1, min(int(interval), 86400))

    # 记录全部加固项 id, 供护栏在全量模式下识别危险项是否在库中
    global _ITEMS_ALL_IDS
    _ITEMS_ALL_IDS = list(items.keys())

    # 模板展开: --template <name> 会把模板定义的加固项 ID 合并进 fix_things,
    # 与 --opt 指定的项取并集; 模板项仍受危险项护栏约束。
    template_name = getattr(config, "template", None)
    if template_name:
        from templates import template_items, get_template
        tpl_ids = template_items(template_name)
        if tpl_ids is None:
            cprint("错误: 模板 '%s' 不存在, 用 --mode templates 查看可用模板" % template_name, "red")
            sys.exit(2)
        cprint("使用模板 '%s': %s" % (template_name, get_template(template_name)["description"]), "blue")
        fix_things = sorted(set(fix_things or []) | set(tpl_ids))
        config.fixed_things = fix_things

    # 危险项护栏: 仅对会真正改动系统配置的模式生效;
    # check/backup 只读不写, 不需要拦截。
    blocked_ids = []
    if daemon or mode in ("fix", "recovery"):
        _, blocked_ids = filter_dangerous(fix_things, config)

    def _should_skip(key):
        """统一判断某个加固项是否应该被执行。

        过滤条件(任一命中即跳过):
          1. 危险项护栏拦截
          2. --opt 显式指定范围之外的项
          3. --severity 指定时, 危害等级不匹配的项
          4. 分组过滤: 默认只执行 default 分组, --group 指定其他分组
        """
        if key in blocked_ids:
            return True
        # severity 过滤: 指定 --severity 时只保留该危害等级的项
        sev_filter = getattr(config, "severity", None)
        if sev_filter and key in items:
            item_sev = getattr(items[key][0], "severity", "medium")
            if item_sev != sev_filter:
                return True
        # 分组过滤: 默认只执行 default 分组; --group 指定时按目标分组
        # (分组过滤在 --opt 之前, --opt 显式指定时优先级更高)
        if fix_things == []:
            group_name = getattr(config, "group", "default")
            if group_name != "default":
                try:
                    import groups as _groups
                    group_ids = _groups.group_items(group_name)
                    if group_ids is None:
                        cprint("错误: 分组 '%s' 不存在, 用 --mode groups 查看可用分组" % group_name, "red")
                        sys.exit(2)
                    if key not in group_ids:
                        return True
                except ImportError:
                    pass
            return False
        return key not in fix_things

    if daemon:
        _run_daemon_loop(
            items, _should_skip, interval, fix_things,
            once=getattr(config, "daemon_once", False),
            daemon_web=getattr(config, "daemon_web", True),
            web_port=getattr(config, "web_port", 8080),
            web_host=_web_host_from_config(config),
        )
        return
    if mode == "fix":
        dry_run = getattr(config, "dry_run", False)
        sandbox_dir = getattr(config, "sandbox", None)
        # sandbox 路径卫生校验(防沙箱根设到系统关键目录):
        # '--sandbox /' 或 '--sandbox /etc' 会让沙箱文件复制往系统关键目录写
        # (Sandbox.prepare_items 的 makedirs + copy2 可能覆盖真实配置);
        # 只允许 /tmp /var/tmp 下的目录(沙箱本就该是临时目录)
        if sandbox_dir:
            import os as _os
            sandbox_dir = _os.path.normpath(str(sandbox_dir))
            if not _os.path.isabs(sandbox_dir):
                cprint("错误: --sandbox 必须是绝对路径, 实际: %s" % sandbox_dir, "red")
                sys.exit(2)
            if ".." in sandbox_dir.split(_os.sep):
                cprint("错误: --sandbox 不允许包含 ..(路径穿越)", "red")
                sys.exit(2)
            if not (sandbox_dir.startswith("/tmp/") or sandbox_dir.startswith("/var/tmp/")
                    or sandbox_dir in ("/tmp", "/var/tmp")):
                cprint("错误: --sandbox 只允许 /tmp 或 /var/tmp 下的目录(沙箱本就该是临时目录), "
                       "实际: %s(防覆盖系统关键配置)" % sandbox_dir, "red")
                sys.exit(2)
        sb = None  # sandbox 对象(在 Sandbox() 创建前统一为 None, 供后续分支判断)
        if dry_run:
            cprint(T("[DRY-RUN] 只打印将执行的动作, 不会真正修改系统配置"), "yellow")
        print(T("执行系统加固"))
        print_line()

        # 收集本次将执行的加固项, 供快照与实际执行共用;
        # 必须在 preflight/impact_assessment 之前定义(它们需要 to_fix)
        to_fix = [key for key in items.keys() if not _should_skip(key)]

        # 风险确认机制: fix 前对所有有风险项(改SSH/重启服务/SELinux/密码策略/
        # 内核参数/fstab挂载/设备禁用/PAM认证/GRUB引导等)统一提醒,
        # 并要求确认一次(而非逐项确认); 非 TTY 默认拒绝, --yes/--allow-dangerous 跳过。
        # 目的: 减少加固工具误操作导致系统故障(锁死会话/服务中断/无法启动)。
        if not dry_run and sb is None:
            try:
                from risk_registry import collect_risky_items, confirm_risky_items
                risky = collect_risky_items(items, to_fix, DANGEROUS_ITEMS)
                assume_yes = getattr(config, "assume_yes", False) or getattr(config, "allow_dangerous", False)
                if not confirm_risky_items(risky, assume_yes=assume_yes, item_count=len(to_fix)):
                    sys.exit(2)
            except ImportError:
                pass  # risk_registry 缺失不影响主流程(向后兼容)

        # 中断恢复闭环: fix 启动时检查上次加固是否被中断(Ctrl+C),
        # 有则提示用户恢复选项(继续剩余/回滚已执行/确认已处理),
        # 避免用户不知道上次中断的位置导致重复加固或状态不一致
        if not dry_run:
            try:
                import state_tracker
                interrupted = state_tracker.interrupted_items()
                if interrupted:
                    cprint("检测到上次加固过程被中断(Ctrl+C)", "yellow")
                    for rec in interrupted:
                        cprint("  中断项 [%d] (快照 %s, 时间 %s)" % (rec["id"], rec["snapshot"], rec["at"]), "yellow")
                    snap_ids = {r["snapshot"] for r in interrupted if r["snapshot"]}
                    for sid in snap_ids:
                        cprint("  回滚已执行项: --mode restore --snapshot %s" % sid, "blue")
                    cprint("  继续本次加固将覆盖中断项状态; 用 --mode fix-state 查看详情", "blue")
                    # 确认提示后标记为已处理(acknowledged), 下次不再重复提示
                    cleared = state_tracker.clear_interrupted()
                    if cleared:
                        cprint("已标记 %d 个中断项为已确认(本次 fix 将重新处理)", "yellow")
                    print_line()
            except Exception:
                pass  # 中断状态读取失败不影响加固主流程

        # 前置系统检查: fix 前验证系统环境(磁盘/权限/依赖命令/文件系统可写),
        # 避免加固到一半因环境问题失败; 有 error 级问题拒绝执行
        if not dry_run:
            try:
                import preflight
                errors, warnings = preflight.run_preflight()
                if errors or warnings:
                    print("前置系统检查:")
                    if not preflight.print_preflight(errors, warnings):
                        cprint("前置检查未通过, 拒绝执行加固", "red")
                        sys.exit(2)
                    print_line()
                # --verify-backup: 执行前验证已有备份完整性,
                # 无备份/备份不可读的项列出警告(首次加固无备份属正常, 仅提示)
                if getattr(config, "verify_backup", False):
                    missing, corrupted = preflight.verify_backup_integrity(items, backup_path)
                    if missing or corrupted:
                        print("备份完整性检查:")
                        if missing:
                            cprint("  无备份的项(%d): %s (首次加固属正常)" % (len(missing), ",".join(str(i) for i in missing)), "yellow")
                        if corrupted:
                            cprint("  备份不可读的项(%d): %s" % (len(corrupted), ",".join(str(i) for i in corrupted)), "red")
                        print_line()
                # 配置版本兼容性校验: 多版本配置(PAM/OpenSSH/rsyslog/sysctl)
                # 检测当前系统实际配置文件路径与格式是否支持
                compat_errors, compat_warnings, compat_details = preflight.check_config_compat(items)
                if compat_errors or compat_warnings:
                    print("配置版本兼容性检查:")
                    for msg in compat_warnings:
                        cprint("  [提示] %s" % msg, "yellow")
                    for msg in compat_errors:
                        cprint("  [错误] %s" % msg, "red")
                    print_line()
                # 影响评估: fix 前分析加固会影响什么服务/进程, 提前告知用户
                if getattr(config, "impact_assessment", True):
                    try:
                        import impact_assessment as _impact
                        impacts = _impact.assess_items(items, to_fix)
                        high_risk_items = [fid for fid, imp in impacts.items() if imp["high_risk"]]
                        restart_services = set()
                        running_services = set()
                        for imp in impacts.values():
                            restart_services.update(imp["restart_hint"])
                            running_services.update(imp["running"])
                        if high_risk_items or restart_services or running_services:
                            print("影响评估:")
                            if high_risk_items:
                                cprint("  高风险项(%d): %s (可能导致服务中断或管理通道断开)" % (
                                    len(high_risk_items), ",".join(str(i) for i in high_risk_items)), "red")
                            if restart_services:
                                cprint("  将重启/重载服务: %s" % ",".join(sorted(restart_services)), "yellow")
                            if running_services:
                                cprint("  受影响服务正在运行: %s" % ",".join(sorted(running_services)), "yellow")
                            print_line()
                    except ImportError:
                        pass
            except ImportError:
                pass  # preflight 模块缺失不影响主流程

        # pre_fix_hook: 加固前执行自定义钩子(如停服务/备份自定义数据),
        # 必须在 to_fix 定义之后调用(钩子需要目标项列表)
        pre_hook = getattr(config, "pre_fix_hook", None)
        if pre_hook and not dry_run:
            _run_hook(pre_hook, "pre_fix", to_fix)

        # 按依赖关系拓扑排序: 依赖项先执行, 循环依赖按原顺序追加并警告
        # 依赖来源: 硬编码(BUILTIN_DEPS) + 路径推断(同文件顺序) + 服务推断(改配置依赖启用)
        try:
            import item_deps
            deps = item_deps.get_all_deps(items)
            if deps:
                sorted_ids, cycles = item_deps.topo_sort(to_fix, deps)
                if cycles:
                    cprint(
                        "警告: 检测到循环依赖 %s, 按原顺序执行" % cycles,
                        "yellow",
                    )
                if sorted_ids != to_fix:
                    print("按依赖关系调整执行顺序: %s" % ",".join(str(i) for i in sorted_ids))
                to_fix = sorted_ids + cycles

            # --check-deps: 执行前校验依赖顺序(校验通过才继续, 否则拒绝)
            if getattr(config, "check_deps", False) and deps:
                valid, violations = item_deps.validate_order(to_fix, deps)
                if not valid:
                    cprint("依赖顺序校验失败:", "red")
                    for v in violations:
                        cprint("  %s" % v, "red")
                    sys.exit(2)
                cprint("依赖顺序校验通过 (%d 项)" % len(to_fix), "green")
        except Exception:
            pass  # 依赖排序失败不影响主流程

        # sandbox 模拟加固: 把目标文件复制到测试目录, 修改只发生在副本上
        sb = None  # sandbox 对象占位(在 Sandbox() 创建前统一为 None)
        if sandbox_dir and not dry_run:
            from sandbox import Sandbox
            sb = Sandbox(sandbox_dir)
            prepared = sb.prepare_items(items, to_fix)
            cprint(
                "[SANDBOX] 模拟加固模式: %d 个加固项的文件已复制到 %s, 修改不影响真实系统"
                % (len(prepared), sb.root),
                "blue",
            )
            print_line()

        # fix 前自动创建快照(非 dry-run 且非 sandbox 时): 备份所有将修改的文件,
        # 支持 --mode restore --snapshot <id> 精确还原到本次加固前状态;
        # 自动打标签 ["pre-fix", "auto"], 便于追溯快照来源
        snap_id = None
        if not dry_run and not sandbox_dir and to_fix:
            from snapshot import create_snapshot, rotate_snapshots
            snap_id, backed = create_snapshot(items, to_fix, tags=["pre-fix", "auto"])
            dedup_count = sum(1 for b in backed if b.get("dedup"))
            cprint(
                "已创建快照 %s (备份 %d 个文件, 去重 %d 个), 可用 --mode restore --snapshot %s 还原"
                % (snap_id, len(backed), dedup_count, snap_id),
                "green",
            )
            # 快照轮转: 数量维度保留最近 N 个, 时间维度可选按天清理
            # snapshot_max 范围防护(1~1000, 超范围回退默认 10):
            # 0 会让 rotate_snapshots(0) 删掉所有快照(备份全失),
            # 负数会让轮转逻辑异常, 超大值会让轮转永远不触发(快照无限堆积)
            max_snaps = getattr(config, "snapshot_max", 10)
            if isinstance(max_snaps, bool) or not isinstance(max_snaps, (int, float)):
                max_snaps = 10
            max_snaps = max(1, min(int(max_snaps), 1000))
            # snapshot_max_age 范围防护(1~3650 天, 非法值回退 None=不按时间清理):
            # 负数/0 会让 rotate_snapshots 把所有快照都当成"超过 N 天"删掉
            # (备份全失), 超大值会让时间清理永远不触发
            max_age = getattr(config, "snapshot_max_age", None)
            if max_age is not None:
                if isinstance(max_age, bool) or not isinstance(max_age, (int, float)) \
                        or max_age <= 0 or max_age > 3650:
                    cprint("警告: --snapshot-max-age %r 非法(需 1~3650), 已忽略时间清理" % max_age, "yellow")
                    max_age = None
                else:
                    max_age = int(max_age)
            deleted = rotate_snapshots(max_keep=max_snaps, max_age_days=max_age)
            if deleted:
                age_hint = " / 超过%d天" % max_age if max_age else ""
                cprint("快照轮转: 删除 %d 个快照 (保留最近 %d 个%s)" % (len(deleted), max_snaps, age_hint), "yellow")
            print_line()

        atomic = getattr(config, "atomic", False)
        done_ids = []
        failed_items = []
        total_fix = len(to_fix)

        # --parallel 并行执行: 依赖分组调度, 层内并行层间串行,
        # 危险项强制串行放最后; 非 dry-run 且非 sandbox 且多于 1 项时启用。
        # 默认: 超过 parallel_auto_threshold(默认 4) 项时自动并行,
        # --parallel 强制开启, --no-parallel 强制关闭
        # parallel_auto_threshold 范围防护(1~100, 超范围回退默认 4):
        # 负数/0 会让所有项(含单一项)恒自动并行(阈值判断恒真, 语义失效),
        # 超大值会让并行永远不触发(阈值失效), 都不是用户预期
        parallel_threshold = getattr(config, "parallel_auto_threshold", 4)
        if isinstance(parallel_threshold, bool) or not isinstance(parallel_threshold, (int, float)):
            parallel_threshold = 4
        parallel_threshold = max(1, min(int(parallel_threshold), 100))
        use_parallel = (
            (getattr(config, "parallel", False) or total_fix > parallel_threshold)
            and not getattr(config, "no_parallel", False)
            and not dry_run
            and sb is None
            and total_fix > 1
        )
        if use_parallel:
            from parallel_fix import parallel_fix
            from cli_style import badge
            cprint("并行执行模式(依赖分组调度, 危险项强制串行放最后)", "blue")

            def _on_item_done(fid, success, elapsed, error):
                if success:
                    print("  [%3d] %s 完成 (%.1fs)" % (fid, items[fid][0].description, elapsed))
                else:
                    cprint("  [%3d] %s 失败: %s" % (fid, items[fid][0].description, error), "red")

            # parallel_workers 范围防护(与 API 层 workers 钳制同口径 1~16):
            # 负数/0 会让 ThreadPoolExecutor 直接 ValueError 崩,
            # 超大值(如 1000)会创建过多线程耗尽内存/句柄
            _pw = getattr(config, "parallel_workers", 4)
            if isinstance(_pw, bool) or not isinstance(_pw, (int, float)):
                _pw = 4
            _pw = max(1, min(int(_pw), 16))
            # item_timeout 范围防护(与串行分支同口径 0~3600 秒, 0=不限制):
            # 负数会让 _timed_run 的 item_timeout > 0 判断恒假(超时保护失效,
            # 与串行语义不一致), 超大值会让超时保护名存实亡
            _it = getattr(config, "item_timeout", 0)
            if isinstance(_it, bool) or not isinstance(_it, (int, float)):
                _it = 0
            _it = max(0, min(int(_it), 3600))
            # sandbox 模式不传 backup_path(与串行分支 sb is None 跳过 backup 语义一致):
            # 沙箱修改发生在副本上, 备份真实系统文件语义混乱;
            # 且副本随时可重新从真实文件生成, 无需备份
            pf_result = parallel_fix(
                items, to_fix,
                max_workers=_pw,
                progress_callback=_on_item_done,
                item_timeout=_it,
                backup_path=backup_path if sb is None else None,
                force_backup=force,
            )
            # 收集结果到外层 done_ids/failed_items(供后续报告/通知使用);
            # 注意不能用 = 重新赋值(会变成块内局部变量, 外层拿不到),
            # 必须用 extend/clear 操作外层已定义的列表
            done_ids.clear()
            done_ids.extend(pf_result.done_ids)
            failed_items.clear()
            failed_items.extend(pf_result.failed_ids)
            # 状态/审计记录(并行模式下批量记录)
            for fid, _elapsed in pf_result.done:
                if snap_id is not None:
                    try:
                        import state_tracker
                        state_tracker.record_fix(fid, snap_id, "success")
                    except Exception:
                        pass
                try:
                    import audit_log
                    audit_log.record("fix", fid, "success", snap_id)
                except Exception:
                    pass
            for fid, error, _elapsed in pf_result.failed:
                if snap_id is not None:
                    try:
                        import state_tracker
                        state_tracker.record_fix(fid, snap_id, "failed")
                    except Exception:
                        pass
                try:
                    import audit_log
                    audit_log.record("fix", fid, "failed", snap_id, error)
                except Exception:
                    pass
            print_line()
            print("并行执行完成: 成功 %d 项, 失败 %d 项" % (len(done_ids), len(failed_items)))
            # atomic 模式下有失败则回滚
            if atomic and failed_items and snap_id is not None:
                cprint("--atomic 已启用, 正在用快照 %s 回滚已执行的 %d 个加固项..." % (snap_id, len(done_ids)), "yellow")
                from snapshot import restore_snapshot
                restored, skipped, _ = restore_snapshot(snap_id)
                cprint("回滚完成: 还原 %d 个文件, 跳过 %d 个; 系统已恢复到加固前状态" % (restored, skipped), "yellow")
                sys.exit(3)
        else:
            for idx, key in enumerate(to_fix, 1):
                if dry_run:
                    print(
                        "[DRY-RUN] 将执行编号",
                        items[key][0].id,
                        "加固,内容为",
                        items[key][0].description,
                        ", 涉及文件:",
                        items[key][0].path or "(动态)",
                    )
                    continue
                # 大批量执行时显示进度(超过 3 项才显示, 避免小批量刷屏)
                if total_fix > 3:
                    print_progress(idx, total_fix, prefix="加固进度")
                # sandbox 模式跳过 backup: 修改发生在副本上, 备份真实系统文件语义混乱;
                # 且副本随时可重新从真实文件生成, 无需备份
                if sb is None:
                    items[key][0].backup(backup_path=backup_path, force=force, show=True)
                print(
                    "执行编号",
                    items[key][0].id,
                    "加固,内容为",
                    items[key][0].description,
                )
                try:
                    # --item-timeout 单项执行超时保护: 超时抛 TimeoutError,
                    # 防止某个加固项卡死导致整个 fix 流程挂起
                    # item_timeout 范围防护(0~3600 秒, 0=不限制):
                    # 负数会被 run_with_timeout 的 timeout_seconds <= 0 判断
                    # 当成不限制(与默认 0 语义混淆), 超大值让超时保护名存实亡
                    item_timeout = getattr(config, "item_timeout", 0)
                    if isinstance(item_timeout, bool) or not isinstance(item_timeout, (int, float)):
                        item_timeout = 0
                    item_timeout = max(0, min(int(item_timeout), 3600))
                    if item_timeout > 0:
                        items[key][0].run_with_timeout(item_timeout, items[key][0].run)
                    else:
                        items[key][0].run()
                    done_ids.append(key)
                    # 记录加固状态(供恢复加固时知道该恢复什么/恢复到哪)
                    if snap_id is not None:
                        try:
                            import state_tracker
                            state_tracker.record_fix(key, snap_id, "success")
                        except Exception:
                            pass  # 状态记录失败不影响加固主流程
                    # 审计日志: 记录每次加固操作
                    try:
                        import audit_log
                        audit_log.record("fix", key, "success", snap_id)
                    except Exception:
                        pass
                except KeyboardInterrupt:
                    # 加固过程被用户中断(Ctrl+C): 妥善收尾而非裸 traceback。
                    # KeyboardInterrupt 继承 BaseException 不在 except Exception 范围,
                    # 单独捕获处理(中断恢复强化)。
                    remaining = [k for k in to_fix if k not in done_ids and k != key]
                    print_line()
                    cprint("加固过程被用户中断(Ctrl+C)", "yellow")
                    cprint("已完成 %d 项: %s" % (len(done_ids), ",".join(map(str, done_ids)) or "无"), "yellow")
                    cprint("未完成 %d 项(含当前 %d): %s" % (len(remaining) + 1, key, ",".join(map(str, [key] + remaining))), "yellow")
                    # 记录中断状态(供恢复加固时知道从哪继续)
                    if snap_id is not None:
                        try:
                            import state_tracker
                            state_tracker.record_fix(key, snap_id, "interrupted")
                        except Exception:
                            pass
                    try:
                        import audit_log
                        audit_log.record("fix", key, "interrupted", snap_id, "用户中断")
                    except Exception:
                        pass
                    # atomic 模式: 中断时回滚已执行项到加固前状态
                    if atomic and snap_id is not None:
                        cprint("--atomic 已启用, 正在用快照 %s 回滚已执行的 %d 个加固项..." % (snap_id, len(done_ids)), "yellow")
                        from snapshot import restore_snapshot
                        restored, skipped, _ = restore_snapshot(snap_id)
                        cprint("回滚完成: 还原 %d 个文件, 跳过 %d 个; 系统已恢复到加固前状态" % (restored, skipped), "yellow")
                        sys.exit(130)  # 标准 SIGINT 退出码
                    # 非 atomic: 提示用户恢复选项
                    if snap_id is not None:
                        cprint("恢复选项:", "blue")
                        cprint("  1. 回滚已执行项: --mode restore --snapshot %s" % snap_id, "blue")
                        cprint("  2. 继续剩余加固: --mode fix --opt %s" % " ".join(map(str, [key] + remaining)), "blue")
                    sys.exit(130)  # 标准 SIGINT 退出码(128+2)
                except Exception as e:
                    failed_items.append(key)
                    # 失败也记录结果
                    if snap_id is not None:
                        try:
                            import state_tracker
                            state_tracker.record_fix(key, snap_id, "failed")
                        except Exception:
                            pass
                    try:
                        import audit_log
                        audit_log.record("fix", key, "failed", snap_id, str(e))
                    except Exception:
                        pass
                    # --atomic 事务模式: 任一项失败, 用本轮快照回滚所有已执行项
                    # --atomic 事务模式: 任一项失败, 用本轮快照回滚所有已执行项
                    if atomic and snap_id is not None:
                        cprint(
                            "编号 %d 加固失败: %s" % (key, e),
                            "red",
                        )
                        cprint(
                            "--atomic 已启用, 正在用快照 %s 回滚已执行的 %d 个加固项..."
                            % (snap_id, len(done_ids)),
                            "yellow",
                        )
                        from snapshot import restore_snapshot
                        restored, skipped, _ = restore_snapshot(snap_id)
                        cprint(
                            "回滚完成: 还原 %d 个文件, 跳过 %d 个; 系统已恢复到加固前状态"
                            % (restored, skipped),
                            "yellow",
                        )
                        sys.exit(3)
                    raise
                print_line()

        # post_fix_hook: 加固完成后执行自定义钩子(如启服务/发送自定义通知)
        post_hook = getattr(config, "post_fix_hook", None)
        if post_hook and not dry_run and sb is None:
            _run_hook(post_hook, "post_fix", done_ids)

        # fix 执行结果导出: --report html/xlsx/json/csv --output <path>
        # 加固完成后逐项重新 check, 生成"加固后状态"报告
        report_fmt = getattr(config, "report", None)
        if report_fmt and not dry_run and sb is None and done_ids:
            from report import collect_report_data, export_report
            output = getattr(config, "output", None)
            if not output:
                output = "security-baseline-fix-report." + report_fmt
            else:
                # --output 路径卫生校验(与 check 分支同口径, 防报告写到系统关键目录):
                # '--output /etc/cron.d/evil' 会让 export_report 的 _atomic_write
                # 往系统关键目录写报告文件(os.replace 可能覆盖真实配置)
                import os as _os
                output = _os.path.normpath(str(output))
                if ".." in output.split(_os.sep):
                    cprint("错误: --output 不允许包含 ..(路径穿越)", "red")
                    sys.exit(2)
                if _os.path.isabs(output):
                    _SYS_CRITICAL = ("/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin",
                                     "/boot", "/lib", "/lib64", "/usr/lib", "/usr/lib64",
                                     "/proc", "/sys", "/dev", "/run")
                    for _crit in _SYS_CRITICAL:
                        if output == _crit or output.startswith(_crit + _os.sep):
                            cprint("错误: --output 不允许系统关键目录 %s(防覆盖真实配置), "
                                   "实际: %s" % (_crit, output), "red")
                            sys.exit(2)
            post_check = {}
            for key in done_ids:
                try:
                    post_check[key] = bool(items[key][0].check())
                except Exception:
                    post_check[key] = False
            rows = collect_report_data(
                {k: v for k, v in items.items() if k in post_check},
                post_check,
            )
            ok, msg = export_report(rows, report_fmt, output, title="加固执行结果报告")
            if ok:
                cprint("加固结果报告已导出: %s" % msg, "green")
            else:
                cprint("报告导出失败: %s" % msg, "red")

        # post-check: 加固后立即重新 check 验证配置真的改对了,
        # 防"执行了但没生效"的静默失败(如 sed 替换没匹配到目标行)
        if not dry_run and sb is None and done_ids and getattr(config, "post_check", True):
            post_failed = []
            for key in done_ids:
                try:
                    if not items[key][0].check():
                        post_failed.append(key)
                except Exception:
                    post_failed.append(key)
            if post_failed:
                cprint(
                    "警告: %d 个加固项执行后仍未满足(post-check 未通过): %s"
                    % (len(post_failed), ",".join(str(i) for i in post_failed)),
                    "yellow",
                )
                cprint("可能原因: 配置格式不兼容/目标行不存在/命令未生效, 请检查", "yellow")
            else:
                cprint("post-check 验证通过: %d 个加固项全部生效" % len(done_ids), "green")

        # 通知钩子: fix 完成后调用外部通知脚本(配置 notify_script 或环境变量)
        if not dry_run and sb is None and (done_ids or failed_items):
            try:
                import notify
                sent, nmsg = notify.notify_fix_results(done_ids, failed_items, action="fix")
                if sent:
                    cprint("通知已发送: %s" % nmsg, "blue")
            except Exception:
                pass  # 通知失败不影响主流程

        # sandbox 模式执行后: 逐项打印 diff, 展示"如果真实执行会改什么"
        if sb is not None:
            print_line()
            cprint("[SANDBOX] 模拟加固完成, 以下为各加固项的模拟改动对比:", "blue")
            for key in to_fix:
                item = items[key][0]
                if item.path in sb.mapping:
                    diff_lines = sb.diff(item.path)
                    if diff_lines:
                        print("--- 编号 %d %s ---" % (key, item.description))
                        for line in diff_lines:
                            print(line)
                        print()
                    else:
                        print("--- 编号 %d %s: 无改动 ---" % (key, item.description))
            cprint("[SANDBOX] 真实系统配置未被修改, 副本位于 %s" % sb.root, "blue")
            print_line()

        # 退出码语义化(与 check 的 strict_exit 同口径): fix 有失败项时 exit 1,
        # 便于脚本/CI 判断加固是否全部成功; atomic 模式已在前面单独 exit 3,
        # dry_run/sandbox 模式不产生失败项(预演语义), 不影响退出码
        if not dry_run and sb is None and failed_items:
            strict_exit = getattr(config, "strict_exit", True)
            if strict_exit:
                cprint(
                    "加固完成: 成功 %d 项, 失败 %d 项 (%s), 退出码 1"
                    % (len(done_ids), len(failed_items),
                       ",".join(str(i) for i in failed_items)),
                    "yellow",
                )
                sys.exit(1)
    elif mode == "backup":
        print("执行加固需操作文件备份")
        print_line()
        for key in items.keys():
            if _should_skip(key):
                continue
            items[key][0].backup(backup_path=backup_path, force=force, show=True)
    elif mode == "recovery":
        dry_run = getattr(config, "dry_run", False)
        if dry_run:
            cprint("[DRY-RUN] 只打印将修复的加固项, 不会真正修改系统配置", "yellow")
        print("执行加固项数值修复")
        print_line()
        for key in items.keys():
            if _should_skip(key):
                continue
            if dry_run:
                print(
                    "[DRY-RUN] 将修复编号为",
                    items[key][0].id,
                    "的加固项, 内容为",
                    items[key][0].description,
                    ", 涉及文件:",
                    items[key][0].path or "(动态)",
                )
                continue
            items[key][0].recovery(backup_path=backup_path)
            print("修复编号为", items[key][0].id, "的加固项")
        print_line()
    elif mode == "restore-fix":
        # 恢复加固: 找出"有加固记录但当前 check 不满足"的项(被还原过的),
        # 重新执行 run() 恢复加固, 成功后清除该条状态记录
        import state_tracker
        dry_run = getattr(config, "dry_run", False)
        if dry_run:
            cprint("[DRY-RUN] 只打印将恢复的加固项, 不真正执行", "yellow")
        print("恢复加固")
        print_line()

        # 恢复候选: 有加固记录的项(--opt 限定范围), 结合当前 check 过滤
        recorded = state_tracker.items_needing_restore(fix_things or None)
        candidates = []
        for iid in recorded:
            if iid not in items:
                continue
            if _should_skip(iid):
                continue
            if items[iid][0].check():
                # 当前已满足(可能手动恢复过), 直接清除状态记录
                state_tracker.clear_item_state(iid)
                continue
            candidates.append(iid)

        if not candidates:
            print("无待恢复的加固项(被还原过且当前不满足的项)。")
        else:
            print("发现 %d 个待恢复的加固项:" % len(candidates))
            # 先展示待恢复项信息
            for iid in candidates:
                item = items[iid][0]
                state = state_tracker.get_item_state(iid)
                snap = (state or {}).get("last_snapshot") or "-"
                print_line()
                print("编号 %d, 名称: %s (最近快照: %s)" % (iid, item.description, snap))
                print_line(False)
                if dry_run:
                    print("[DRY-RUN] 将重新执行加固并清除状态记录")
            if not dry_run:
                # 并行恢复(多于 1 项时)
                if len(candidates) > 1:
                    try:
                        from parallel_fix import parallel_fix
                        print_line()
                        print("并行恢复 %d 个加固项..." % len(candidates))
                        pf_result = parallel_fix(items, candidates, max_workers=4)
                        for fid, elapsed in pf_result.done:
                            state_tracker.clear_item_state(fid)
                            print("  [%3d] %s 恢复完成 (%.1fs)" % (fid, items[fid][0].description, elapsed))
                        for fid, error, elapsed in pf_result.failed:
                            cprint("  [%3d] %s 恢复失败: %s" % (fid, items[fid][0].description, error), "red")
                    except Exception as e:
                        cprint("并行恢复异常, 回退串行: %s" % e, "yellow")
                        for iid in candidates:
                            try:
                                items[iid][0].run()
                                state_tracker.clear_item_state(iid)
                                print("恢复加固完成, 状态记录已清除。")
                            except Exception as e2:
                                cprint("恢复加固失败: %s" % e2, "red")
                else:
                    # 单项直接串行
                    iid = candidates[0]
                    try:
                        items[iid][0].run()
                        state_tracker.clear_item_state(iid)
                        print("恢复加固完成, 状态记录已清除。")
                    except Exception as e:
                        cprint("恢复加固失败: %s" % e, "red")
        print_line()
    elif mode == "import-items":
        # 从声明式模板批量导入加固项到 items.d(跨环境复用)
        # 核心逻辑提炼为 import_items_from_dir(), Web API 复用
        # --src-dir 指定模板目录(语义明确), 兼容旧参数 --output/--file
        src_dir = (getattr(config, "src_dir", None)
                   or getattr(config, "ext_file", None)
                   or getattr(config, "output", None))
        if not src_dir:
            cprint("错误: --mode import-items 需要 --src-dir <模板目录>(或兼容参数 --file/--output)", "red")
            sys.exit(2)
        imported, skipped, errors, dest_dir = import_items_from_dir(src_dir)
        for err in errors:
            cprint("  [错误] %s" % err, "red")
        if dest_dir is None:
            sys.exit(2)
        print("导入完成: %d 个模板已导入到 %s" % (imported, dest_dir))
        if skipped:
            print("跳过 %d 个(目标目录已存在同名文件)" % skipped)
        print("用 --mode item-templates 查看, 用 --mode check/fix --opt <id> 执行")
        print_line()
    elif mode == "export-items":
        # 批量导出加固项为声明式 JSON 模板(便于跨环境复用和定制)
        # 核心逻辑提炼为 export_items_to_dir(), Web API 复用
        out_dir = getattr(config, "output", None) or "."
        to_export = [k for k in items.keys() if not _should_skip(k)]
        exported, skipped, _files = export_items_to_dir(items, to_export, out_dir)
        print("导出完成: %d 个加固项模板已导出到 %s" % (exported, out_dir))
        if skipped:
            print("跳过 %d 个(声明式项或无静态计划的内置项)" % skipped)
        print("导入方式: 复制到 /etc/security-baseline/items.d/ 即可作为声明式项加载")
        print_line()
    elif mode == "fix-history-diff":
        # 加固项执行历史对比: 对比某次加固快照与基线(加固前)的配置变化
        import fix_history as fh
        from base_function import render_table
        snap_id = getattr(config, "snapshot", None)
        baseline_id = getattr(config, "baseline", None)
        if not snap_id:
            # 缺省对比最近一次加固快照与前一个快照;
            # list_snapshots() 按时间倒序(最新在前), snaps[0] 是最近(加固后),
            # snaps[1] 是前一个(基线)
            from snapshot import list_snapshots
            snaps = list_snapshots()
            if len(snaps) < 2:
                cprint("错误: 至少需要 2 个快照才能对比, 执行 --mode fix 创建快照", "red")
                sys.exit(2)
            snap_id = snaps[0]["snapshot_id"]      # 最近(加固后)
            baseline_id = snaps[1]["snapshot_id"]  # 前一个(基线)
        entries, baseline_meta, snapshot_meta = fh.diff_fix_with_baseline(snap_id, baseline_id)
        if entries is None:
            cprint("错误: 快照 '%s' 或基线 '%s' 不存在" % (snap_id, baseline_id), "red")
            sys.exit(2)
        print("加固历史对比: %s -> %s" % (baseline_meta["snapshot_id"], snapshot_meta["snapshot_id"]))
        print_line()
        print(fh.format_diff_report(entries, "配置变化(%d 个文件)" % len(entries)))
        print_line()
    elif mode == "policy":
        # 加固项监测细化配置: 查看/设置/重置可调阈值(口令长度/锁定次数/超时等)
        from policy_config import load_policy, get_policy, set_policy, reset_policy, DEFAULT_POLICY, POLICY_FILE
        from base_function import render_table
        action = getattr(config, "policy_action", None) or "list"
        key = getattr(config, "ext_name", None)
        value = getattr(config, "ext_file", None)
        if action == "list":
            policy = load_policy()
            print("加固项监测细化配置 (策略文件: %s)" % POLICY_FILE)
            print_line()
            rows = []
            for section, kv in policy.items():
                if isinstance(kv, dict):
                    for k, v in kv.items():
                        default_v = DEFAULT_POLICY.get(section, {}).get(k, "-")
                        changed = "(改)" if v != default_v else ""
                        rows.append(["%s.%s" % (section, k), v, default_v, changed])
            print(render_table(["策略键", "当前值", "默认值", "已修改"], rows))
            print()
            print("设置: --mode policy --policy-action set --ext-name <键> --file <值>")
            print("重置: --mode policy --policy-action reset")
        elif action == "set":
            if not key or value is None:
                cprint("错误: --policy-action set 需要 --ext-name <键> 与 --file <值>", "red")
                cprint("示例: --mode policy --policy-action set --ext-name password.min_length --file 12", "yellow")
                sys.exit(2)
            # 值类型推断: 数字转 int/float, true/false 转 bool,
            # [/[{ 开头按 JSON 解析(列表/字典), 其他保持字符串。
            # 缺陷修复: '[1,4,340]' 之前被当纯字符串存, lean.items 读出来
            # isinstance(list) 判断失败回退默认 22 项(自定义范围失效)
            if isinstance(value, str):
                stripped = value.strip()
                if stripped.startswith("[") or stripped.startswith("{"):
                    import json as _json
                    try:
                        value = _json.loads(stripped)
                    except ValueError:
                        pass  # JSON 解析失败保持字符串
                else:
                    lv = value.lower()
                    if lv in ("true", "yes"):
                        value = True
                    elif lv in ("false", "no"):
                        value = False
                    elif value.lstrip("-").isdigit():
                        value = int(value)
                    else:
                        try:
                            value = float(value)
                        except ValueError:
                            pass
            ok, msg = set_policy(key, value)
            if ok:
                cprint(msg, "green")
            else:
                cprint(msg, "red")
                sys.exit(2)
        elif action == "reset":
            ok, msg = reset_policy()
            cprint(msg, "yellow" if ok else "red")
            if not ok:
                sys.exit(2)
        else:
            cprint("错误: 未知操作 '%s', 可选 list/set/reset(用 --policy-action 指定)" % action, "red")
            sys.exit(2)
        print_line()
    elif mode == "mark-baseline":
        # 给快照打/移除 baseline 标签(轮转时保留, 供 fix-history-diff 历史对比)
        from snapshot import mark_baseline, unmark_baseline
        snap_id = getattr(config, "snapshot", None)
        unmark = getattr(config, "unmark", False)
        if not snap_id:
            # 缺省标记最近一次快照(list_snapshots 倒序, snaps[0] 是最新)
            from snapshot import list_snapshots
            snaps = list_snapshots()
            if not snaps:
                cprint("错误: 无快照可标记, 执行 --mode fix 创建快照", "red")
                sys.exit(2)
            snap_id = snaps[0]["snapshot_id"]  # 最近一次(倒序第一个)
        if unmark:
            ok, msg = unmark_baseline(snap_id)
            if ok:
                cprint(msg, "yellow")
            else:
                cprint(msg, "red")
                sys.exit(2)
        else:
            ok, msg = mark_baseline(snap_id)
            if ok:
                cprint(msg, "green")
            else:
                cprint(msg, "red")
                sys.exit(2)
        print_line()
    elif mode == "verify-rollback":
        # 回滚完整性验证: 对每个加固项执行 fix -> check -> recovery -> check,
        # 验证 recovery 后 check 是否真的回到不满足状态(回滚真的还原了配置)
        # 核心逻辑提炼为 verify_rollback_items(), Web API 复用
        from base_function import render_table
        dry_run = getattr(config, "dry_run", False)
        if dry_run:
            cprint("[DRY-RUN] 只打印将验证的加固项, 不真正执行 fix/recovery", "yellow")
        print("回滚完整性验证")
        print_line()
        to_verify = [k for k in items.keys() if not _should_skip(k)]
        if not to_verify:
            print("无匹配的加固项(用 --opt/--severity/--group 指定)。")
        else:
            rows, passed, failed = verify_rollback_items(items, to_verify, dry_run=dry_run)
            print(render_table(["编号", "加固项", "结果", "说明", "备注"], rows))
            print()
            print("验证完成: 通过 %d 项, 失败 %d 项, 共 %d 项" % (passed, failed, len(rows)))
            if failed:
                cprint("警告: %d 个加固项回滚后状态与初始不一致, recovery 可能未完全还原" % failed, "yellow")
                cprint("提示: 同文件操作的项已按路径分组串行验证, 避免并发干扰", "blue")
        print_line()
    elif mode == "check":
        from cli_style import section, badge
        section(T("执行加固状态检测"), "共 %d 项" % len(items))
        to_check = [k for k in items.keys() if not _should_skip(k)]
        check_results = _run_checks(items, to_check)
        for key in to_check:
            print_line()
            print(T("检测加固项,编号"), key, T(",名称："), items[key][0].description)
            print_line(False)
            # 回放 check 期间捕获的 print 输出(如密码策略明细)
            detail = check_results.get((key, "output"), "")
            if detail:
                print(detail, end="")
            if check_results[key]:
                badge(T("满足加固需求。"), "ok")
            else:
                badge(T("注意：该加固项检测未通过。"), "fail")

        # 报告导出: --report html/xlsx/json/csv --output <path>
        report_fmt = getattr(config, "report", None)
        if report_fmt:
            from report import collect_report_data, export_report
            output = getattr(config, "output", None)
            if not output:
                output = "security-baseline-report." + report_fmt
            else:
                # --output 路径卫生校验(防报告写到系统关键目录):
                # '--output /etc/cron.d/evil' 会让 export_report 的 _atomic_write
                # 往系统关键目录写报告文件(os.replace 可能覆盖真实配置),
                # 相对路径语义混乱; 必须是绝对路径(或当前目录相对路径),
                # 规范化后拒绝 .. 穿越段, 拒绝系统关键目录
                import os as _os
                output = _os.path.normpath(str(output))
                if ".." in output.split(_os.sep):
                    cprint("错误: --output 不允许包含 ..(路径穿越)", "red")
                    sys.exit(2)
                if _os.path.isabs(output):
                    _SYS_CRITICAL = ("/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin",
                                     "/boot", "/lib", "/lib64", "/usr/lib", "/usr/lib64",
                                     "/proc", "/sys", "/dev", "/run")
                    for _crit in _SYS_CRITICAL:
                        if output == _crit or output.startswith(_crit + _os.sep):
                            cprint("错误: --output 不允许系统关键目录 %s(防覆盖真实配置), "
                                   "实际: %s" % (_crit, output), "red")
                            sys.exit(2)
            rows = collect_report_data(
                {k: v for k, v in items.items() if k in check_results},
                check_results,
            )
            ok, msg = export_report(rows, report_fmt, output)
            if ok:
                cprint("报告已导出: %s" % msg, "green")
            else:
                cprint("报告导出失败: %s" % msg, "red")
                sys.exit(2)

        # 终端摘要: 统计 + 按 severity 分组展示未通过项
        failed_ids = [k for k, v in check_results.items() if v is False]
        passed_count = sum(1 for v in check_results.values() if v is True)
        print_line()
        print("检测摘要: 共 %d 项, 满足 %d 项, 未通过 %d 项" % (
            len(check_results), passed_count, len(failed_ids)))
        if failed_ids:
            sev_groups = {"high": [], "medium": [], "low": []}
            for fid in failed_ids:
                sev = getattr(items[fid][0], "severity", "medium")
                sev_groups.setdefault(sev, sev_groups.get(sev, []))
                sev_groups[sev].append((fid, items[fid][0].description))
            for sev in ("high", "medium", "low"):
                group = sev_groups.get(sev) or []
                if not group:
                    continue
                color = {"high": "red", "medium": "yellow", "low": "blue"}[sev]
                cprint("  %s 级未通过 %d 项:" % (sev, len(group)), color)
                for fid, desc in group:
                    cprint("    [%d] %s" % (fid, desc), color)

        # --save-state: check 后保存状态到文件, 供外部(监控/脚本)查询
        if getattr(config, "save_state", False):
            import json
            import os  # 必须局部导入: run() 其他分支的局部 import os 使 os 成为函数局部变量, 这里不导入会 UnboundLocalError
            # 注意: time 全局已导入(main.py 第15行), 此处不再局部 import time,
            # 否则 time 成为 run() 函数局部变量, web 分支 time.sleep() 执行时
            # 尚未经过此 import 会 UnboundLocalError(web 面板启动崩溃踩此坑)
            # 路径支持环境变量覆盖: 非 root/容器/测试场景可指向可写位置
            state_file = os.environ.get(
                "SECURITY_BASELINE_STATE_FILE",
                os.path.join(_SB_LOG_DIR, "check_state.json"),
            )
            try:
                os.makedirs(os.path.dirname(state_file), exist_ok=True)
                state = {
                    "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "total": len(check_results),
                    "passed": passed_count,
                    "failed": len(failed_ids),
                    "failed_ids": failed_ids,
                    "results": {str(k): v for k, v in check_results.items()},
                }
                from file_utils import atomic_json_dump
                atomic_json_dump(state, state_file)
                cprint("状态已保存: %s" % state_file, "green")
            except (OSError, IOError) as e:
                # 写失败不中断 check 流程, 仅警告(检测结果不受影响)
                cprint("警告: 状态保存失败(%s): %s" % (e, state_file), "yellow")

        # 退出码语义化: 有未通过项时 exit 1, 便于脚本/CI 集成判断;
        # 全部通过 exit 0。--strict-exit off 可关闭此行为恢复旧式恒 0。
        strict_exit = getattr(config, "strict_exit", True)
        if strict_exit and failed_ids:
            print_line()
            cprint(
                "检测完成: %d 项未通过 (%s), 退出码 1"
                % (len(failed_ids), ",".join(str(i) for i in failed_ids)),
                "yellow",
            )
            sys.exit(1)
    elif mode == "reset":
        dry_run = getattr(config, "dry_run", False)
        if dry_run:
            cprint("[DRY-RUN] 只打印将还原的加固项, 不会真正修改系统配置", "yellow")
        print("执行加固操作文件还原")
        cprint("提示: --mode restore --source backup 提供等价的统一还原入口", "blue")
        print_line()

        for key in items.keys():
            if _should_skip(key):
                continue
            if dry_run:
                print(
                    "[DRY-RUN] 将还原编号为",
                    items[key][0].id,
                    "的加固项, 内容为",
                    items[key][0].description,
                    ", 涉及文件:",
                    items[key][0].path or "(动态)",
                )
                continue
            items[key][0].reset(backup_path=backup_path)
        print("已完成,加固操作文件还原。")
    elif mode == "daemon-status":
        # 查看最近一次 daemon 巡检状态(由状态文件提供)
        import daemon_log
        st = daemon_log.read_state()
        print("daemon 最近一轮巡检状态")
        print_line()
        if st is None:
            print("暂无状态, 守护模式执行单轮后自动生成。")
            print("(状态文件: %s)" % daemon_log.STATE_FILE)
        else:
            from base_function import render_table
            rows = [
                ["巡检时间", st.get("ts", "-")],
                ["检测项数", st.get("checked", 0)],
                ["自动加固", st.get("fixed", 0)],
                ["失败项数", st.get("failed", 0)],
                ["维护清单", ",".join(str(i) for i in st.get("maintained_ids", []))],
            ]
            print(render_table(["指标", "值"], rows))
        print_line()
    elif mode == "diff":
        # 当前配置 vs 基线要求差异视图: 复用报告数据收集,
        # 终端表格展示未通过项差在哪(当前值/严重级/建议)
        from report import collect_report_data
        from base_function import render_table
        to_check = [k for k in items.keys() if not _should_skip(k)]
        check_results = _run_checks(items, to_check)
        bool_results = {k: v for k, v in check_results.items() if isinstance(k, int)}
        rows_data = collect_report_data(
            {k: v for k, v in items.items() if k in bool_results},
            bool_results,
        )
        failed_rows = [r for r in rows_data if not r["satisfied"]]
        print("基线差异视图 (未通过 %d 项 / 共检测 %d 项)" % (len(failed_rows), len(rows_data)))
        print_line()
        if not failed_rows:
            cprint("所有检测项均满足基线要求。", "green")
        else:
            table_rows = [
                [r["id"], r["severity"], r["current_config"], r["suggestion"]]
                for r in failed_rows
            ]
            print(render_table(["编号", "危害", "当前配置", "加固建议"], table_rows))
            print()
            print("满足项 %d 个未列出; 导出完整报告: --mode check --report html" % (len(rows_data) - len(failed_rows)))
        print_line()
    elif mode == "baseline-report":
        # 基线对比报告: 当前系统与基线要求的完整差距,
        # 汇总所有加固项的 状态/危害/当前配置/建议, 按危害分组展示
        from report import collect_report_data
        from base_function import render_table
        print("基线对比报告")
        print_line()
        to_check = [k for k in items.keys() if not _should_skip(k)]
        check_results = _run_checks(items, to_check)
        bool_results = {k: v for k, v in check_results.items() if isinstance(k, int)}
        rows_data = collect_report_data(
            {k: v for k, v in items.items() if k in bool_results},
            bool_results,
        )
        # 按危害分组统计
        from collections import Counter
        sev_total = Counter(r["severity"] for r in rows_data)
        sev_failed = Counter(r["severity"] for r in rows_data if not r["satisfied"])
        print("危害分布: high %d / medium %d / low %d" % (
            sev_total.get("high", 0), sev_total.get("medium", 0), sev_total.get("low", 0)))
        print("未通过: high %d / medium %d / low %d" % (
            sev_failed.get("high", 0), sev_failed.get("medium", 0), sev_failed.get("low", 0)))
        print_line()
        # 未通过项按危害排序展示
        failed_rows = [r for r in rows_data if not r["satisfied"]]
        sev_order = {"high": 0, "medium": 1, "low": 2}
        failed_rows.sort(key=lambda r: (sev_order.get(r["severity"], 3), r["id"]))
        if failed_rows:
            table_rows = [
                [r["id"], r["severity"], r["description"][:20],
                 r["current_config"][:30], r["suggestion"][:30]]
                for r in failed_rows
            ]
            print("未通过项(按危害排序):")
            print(render_table(
                ["编号", "危害", "加固项", "当前配置", "建议"], table_rows))
        else:
            cprint("所有检测项均满足基线要求。", "green")
        # 通过项统计
        passed = len(rows_data) - len(failed_rows)
        print()
        print("通过: %d / 未通过: %d / 共: %d" % (passed, len(failed_rows), len(rows_data)))
        print("导出完整报告: --mode check --report html")
        print_line()
    elif mode == "web":
        # 打开 Web 监控面板: 一直开/30分钟/60分钟定时自动关闭
        import web_lifecycle
        from web_lifecycle import DURATIONS
        manager = web_lifecycle.get_manager()

        web_action = getattr(config, "web_action", "start")

        if web_action == "stop":
            # 优先跨进程停止(读状态文件杀 PID, 处理别的进程启动的 Web);
            # 失败再进程内停止(主进程启动者自己)
            ok, msg = manager.stop_remote()
            if ok:
                cprint(msg, "yellow")
            else:
                if manager.stop():
                    cprint("Web 监控面板已停止", "yellow")
                else:
                    print(msg)
            return

        if web_action == "authorize_code":
            # 只输出一次性授权码(0.1.1-12 功能拓展): 供登录页"授权登录"区粘贴。
            # 与 --authorize(完整链接)并存: 本命令输出裸码, 用户复制到登录页输入框;
            # 授权码落盘(LOG_DIR/pending_auth_code.json, 与 web 进程共享),
            # 5 分钟有效, 用过即焚。web 服务必须在跑(登录页要调 /api/auth/authorize)。
            try:
                import auth
                code = auth.create_auth_code("admin")
                if not code:
                    cprint("错误: 授权码生成失败(LOG_DIR 不可写)", "red")
                    sys.exit(1)
                # 裸码输出到 stdout(便于管道/复制), 提示信息走 stderr 不混入粘贴内容;
                # cprint 不支持 file= 参数, 提示行用 print(..., file=sys.stderr)
                print(code)
                print("↑ 一次性授权码(5 分钟有效, 用过即焚, 仅能用一次)", file=sys.stderr)
                print("  粘贴到登录页\"授权登录\"输入框, 或拼链接: "
                      "http://面板地址:端口/?auth=***" + code, file=sys.stderr)
                return
            except ImportError:
                cprint("错误: auth 模块不可用(需安装 security-baseline-site 包)", "red")
                sys.exit(2)

        if web_action == "authorize":
            # 浏览器一次性授权(0.1.1-12 功能拓展, 学 openclaw 免密授权):
            # 生成一次性授权码落盘(LOG_DIR/pending_auth_code.json, 与 web 进程共享),
            # 打印含授权码的链接, 浏览器打开即登录并签发 30 天长期 token。
            # 授权码 5 分钟有效 + 用过即焚, 泄露也只能用一次; 需 web 服务在跑。
            port = getattr(config, "web_port", 8080)
            if isinstance(port, bool) or not isinstance(port, (int, float)) \
                    or port < 1024 or port > 65535:
                port = 8080
            port = int(port)
            web_host = _web_host_from_config(config)
            # 授权链接主机: 0.0.0.0 监听时用 localhost(0.0.0.0 不是可访问地址)
            link_host = "127.0.0.1" if web_host in ("0.0.0.0", "") else web_host
            try:
                import auth
                # 授权给 admin(默认管理员; 无用户时自动创建 admin 记随机密码提示)
                username = "admin"
                code = auth.create_auth_code(username)
                if not code:
                    cprint("错误: 授权码生成失败(LOG_DIR 不可写)", "red")
                    sys.exit(1)
                url = "http://%s:%d/?auth=%s" % (link_host, port, code)
                cprint("✓ 浏览器授权链接已生成(5 分钟有效, 用过即焚):", "green")
                print()
                print("  %s" % url)
                print()
                cprint("在浏览器打开上面的链接即可以 admin 登录(免密码)。", "blue")
                print("登录后签发 30 天长期 token(滑动续期), 后续打开面板不再要求登录。")
                print("授权码只能用一次, 过期/用过后失效; 长期 token 可在用户管理页吊销。")
                # 检查 web 服务是否在跑(授权码要与 web 进程共享文件, web 不在跑则链接打不开)
                status = manager.status()
                if status is None:
                    cprint("⚠️ 提示: Web 面板当前未在运行, 先 --mode web 启动后再打开链接", "yellow")
                return
            except ImportError:
                cprint("错误: auth 模块不可用(需安装 security-baseline-site 包)", "red")
                sys.exit(2)

        if web_action == "status":
            status = manager.status()
            if status is None:
                print("Web 监控面板未在运行。")
            else:
                from base_function import render_table
                rows = [
                    ["地址", "http://%s:%d" % (status["host"], status["port"])],
                    ["启动时间", status["started_at"]],
                    ["已运行", "%d 秒" % status["elapsed"]],
                ]
                if status["remaining"] is not None:
                    rows.append(["剩余时间", "%d 秒" % status["remaining"]])
                else:
                    rows.append(["模式", "一直开"])
                print(render_table(["项目", "值"], rows))
            return

        # start(默认)
        if manager.is_running():
            status = manager.status()
            cprint("Web 监控面板已在运行: http://%s:%d" % (status["host"], status["port"]), "yellow")
            print("先 --mode web --web-stop 停止, 或直接用浏览器访问")
            return

        duration_mode = getattr(config, "web_duration", "always")
        if duration_mode not in DURATIONS:
            cprint("错误: --web-duration 必须是 %s 之一" % "/".join(DURATIONS), "red")
            sys.exit(2)
        # web_port 范围防护(1024~65535, 非法值回退默认 8080):
        # 负数/0/超 65535 会让 ThreadingHTTPServer 直接 OverflowError/OSError 崩,
        # 特权端口(<1024)在非 root 下 Permission denied,
        # 0 会让系统分配随机端口(用户不知道面板在哪)
        port = getattr(config, "web_port", 8080)
        if isinstance(port, bool) or not isinstance(port, (int, float)) \
                or port < 1024 or port > 65535:
            cprint("警告: --web-port %r 非法(需 1024~65535), 已回退默认 8080" % port, "yellow")
            port = 8080
        port = int(port)
        # web_host 监听地址(0.1.1-12 功能拓展): 默认 127.0.0.1 仅本机;
        # 配置 web_host=0.0.0.0 监听所有接口(内网浏览器直连调试用), 非法值回退默认
        web_host = _web_host_from_config(config)

        # 注册 Web 路由(导入即注册)
        import web_api  # noqa: F401
        import web_ui  # noqa: F401

        def _on_started(server):
            host, port = server.server_address
            cprint("Web 监控面板已启动: http://%s:%d" % (host, port), "green")
            mode_desc = {"always": "一直开", "30min": "30 分钟后自动关闭", "60min": "60 分钟后自动关闭"}
            print("模式: %s" % mode_desc.get(duration_mode, duration_mode))
            print("停止: --mode web --web-stop | 状态: --mode web --web-status")

        try:
            _server, url = manager.start(
                host=web_host, port=port, mode=duration_mode,
                on_started=_on_started)
        except RuntimeError as e:
            cprint("启动失败: %s" % e, "red")
            sys.exit(2)
        except OSError as e:
            cprint("端口 %d 被占用或无法绑定: %s" % (port, e), "red")
            sys.exit(2)

        # Web 模式前台阻塞: 保持进程运行直到 Ctrl+C 或定时自动关闭,
        # 否则 main 执行完 run() 进程结束, 后台线程服务器随进程消亡
        print("按 Ctrl+C 停止 Web 监控面板")
        try:
            while manager.is_running():
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n收到退出信号, 正在停止...")
            manager.stop()
            cprint("Web 监控面板已停止", "yellow")
    elif mode == "env-check":
        # 系统环境检查: 采集内核/发行版/服务/SELINUX/网络等关键信息,
        # 展示当前环境状态, 便于评估加固预期是否适用
        import env_check
        from base_function import render_table
        print("系统环境检查")
        print_line()
        env = env_check.collect_env()
        rows = [[k, v] for k, v in sorted(env.items())]
        print(render_table(["检查项", "当前值"], rows))
        print()
        print("环境指纹: %s (关键项 hash, 环境变化时指纹改变)" % env_check.env_fingerprint(env))
        print_line()
    elif mode == "audit":
        # 查看加固操作审计日志
        import audit_log
        from base_function import render_table
        entries = audit_log.read_log(limit=100)
        print("加固操作审计日志 (最近 %d 条, 文件大小 %d 字节)" % (
            len(entries), audit_log.log_size()))
        print_line()
        if not entries:
            print("暂无审计记录, 执行 --mode fix/restore 后自动记录。")
        else:
            rows = []
            for e in entries:
                rows.append([
                    e["ts"],
                    e["action"],
                    e["item_id"] or "全部",
                    e["operator"],
                    e["result"],
                    (e.get("snapshot") or "-")[:18],
                ])
            print(render_table(
                ["时间", "动作", "项", "操作者", "结果", "快照"], rows))
        print_line()
    elif mode == "preview":
        # 加固预览: 展示指定项(fix/声明式)将执行的操作, 不真正修改系统
        # 与 --dry-run 互补: dry-run 嵌入各模式, preview 是独立的只读预览模式
        from base_function import render_table
        from declarative_item import DeclarativeFix
        dry_run = True  # preview 模式恒为 dry-run, 永不修改
        print("加固预览 (只读, 不修改系统)")
        print_line()
        to_preview = [k for k in items.keys() if not _should_skip(k)]
        if not to_preview:
            print("无匹配的加固项(用 --opt/--severity/--template 指定)。")
        else:
            rows = []
            for key in to_preview:
                item = items[key][0]
                # 声明式项: 展示操作原语; 内置项: 展示描述+路径
                if isinstance(item, DeclarativeFix):
                    actions = item._actions
                    action_desc = "%d 个操作原语" % len(actions)
                    details = "; ".join(
                        "%s(%s)" % (a.get("type"), ",".join(str(v) for k, v in a.items() if k != "type"))
                        for a in actions[:3]
                    )
                    if len(actions) > 3:
                        details += " ..."
                else:
                    action_desc = "内置加固逻辑"
                    details = item.description
                rows.append([
                    key,
                    item.description[:24],
                    getattr(item, "severity", "medium"),
                    item.path or "(动态)",
                    action_desc,
                ])
            print(render_table(["编号", "加固项", "危害", "目标", "操作"], rows))
            print()
            # 声明式项展开操作原语明细
            decl_items = [k for k in to_preview if isinstance(items[k][0], DeclarativeFix)]
            if decl_items:
                print("声明式项操作原语明细:")
                for key in decl_items:
                    item = items[key][0]
                    print("  [%d] %s:" % (key, item.template_name))
                    for i, a in enumerate(item._actions):
                        params = ", ".join("%s=%s" % (k, v) for k, v in a.items() if k != "type")
                        print("    %d. %s(%s)" % (i + 1, a.get("type"), params))
                    print()
            print("实际执行: --mode fix --opt %s" % " ".join(str(k) for k in to_preview))
        print_line()
    elif mode == "deps":
        # 展示加固项依赖关系与拓扑执行顺序
        import item_deps
        from base_function import render_table
        deps = item_deps.get_deps(items)
        print("加固项依赖关系")
        print_line()
        if not deps:
            print("无依赖关系定义。")
        else:
            rows = []
            for fid in sorted(deps.keys()):
                desc = items[fid][0].description if fid in items else "(未知)"
                for dep in deps[fid]:
                    dep_desc = items[dep][0].description if dep in items else "(未知)"
                    rows.append([fid, desc[:20], "依赖", dep, dep_desc[:20]])
            print(render_table(["编号", "加固项", "", "依赖项", "被依赖"], rows))
            print()
            # 拓扑执行顺序
            all_ids = sorted(items.keys())
            sorted_ids, cycles = item_deps.topo_sort(all_ids, deps)
            print("推荐执行顺序(拓扑序): %s" % ",".join(str(i) for i in sorted_ids + cycles))
            if cycles:
                cprint("警告: 存在循环依赖 %s" % cycles, "yellow")
        print_line()
    elif mode == "item-run":
        # 声明式模板单项试运行: 加载指定模板文件并执行 check/run/recovery,
        # 供模板开发调试, 不依赖 items.d 目录
        from item_template import load_templates
        from template_schema import validate_all
        from declarative_item import DeclarativeFix
        from base_function import render_table
        paths = getattr(config, "validate_paths", None)
        if not paths:
            cprint("错误: --mode item-run 需要 --validate <模板路径> 指定要试运行的模板", "red")
            sys.exit(2)
        templates, load_errors = load_templates(paths)
        valid, schema_errors = validate_all(templates)
        for err in load_errors + schema_errors:
            cprint("  [错误] %s" % err, "red")
        if not valid:
            cprint("错误: 无合法模板可试运行", "red")
            sys.exit(2)

        dry_run = getattr(config, "dry_run", False)
        print("声明式模板单项试运行")
        print_line()
        for tpl in valid:
            item = DeclarativeFix(tpl["data"], tpl["name"])
            print("模板: %s (id=%d, 危害=%s)" % (item.template_name, item.id, item.severity))
            print("描述:", item.description)
            print("目标:", item.path)
            print_line(False)
            # check 现状
            satisfied = item.check()
            print("当前状态: %s" % ("已满足" if satisfied else "未满足"))
            print("配置摘要:", item.current_config())
            if not satisfied and item.check_failures():
                for f in item.check_failures():
                    cprint("  未通过: %s" % f, "red")
            print_line(False)
            if dry_run:
                print("[DRY-RUN] 将执行 actions, 不真正修改")
            else:
                if satisfied:
                    print("配置已满足, 无需执行 actions")
                else:
                    print("执行 actions...")
                    try:
                        item.run()
                        # 重新 check 验证效果
                        now_ok = item.check()
                        print("执行后状态: %s" % ("已满足 ✓" if now_ok else "仍未满足 ✗"))
                    except Exception as e:
                        cprint("执行失败: %s" % e, "red")
            print_line()
    elif mode == "item-validate":
        # 离线校验扩展加固项(不加载到加固项, 仅检查合法性), 供 CI 集成。
        # 统一走 item_validator 按文件类型分发(json/sh/py 各自校验器)。
        from item_validator import validate_extension
        from extension_manager import installed_extensions
        from base_function import render_table
        paths = getattr(config, "validate_paths", None)

        # 收集要校验的文件: --validate 指定路径 或 扫描 items.d 全部扩展
        if paths:
            targets = list(paths)
        else:
            targets = [e["path"] for e in installed_extensions()]

        print("扩展加固项离线校验")
        print_line()
        results = []
        all_errors = []
        for path in targets:
            valid, errors = validate_extension(path)
            results.append((path, valid))
            if not valid:
                all_errors.extend(errors)
        if results:
            rows = [[p, "合法" if v else "失败"] for p, v in results]
            print(render_table(["路径", "状态"], rows))
        for err in all_errors:
            cprint("  [错误] %s" % err, "red")
        print_line()
        if not results:
            print("未找到扩展文件, 用 --validate <路径...> 指定或放入 items.d")
            return
        if all_errors:
            cprint("校验失败: %d 个错误" % len(all_errors), "red")
            sys.exit(1)
        cprint("全部 %d 个扩展校验通过" % len(results), "green")
    elif mode == "fix-state":
        # 查看加固状态追踪: 每项的加固历史(何时/快照/次数/结果)
        import state_tracker
        from base_function import render_table
        state = state_tracker.load_state()
        print("加固状态追踪 (共 %d 项有记录)" % len(state))
        print_line()
        if not state:
            print("暂无加固记录, 执行 --mode fix 后自动记录。")
        else:
            rows = []
            for iid in sorted(state.keys()):
                entry = state[iid]
                desc = items[iid][0].description if iid in items else "(已移除)"
                rows.append([
                    iid,
                    desc[:24],
                    entry.get("last_fix_at", "-"),
                    entry.get("last_snapshot") or "-",
                    entry.get("fix_count", 0),
                    entry.get("last_result", "-"),
                ])
            print(render_table(
                ["编号", "加固项", "最近加固时间", "快照", "次数", "结果"], rows))
            print()
            print("清除某条状态: 恢复加固后自动清除")
        print_line()
    elif mode == "schedule":
        # 定时任务管理: add(新增)/list(列表)/cancel(取消)/remove(删除)/run(立即执行到期)
        import schedule_store as store
        from base_function import render_table

        sub = getattr(config, "schedule_action", "list")

        if sub == "add":
            # --schedule-add cancel|restore --at <时间> [--opt ids] [--snapshot id] [--repeat 秒]
            action = getattr(config, "schedule_type", None)
            at_str = getattr(config, "schedule_at", None)
            if not action or not at_str:
                cprint("错误: --schedule-add 需要 --schedule-type cancel|restore 和 --at <时间>", "red")
                sys.exit(2)
            run_at = _parse_time(at_str)
            if run_at is None:
                cprint("错误: 无法解析时间 '%s', 支持: +3600/+1h/+30m 或 '2026-12-03 15:00:00'" % at_str, "red")
                sys.exit(2)
            # repeat 范围防护(0~86400 秒, 非法值友好拒绝):
            # 负数会在 schedule_store.add_job 抛 ValueError 崩(用户体验差),
            # 超大值会让重复间隔失效(等于不重复), CLI 层提前友好提示
            repeat = getattr(config, "repeat", 0)
            if isinstance(repeat, bool) or not isinstance(repeat, (int, float)) or repeat < 0:
                cprint("错误: --repeat 必须 >= 0(0 表示一次性), 实际: %r" % repeat, "red")
                sys.exit(2)
            repeat = min(int(repeat), 86400)  # 上限 24 小时(重复任务本就该高频)
            job = store.add_job(
                action,
                fix_things or [],
                run_at,
                snapshot=getattr(config, "snapshot", None),
                repeat=repeat,
            )
            cprint("定时任务已创建: %s" % job["job_id"], "green")
            print("  动作: %s, 执行时间: %s" % (job["action"], time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(job["run_at"]))))
            if job["item_ids"]:
                print("  加固项: %s" % ",".join(str(i) for i in job["item_ids"]))
            if job["snapshot"]:
                print("  快照: %s" % job["snapshot"])
            if job["repeat"]:
                print("  重复间隔: %ds" % job["repeat"])
            print_line()

        elif sub == "cancel":
            job_id = getattr(config, "job_id", None)
            if not job_id:
                cprint("错误: --schedule-cancel 需要 --job-id <任务ID>", "red")
                sys.exit(2)
            if store.cancel_job(job_id):
                cprint("任务 %s 已取消" % job_id, "yellow")
            else:
                cprint("错误: 任务 '%s' 不存在或已非待执行状态" % job_id, "red")
                sys.exit(2)

        elif sub == "remove":
            job_id = getattr(config, "job_id", None)
            if not job_id:
                cprint("错误: --schedule-remove 需要 --job-id <任务ID>", "red")
                sys.exit(2)
            if store.remove_job(job_id):
                cprint("任务 %s 已删除" % job_id, "yellow")
            else:
                cprint("错误: 任务 '%s' 不存在" % job_id, "red")
                sys.exit(2)

        elif sub == "run":
            # 立即执行所有到期任务(--dry-run 只打印)
            import schedule_runner as runner
            dry_run = getattr(config, "dry_run", False)
            results = runner.run_due_jobs(items, dry_run=dry_run)
            if not results:
                print("无到期待执行任务。")
            for job, ok, msg in results:
                mark = "✓" if ok else "✗"
                print("%s %s [%s]: %s" % (mark, job["job_id"], job["action"], msg))
            print_line()

        elif sub == "history":
            # 任务执行历史(独立于任务状态, 记录每次执行轨迹)
            history = store.load_history(limit=50)
            print("定时任务执行历史 (最近 %d 条)" % len(history))
            print_line()
            if not history:
                print("暂无执行历史, 任务执行后自动记录。")
            else:
                rows = []
                for e in history:
                    rows.append([
                        e["ts"],
                        e["job_id"][:20],
                        e["action"],
                        ",".join(str(i) for i in e["item_ids"]) or "全部",
                        "成功" if e["success"] else "失败",
                        e["message"][:30],
                    ])
                print(render_table(
                    ["时间", "任务ID", "动作", "加固项", "结果", "详情"], rows))
            print_line()

        else:  # list
            jobs = store.load_jobs()
            print("定时任务列表 (共 %d 个)" % len(jobs))
            print_line()
            if not jobs:
                print("暂无定时任务, 用 --mode schedule --schedule-add 创建。")
            else:
                rows = []
                for j in jobs:
                    rows.append([
                        j["job_id"],
                        j["action"],
                        time.strftime("%m-%d %H:%M", time.localtime(j["run_at"])),
                        ",".join(str(i) for i in j["item_ids"]) or "全部",
                        j.get("snapshot") or "-",
                        j["status"],
                    ])
                print(render_table(
                    ["任务ID", "动作", "执行时间", "加固项", "快照", "状态"], rows))
                print()
                print("创建: --mode schedule --schedule-add --schedule-type cancel|restore --at <时间> [--opt ids] [--snapshot id] [--repeat 秒]")
                print("取消: --mode schedule --schedule-cancel --job-id <id>")
                print("删除: --mode schedule --schedule-remove --job-id <id>")
                print("执行到期: --mode schedule --schedule-run [--dry-run]")
            print_line()
    elif mode == "item-install":
        # 安装扩展加固项: 校验通过后复制到 items.d
        from extension_manager import install_extension, ExtensionError
        from item_validator import validate_extension
        src = getattr(config, "ext_file", None)
        if not src:
            cprint("错误: --mode item-install 需要 --file <扩展文件路径>", "red")
            sys.exit(2)
        # 先校验, 不符合语法规范拒绝安装
        valid, errors = validate_extension(src)
        if not valid:
            cprint("校验失败, 拒绝安装:", "red")
            for err in errors:
                cprint("  %s" % err, "red")
            sys.exit(2)
        try:
            dest = install_extension(src)
            cprint("扩展已安装: %s" % dest, "green")
            print("校验通过, 已加载到加固项列表; 用 --mode list 查看")
        except ExtensionError as e:
            cprint("安装失败: %s" % e, "red")
            sys.exit(2)
    elif mode == "item-uninstall":
        # 卸载扩展加固项: 从 items.d 移除
        from extension_manager import uninstall_extension, ExtensionError
        name = getattr(config, "ext_name", None)
        if not name:
            cprint("错误: --mode item-uninstall 需要 --name <扩展名>", "red")
            sys.exit(2)
        try:
            removed = uninstall_extension(name)
            for path in removed:
                cprint("已卸载: %s" % path, "yellow")
            print("共卸载 %d 个扩展文件" % len(removed))
        except ExtensionError as e:
            cprint("卸载失败: %s" % e, "red")
            sys.exit(2)
    elif mode == "item-modify":
        # 修改已安装扩展: 校验通过后替换
        from extension_manager import modify_extension, ExtensionError
        from item_validator import validate_extension
        name = getattr(config, "ext_name", None)
        src = getattr(config, "ext_file", None)
        if not name or not src:
            cprint("错误: --mode item-modify 需要 --name <扩展名> 和 --file <新文件路径>", "red")
            sys.exit(2)
        valid, errors = validate_extension(src)
        if not valid:
            cprint("校验失败, 拒绝修改:", "red")
            for err in errors:
                cprint("  %s" % err, "red")
            sys.exit(2)
        try:
            dest = modify_extension(name, src)
            cprint("扩展已修改: %s" % dest, "green")
        except ExtensionError as e:
            cprint("修改失败: %s" % e, "red")
            sys.exit(2)
    elif mode == "item-list":
        # 列出已安装扩展文件
        from extension_manager import installed_extensions
        from base_function import render_table
        import time as _time
        exts = installed_extensions()
        print("已安装扩展加固项 (共 %d 个)" % len(exts))
        print_line()
        if not exts:
            print("暂无扩展, 用 --mode item-install --file <路径> 安装。")
        else:
            rows = [
                [e["name"], e["type"], e["size"],
                 _time.strftime("%m-%d %H:%M", _time.localtime(e["mtime"]))]
                for e in exts
            ]
            print(render_table(["文件名", "类型", "大小", "修改时间"], rows))
            print()
            print("安装: --mode item-install --file <路径>")
            print("卸载: --mode item-uninstall --name <名>")
            print("修改: --mode item-modify --name <名> --file <新文件>")
        print_line()
    elif mode == "groups":
        # 列出加固分组(内置+自定义)
        import groups as _groups
        from base_function import render_table
        groups_list = _groups.list_groups()
        print("加固分组列表 (共 %d 个)" % len(groups_list))
        print_line()
        if not groups_list:
            print("暂无分组定义。")
        else:
            rows = []
            for name, desc, count, ids, parent in groups_list:
                rows.append([
                    name,
                    desc[:32],
                    count,
                    parent or "-",
                    ",".join(str(i) for i in ids[:8]) + ("..." if len(ids) > 8 else ""),
                ])
            print(render_table(["分组名", "描述", "项数", "父分组", "加固项(前8)"], rows))
            print()
            print("按分组执行: --mode fix --group <分组名>")
            print("默认(不加 --group)只执行 default 分组(现有全部内置加固项)")
        print_line()
    elif mode == "item-templates":
        # 列出声明式加固项模板(items.d)及其加载/校验状态
        from item_template import load_templates, TEMPLATE_DIRS
        from template_schema import validate_all
        from base_function import render_table
        templates, load_errors = load_templates()
        valid, schema_errors = validate_all(templates)
        print("声明式加固项模板 (目录: %s)" % " / ".join(TEMPLATE_DIRS))
        print_line()
        if not templates and not load_errors:
            print("暂无声明式模板, 在 items.d 目录放置 *.json 即可定义新加固项。")
        else:
            rows = []
            valid_paths = {t["path"] for t in valid}
            for tpl in templates:
                data = tpl["data"]
                status = "合法" if tpl["path"] in valid_paths else "校验失败"
                rows.append([
                    data.get("id", "-"),
                    tpl["name"],
                    data.get("description", "-")[:30],
                    data.get("severity", "-"),
                    len(data.get("actions", [])),
                    len(data.get("checks", [])),
                    status,
                ])
            print(render_table(
                ["id", "模板名", "描述", "危害", "操作数", "检测数", "状态"], rows))
        for err in load_errors + schema_errors:
            cprint("  [错误] %s" % err, "red")
        print_line()
    elif mode == "list":
        # 只读列出加固项(不执行 check), 可按 severity 过滤
        from base_function import render_table
        sev_filter = getattr(config, "severity", None)
        rows = []
        for fid in sorted(items.keys()):
            item = items[fid][0]
            sev = getattr(item, "severity", "medium")
            if sev_filter and sev != sev_filter:
                continue
            rows.append([
                fid,
                items[fid][1],
                item.description,
                sev,
                item.path or "(动态)",
            ])
        print("加固项列表 (共 %d 个%s)" % (
            len(rows),
            ", 仅 %s 级" % sev_filter if sev_filter else "",
        ))
        print_line()
        print(render_table(["编号", "类名", "描述", "危害等级", "操作文件"], rows))
        print_line()
    elif mode == "daemon-log":
        # 查看 daemon 模式修改日志; --clear 清空日志
        import daemon_log
        if getattr(config, "clear_log", False):
            cleared = daemon_log.clear_log()
            if cleared:
                cprint("daemon 修改日志已清空", "yellow")
            else:
                print("日志文件不存在, 无需清理。")
            return
        from base_function import render_table
        entries = daemon_log.read_log(limit=100)
        print("daemon 修改日志 (最近 %d 条)" % len(entries))
        print_line()
        if not entries:
            print("暂无日志, 守护模式执行后自动记录。")
        else:
            rows = []
            for e in entries:
                if e.get("type") == "auto_fix":
                    rows.append([
                        e["ts"], "自动加固", e["item_id"],
                        e["description"], e["result"], e.get("detail", ""),
                    ])
                elif e.get("type") == "round_summary":
                    rows.append([
                        e["ts"], "巡检摘要", "-",
                        "检测%d/加固%d/失败%d" % (e["checked"], e["fixed"], e["failed"]),
                        "-", "",
                    ])
            print(render_table(["时间", "类型", "编号", "内容", "结果", "详情"], rows))
            print()
            print("清空日志: --mode daemon-log --clear")
        print_line()
    elif mode == "templates":
        # 列出所有加固模板
        from templates import list_templates
        from base_function import render_table
        tpls = list_templates()
        print("加固模板列表 (共 %d 个)" % len(tpls))
        print_line()
        rows = [[name, desc, count, ",".join(str(i) for i in ids)] for name, desc, count, ids in tpls]
        print(render_table(["模板名", "描述", "项数", "加固项ID"], rows))
        print()
        print("使用模板: --mode fix --template <模板名>")
        print("模板与 --opt 取并集, 危险项(22/23)永远不进模板")
        print_line()
    elif mode == "template-save":
        # 把当前 --opt/--template 组合保存为自定义模板
        from templates import save_template, template_items
        save_name = getattr(config, "save_name", None)
        if not save_name:
            cprint("错误: --mode template-save 需要 --save-name <模板名>", "red")
            sys.exit(2)
        # 收集项: --opt 与 --template 的并集
        ids = set(fix_things or [])
        if template_name:
            ids |= set(template_items(template_name) or [])
        if not ids:
            cprint("错误: 未指定任何加固项, 用 --opt/--template 指定后再保存", "red")
            sys.exit(2)
        ok, msg = save_template(
            save_name, sorted(ids), description=getattr(config, "save_desc", "")
        )
        if ok:
            cprint(msg, "green")
            print("用 --mode fix --template %s 调用此模板" % save_name)
        else:
            cprint("保存失败: %s" % msg, "red")
            sys.exit(2)
    elif mode == "snapshot":
        # 快照管理: 默认列表; --snapshot <id> 看详情; --delete <id> 删除
        from snapshot import list_snapshots, get_snapshot, delete_snapshot
        from base_function import render_table

        del_id = getattr(config, "delete_snapshot", None)
        detail_id = getattr(config, "snapshot", None)

        if del_id:
            deleted, gc_removed = delete_snapshot(del_id)
            if deleted:
                cprint(
                    "快照 %s 已删除, 清理孤儿共享文件 %d 个" % (del_id, gc_removed),
                    "yellow",
                )
            else:
                cprint("错误: 快照 '%s' 不存在" % del_id, "red")
                sys.exit(2)
            return

        # 两个快照间 diff: --mode snapshot --diff <id1> <id2>
        diff_ids = getattr(config, "diff_snapshots", None)
        if diff_ids:
            from snapshot import diff_snapshots
            sid_a, sid_b = diff_ids[0], diff_ids[1]
            entries = diff_snapshots(sid_a, sid_b)
            if entries is None:
                cprint("错误: 快照 '%s' 或 '%s' 不存在" % (sid_a, sid_b), "red")
                sys.exit(2)
            print("快照对比: %s vs %s" % (sid_a, sid_b))
            print_line()
            diff_count = 0
            for e in entries:
                if e["status"] == "有差异":
                    diff_count += 1
                    cprint("--- %s: %s ---" % (e["path"], e["status"]), "yellow")
                    for line in e["diff"]:
                        print(line)
                    print()
                elif e["status"] != "一致":
                    print("--- %s: %s ---" % (e["path"], e["status"]))
            print_line()
            print("对比完成: %d 个文件有差异, 共比对 %d 个路径" % (diff_count, len(entries)))
            print_line()
            return

        if detail_id:
            meta = get_snapshot(detail_id)
            if meta is None:
                cprint("错误: 快照 '%s' 不存在" % detail_id, "red")
                sys.exit(2)
            print("快照详情: %s" % meta["snapshot_id"])
            print_line()
            print("创建时间:", meta["created_at"])
            print("主机:", meta["hostname"])
            print("加固项:", ",".join(str(i) for i in meta["fix_ids"]))
            print_line(False)
            rows = [
                [f["path"], "去重" if f.get("dedup") else "新备份"]
                for f in meta.get("files", [])
            ]
            print("包含文件 (共 %d 个):" % len(rows))
            print(render_table(["原始路径", "备份方式"], rows))
            print_line()
            return

        snaps = list_snapshots(tag=getattr(config, "snapshot_tag", None))
        print("快照列表 (共 %d 个%s)" % (
            len(snaps),
            ", 标签: %s" % config.snapshot_tag if getattr(config, "snapshot_tag", None) else "",
        ))
        print_line()
        if not snaps:
            print("暂无快照, 执行 --mode fix 时会自动创建。")
        else:
            rows = []
            for s in snaps:
                rows.append([
                    s["snapshot_id"],
                    s["created_at"],
                    s["hostname"],
                    ",".join(str(i) for i in s["fix_ids"]),
                    len(s["files"]),
                    ",".join(s.get("tags", [])) or "-",
                ])
            print(render_table(
                ["快照ID", "创建时间", "主机", "加固项", "文件数", "标签"], rows))
            print()
            print("查看详情: --mode snapshot --snapshot <快照ID>")
            print("还原快照: --mode restore --snapshot <快照ID|latest>")
            print("删除快照: --mode snapshot --delete <快照ID|latest>")
            print("按标签筛选: --mode snapshot --tag <标签>")
        print_line()
    elif mode == "restore":
        # 统一还愿入口: --source snapshot(默认, 快照还原) 或 backup(老滚动备份)
        dry_run = getattr(config, "dry_run", False)
        source = getattr(config, "restore_source", "snapshot")

        if source == "backup":
            # 老滚动备份还原: 走 reset 链路(Initial_dir/_initialbak + CAS 回退)
            if dry_run:
                cprint("[DRY-RUN] 只打印将还原的加固项, 不会真正修改系统配置", "yellow")
            print("执行滚动备份还原(backup 体系)")
            print_line()
            restored_count = 0
            for key in items.keys():
                if _should_skip(key):
                    continue
                if dry_run:
                    print(
                        "[DRY-RUN] 将还原编号为",
                        items[key][0].id,
                        "的加固项, 内容为",
                        items[key][0].description,
                    )
                    continue
                items[key][0].reset(backup_path=backup_path)
                restored_count += 1
            if dry_run:
                print("[DRY-RUN] 将还原 %d 个加固项" % len([k for k in items if not _should_skip(k)]))
            else:
                print("已还原 %d 个加固项(滚动备份/CAS 回退)。" % restored_count)
            print_line()
            return

        # 默认: 快照还原
        from snapshot import restore_snapshot
        snap_id = getattr(config, "snapshot", None)
        if not snap_id:
            cprint("错误: --mode restore 需要配合 --snapshot <快照ID> 或 latest; 或用 --source backup 走滚动备份还原", "red")
            sys.exit(2)
        if dry_run:
            cprint("[DRY-RUN] 只打印将还原的文件, 不真正复制", "yellow")
        restored, skipped, meta = restore_snapshot(snap_id, dry_run=dry_run)
        if meta is None:
            cprint("错误: 快照 '%s' 不存在, 用 --mode snapshot 查看可用快照" % snap_id, "red")
            sys.exit(2)
        print("还原快照 %s (创建于 %s)" % (meta["snapshot_id"], meta["created_at"]))
        # 环境指纹对比: 快照创建时的环境与当前环境是否一致,
        # 不一致时警告(还原的配置可能不适用于已变化的系统)
        try:
            import env_check
            snap_fp = meta.get("env_fingerprint", "")
            if snap_fp:
                current_fp = env_check.env_fingerprint(env_check.collect_env())
                if current_fp != snap_fp:
                    cprint(
                        "警告: 当前环境指纹(%s)与快照创建时(%s)不一致, "
                        "系统环境已变化, 还原的配置可能不适用" % (current_fp, snap_fp),
                        "yellow",
                    )
        except Exception:
            pass  # 环境对比失败不影响还原主流程
        print_line()
        if dry_run:
            print("[DRY-RUN] 将还原 %d 个文件, 跳过 %d 个" % (restored, skipped))
        else:
            print("已还原 %d 个文件, 跳过 %d 个" % (restored, skipped))
        print_line()
    elif mode == "set-password":
        # 设置/重置 Web 面板登录密码(0.1.1-12 功能拓展, 忘记密码的救命通道)。
        # 用法: --mode set-password --opt admin  (交互输入新密码, 不回显)
        #       --mode set-password --opt admin:NewPass123  (直接指定, 脚本用)
        # 只能本机 root 执行(等效物理访问权限), 修改立即生效(用户文件即写即读)。
        target = (getattr(config, "opt", None) or ["admin"])[0]
        if ":" in target:
            username, password = target.split(":", 1)
        else:
            username = target
            import getpass
            password = getpass.getpass("为 %s 设置新密码(至少 8 位): " % username)
            password2 = getpass.getpass("再次输入确认: ")
            if password != password2:
                cprint("两次输入不一致", "red")
                sys.exit(2)
        try:
            import auth
            ok, msg = auth.set_password(username, password)
            if ok:
                cprint("✓ %s" % msg, "green")
                cprint("登录方式: 浏览器打开面板 -> 用户名 %s -> 输入刚设置的密码" % username, "blue")
            else:
                cprint("✗ %s" % msg, "red")
                sys.exit(1)
        except ImportError:
            cprint("错误: auth 模块不可用(需安装 security-baseline-site 包)", "red")
            sys.exit(2)
        return
    elif mode == "show":
        print("展示加固相关设置和内容")
        print_config(config)
        # 修复: 原代码引用 __main__ 局部变量 fixed_items, 函数被 import
        # 调用时会 NameError; 应使用形参 items。
        print_desc(items)
    else:
        # 不再用 else 兑底 show: 非法 mode 直接报错退出,
        # 避免拼错 mode(如 recvoery)被静默当作 show 执行。
        cprint(
            "错误: 未知运行模式 '%s', 可选: fix/check/recovery/backup/reset/snapshot/restore/restore-fix/templates/template-save/daemon-log/daemon-status/list/diff/item-templates/item-validate/item-run/item-install/item-uninstall/item-modify/item-list/preview/audit/deps/baseline-report/env-check/web/groups/schedule/fix-state/verify-rollback/export-items/import-items/fix-history-diff/mark-baseline/policy/show"
            % mode,
            "red",
        )
        sys.exit(2)
    # 只显示加固项内容


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="系统加固检测工具,请输入需要执行的操作和操作内容"
    )
    parser.add_argument(
        "--mode",
        dest="mode",
        type=str,
        choices=["fix", "check", "recovery", "backup", "reset", "snapshot", "restore", "restore-fix", "templates", "template-save", "daemon-log", "daemon-status", "list", "diff", "item-templates", "item-validate", "item-run", "item-install", "item-uninstall", "item-modify", "item-list", "preview", "audit", "deps", "baseline-report", "env-check", "web", "groups", "schedule", "fix-state", "verify-rollback", "export-items", "import-items", "fix-history-diff", "mark-baseline", "policy", "set-password", "show"],
        help="设定工具运行模式: 执行系统加固(fix),加固状态检测(check),修复(recovery),加固文件备份(backup),还原操作文件(reset),快照列表(snapshot),快照还原(restore),模板列表(templates),守护日志(daemon-log),加固项列表(list),展示设置和内容(show)",
        default="check",
    )
    parser.add_argument(
        "--opt",
        dest="fixed_things",
        nargs="+",
        type=int,
        help="加固或者修复的数据项",
        default=[],
    )
    parser.add_argument(
        "--force",
        dest="force_backup",
        action="store_true",
        help="强制备份设置项",
        default=False,
    )
    parser.add_argument(
        "--backup_path",
        dest="backup_path",
        type=str,
        help="用于设置备份的路径",
        default="/etc/._initialbak/",
    )
    parser.add_argument(
        "--version",
        "-V",
        dest="need_version",
        action="store_true",
        help="版本号查询",
        default=False,
    )
    parser.add_argument(
        "--daemon",
        "-D",
        dest="daemon",
        action="store_true",
        help="守护进程模式",
        default=False,
    )
    parser.add_argument(
        "--interval",
        dest="interval",
        type=int,
        help="守护进程检测加固时间间隔",
        default=3600,
    )
    parser.add_argument(
        "--once",
        dest="daemon_once",
        action="store_true",
        help="守护模式只执行单轮巡检即退出, 便于 cron/脚本集成与手动触发",
        default=False,
    )
    parser.add_argument(
        "--clear",
        dest="clear_log",
        action="store_true",
        help="清空 daemon 修改日志, 配合 --mode daemon-log 使用",
        default=False,
    )
    parser.add_argument(
        "--yes",
        dest="assume_yes",
        action="store_true",
        help="跳过风险确认(本次加固含风险项时自动确认, 与 --allow-dangerous 等效)",
        default=False,
    )
    parser.add_argument(
        "--allow-dangerous",
        dest="allow_dangerous",
        action="store_true",
        help="允许执行高危加固项(如22禁root SSH/23改SSH端口), 默认拒绝以保护管理通道",
        default=False,
    )
    parser.add_argument(
        "--dry-run",
        dest="dry_run",
        action="store_true",
        help="演练模式: fix/recovery/reset/restore 模式下只打印将执行的动作, 不真正修改系统",
        default=False,
    )
    parser.add_argument(
        "--snapshot",
        dest="snapshot",
        type=str,
        help="快照 ID: 配合 --mode restore 还原; 配合 --mode snapshot 查看详情; latest 表示最近一次",
        default=None,
    )
    parser.add_argument(
        "--delete",
        dest="delete_snapshot",
        type=str,
        metavar="SNAPSHOT_ID",
        help="删除指定快照并清理孤儿共享文件, 配合 --mode snapshot 使用; latest 表示最近一次",
        default=None,
    )
    parser.add_argument(
        "--tag",
        dest="snapshot_tag",
        type=str,
        help="按标签筛选快照, 配合 --mode snapshot 使用",
        default=None,
    )
    parser.add_argument(
        "--diff",
        dest="diff_snapshots",
        nargs=2,
        metavar=("ID_A", "ID_B"),
        help="对比两个快照间同一文件的内容差异, 配合 --mode snapshot 使用",
        default=None,
    )
    parser.add_argument(
        "--source",
        dest="restore_source",
        type=str,
        choices=["snapshot", "backup"],
        help="还原来源: snapshot(默认,快照) 或 backup(老滚动备份), 配合 --mode restore 使用",
        default="snapshot",
    )
    parser.add_argument(
        "--atomic",
        dest="atomic",
        action="store_true",
        help="事务模式: fix 时任一加固项失败, 自动用本轮快照回滚所有已执行项",
        default=False,
    )
    parser.add_argument(
        "--item-timeout",
        dest="item_timeout",
        type=int,
        metavar="SECONDS",
        help="单个加固项执行超时秒数, 超时中断防止卡死; 0 表示不限制(默认)",
        default=0,
    )
    parser.add_argument(
        "--parallel",
        dest="parallel",
        action="store_true",
        help="并行执行加固: 依赖分组调度, 层内并行层间串行, 危险项强制串行放最后",
        default=False,
    )
    parser.add_argument(
        "--no-parallel",
        dest="no_parallel",
        action="store_true",
        help="禁用并行执行(即使超过自动并行阈值也强制串行)",
        default=False,
    )
    parser.add_argument(
        "--parallel-threshold",
        dest="parallel_auto_threshold",
        type=int,
        metavar="N",
        help="自动并行阈值: 超过 N 项时自动启用并行, 默认 4",
        default=4,
    )
    parser.add_argument(
        "--parallel-workers",
        dest="parallel_workers",
        type=int,
        metavar="N",
        help="并行执行的线程数, 默认 4",
        default=4,
    )
    parser.add_argument(
        "--no-web",
        dest="daemon_web",
        action="store_false",
        help="daemon 模式禁用自动开启 Web 监控面板(默认开启)",
        default=None,
    )
    parser.add_argument(
        "--no-post-check",
        dest="post_check",
        action="store_false",
        help="禁用加固后 post-check 验证(默认启用, 验证配置真的改对了)",
        default=True,
    )
    parser.add_argument(
        "--no-impact",
        dest="impact_assessment",
        action="store_false",
        help="禁用加固前影响评估(默认启用, 分析加固会影响什么服务/进程)",
        default=True,
    )
    parser.add_argument(
        "--baseline",
        dest="baseline",
        type=str,
        help="基线快照 ID, 配合 --mode fix-history-diff 使用; 缺省用该快照前一个",
        default=None,
    )
    parser.add_argument(
        "--src-dir",
        dest="src_dir",
        type=str,
        metavar="DIR",
        help="模板目录, 配合 --mode import-items 使用(语义明确, 推荐)",
        default=None,
    )
    parser.add_argument(
        "--unmark",
        dest="unmark",
        action="store_true",
        help="移除快照的 baseline 标签(恢复参与轮转), 配合 --mode mark-baseline 使用",
        default=False,
    )
    parser.add_argument(
        "--save-state",
        dest="save_state",
        action="store_true",
        help="check 后保存状态到 /var/log/security-baseline/check_state.json, 供外部查询",
        default=False,
    )
    parser.add_argument(
        "--lean",
        dest="lean",
        action="store_true",
        help="精简模式: 只加载最初的 22 个内置加固项, 跳过扩展项与声明式模板",
        default=False,
    )
    parser.add_argument(
        "--pre-hook",
        dest="pre_fix_hook",
        type=str,
        metavar="SCRIPT",
        help="加固前执行自定义钩子脚本(argv[1]=pre_fix, argv[2]=目标项ID列表)",
        default=None,
    )
    parser.add_argument(
        "--post-hook",
        dest="post_fix_hook",
        type=str,
        metavar="SCRIPT",
        help="加固完成后执行自定义钩子脚本(argv[1]=post_fix, argv[2]=成功项ID列表)",
        default=None,
    )
    parser.add_argument(
        "--group",
        dest="group",
        type=str,
        help="按加固分组执行, 默认 default(现有全部内置加固项); 用 --mode groups 查看可用分组",
        default="default",
    )
    parser.add_argument(
        "--check-deps",
        dest="check_deps",
        action="store_true",
        help="fix 前校验加固项依赖顺序, 校验失败拒绝执行",
        default=False,
    )
    parser.add_argument(
        "--verify-backup",
        dest="verify_backup",
        action="store_true",
        help="fix 前验证已有备份完整性, 列出无备份/备份不可读的项",
        default=False,
    )
    parser.add_argument(
        "--file",
        dest="ext_file",
        type=str,
        metavar="PATH",
        help="扩展文件路径(.json/.sh/.py), 配合 item-install/item-modify 使用",
        default=None,
    )
    parser.add_argument(
        "--name",
        "--ext-name",
        dest="ext_name",
        type=str,
        help="扩展名(item-uninstall/item-modify)或策略键名(policy set), --ext-name 为别名",
        default=None,
    )
    parser.add_argument(
        "--lang",
        dest="lang",
        type=str,
        choices=["zh_CN", "en_US"],
        help="界面语言: zh_CN 中文(默认) 或 en_US 英文; 系统不支持中文时自动英文",
        default=None,
    )
    parser.add_argument(
        "--interactive",
        "-i",
        dest="interactive",
        action="store_true",
        help="交互式勾选模式: TTY 终端勾选加固项与模式, 无需记忆命令参数",
        default=False,
    )
    parser.add_argument(
        "--web-stop",
        dest="web_action",
        action="store_const",
        const="stop",
        help="停止 Web 监控面板, 配合 --mode web 使用",
        default=None,
    )
    parser.add_argument(
        "--web-status",
        dest="web_action",
        action="store_const",
        const="status",
        help="查看 Web 监控面板运行状态, 配合 --mode web 使用",
    )
    parser.add_argument(
        "--authorize",
        dest="web_action",
        action="store_const",
        const="authorize",
        help="生成浏览器一次性授权链接(免密登录, 0.1.1-12 功能拓展): "
             "打印含一次性授权码的 URL(5 分钟有效, 用过即焚), 浏览器打开即登录,"
             "签发 30 天长期 token(滑动续期), 后续免登录; 配合 --mode web 使用",
    )
    parser.add_argument(
        "--authorize-code",
        dest="web_action",
        action="store_const",
        const="authorize_code",
        help="只输出一次性授权码(不带链接, 0.1.1-12 功能拓展): "
             "供登录页\"授权登录\"区粘贴使用——在登录页复制本命令到 root 终端执行,"
             "把输出的授权码粘贴回登录页输入框点\"授权登录\"即可, 无需手动拼链接",
    )
    parser.add_argument(
        "--web-duration",
        dest="web_duration",
        type=str,
        choices=["always", "30min", "60min"],
        help="Web 监控面板开启时长: always 一直开(默认) / 30min 30分钟 / 60min 60分钟",
        default="always",
    )
    parser.add_argument(
        "--web-port",
        dest="web_port",
        type=int,
        help="Web 监控面板监听端口, 默认 8080",
        default=8080,
    )
    parser.add_argument(
        "--snapshot-max",
        dest="snapshot_max",
        type=int,
        help="快照轮转保留数量, 超过后删除最旧快照; 默认 10",
        default=10,
    )
    parser.add_argument(
        "--snapshot-max-age",
        dest="snapshot_max_age",
        type=int,
        metavar="DAYS",
        help="快照保留天数, 超过后按时间清理(与数量轮转叠加); 缺省不按时间清理",
        default=None,
    )
    parser.add_argument(
        "--sandbox",
        dest="sandbox",
        type=str,
        metavar="DIR",
        help="模拟加固模式: 把加固项文件复制到 DIR, 修改只发生在副本上, 执行后打印与真实配置的 diff",
        default=None,
    )
    parser.add_argument(
        "--schedule-add",
        dest="schedule_action",
        action="store_const",
        const="add",
        help="创建定时任务, 配合 --mode schedule 使用",
        default=None,
    )
    parser.add_argument(
        "--schedule-cancel",
        dest="schedule_action",
        action="store_const",
        const="cancel",
        help="取消定时任务, 配合 --job-id 使用",
    )
    parser.add_argument(
        "--schedule-remove",
        dest="schedule_action",
        action="store_const",
        const="remove",
        help="删除定时任务, 配合 --job-id 使用",
    )
    parser.add_argument(
        "--schedule-run",
        dest="schedule_action",
        action="store_const",
        const="run",
        help="立即执行所有到期定时任务",
    )
    parser.add_argument(
        "--schedule-history",
        dest="schedule_action",
        action="store_const",
        const="history",
        help="查看定时任务执行历史",
    )
    parser.add_argument(
        "--schedule-type",
        dest="schedule_type",
        type=str,
        choices=["cancel", "restore"],
        help="定时任务动作类型: cancel(取消加固) 或 restore(恢复加固)",
        default=None,
    )
    parser.add_argument(
        "--policy-action",
        dest="policy_action",
        type=str,
        choices=["list", "set", "reset"],
        help="策略配置操作: list(查看)/set(设置)/reset(重置), 配合 --mode policy 使用",
        default=None,
    )
    parser.add_argument(
        "--at",
        dest="schedule_at",
        type=str,
        help="定时任务执行时间: +3600/+1h/+30m 相对偏移 或 '2026-12-03 15:00:00' 绝对时间",
        default=None,
    )
    parser.add_argument(
        "--repeat",
        dest="repeat",
        type=int,
        help="定时任务重复间隔秒数, 0 表示一次性",
        default=0,
    )
    parser.add_argument(
        "--job-id",
        dest="job_id",
        type=str,
        help="定时任务 ID, 配合 --schedule-cancel/--schedule-remove 使用",
        default=None,
    )
    parser.add_argument(
        "--validate",
        dest="validate_paths",
        nargs="+",
        metavar="PATH",
        help="指定要校验的模板文件路径, 配合 --mode item-validate 使用; 缺省扫描 items.d",
        default=None,
    )
    parser.add_argument(
        "--template",
        dest="template",
        type=str,
        help="加固模板名, 配合 fix/check 等模式使用; 用 --mode templates 查看可用模板",
        default=None,
    )
    parser.add_argument(
        "--report",
        dest="report",
        type=str,
        choices=["html", "xlsx", "json", "csv"],
        help="基线扫描报告格式, 配合 --mode check 使用; 生成 html/xlsx/json/csv 报告",
        default=None,
    )
    parser.add_argument(
        "--output",
        dest="output",
        type=str,
        help="报告输出路径, 配合 --report 使用; 默认 security-baseline-report.<fmt>",
        default=None,
    )
    parser.add_argument(
        "--strict-exit",
        dest="strict_exit",
        type=lambda x: x.lower() != "off",
        metavar="on|off",
        help="check 模式有未通过项时是否以退出码 1 结束(默认 on); off 恢复旧行为恒 0",
        default=True,
    )
    parser.add_argument(
        "--severity",
        dest="severity",
        type=str,
        choices=["high", "medium", "low"],
        help="按危害等级过滤, 配合 --mode list/--mode check 使用",
        default=None,
    )
    parser.add_argument(
        "--save-name",
        dest="save_name",
        type=str,
        help="模板名称, 配合 --mode template-save 使用",
        default=None,
    )
    parser.add_argument(
        "--save-desc",
        dest="save_desc",
        type=str,
        help="模板描述, 配合 --mode template-save 使用",
        default="",
    )

    # 配置文件(/etc/security-baseline.conf 与 ~/.security-baseline.conf)
    # 提供 argparse 默认值, 命令行显式参数始终优先(argparse 原生语义)
    from conf_loader import apply_to_parser
    apply_to_parser(parser)

    config = parser.parse_args()

    # 语言初始化: 默认中文, 系统不支持中文自动英文, --lang 可显式切换;
    # 必须在 parse_args 之后(config.lang 才有值)
    init_language(force=getattr(config, "lang", None))
    if get_language() == "en_US":
        print("[i18n] English output enabled (system locale or --lang).")

    # 精简模式: --lean 或 SECURITY_BASELINE_LEAN=1 时只加载最初的 22 个内置加固项,
    # 跳过 164 个扩展项与声明式模板, 用于最小化加固(快速达标/低影响场景)
    import mapping
    if getattr(config, "lean", False):
        mapping.set_lean_mode(True)
        print("[精简模式] 仅加载最初 22 个内置加固项(跳过扩展项与声明式模板)")

    fixed_items = catch_items()

    # 全局异常兜底: 未捕获异常写统一日志(带堆栈)再以非零码退出,
    # 避免用户只看到 traceback 而日志文件里没有记录
    from log_setup import get_logger
    logger = get_logger()
    try:
        run(fixed_items, config)
    except SystemExit:
        raise  # 正常退出码语义, 不拦截
    except KeyboardInterrupt:
        raise
    except Exception as e:
        # 全局异常兜底: 给用户友好的错误提示(类型/简要原因/建议),
        # 完整堆栈写日志文件(不直接抛裸 traceback 给用户看)
        logger.error("未捕获异常: %s: %s", type(e).__name__, e)
        logger.debug("未捕获异常堆栈", exc_info=True)
        err_type = type(e).__name__
        err_msg = str(e)
        # 常见错误的友好建议
        hints = {
            "PermissionError": "权限不足, 请用 root 或 sudo 执行",
            "FileNotFoundError": "文件不存在, 检查路径是否正确或系统环境差异",
            "UnboundLocalError": "代码缺陷(局部变量未赋值), 请反馈给维护者",
            "JSONDecodeError": "配置文件 JSON 格式错误, 检查 policy.json/groups.json 语法",
            "ConnectionError": "网络连接失败, 检查网络/防火墙/目标地址可达性",
            "TimeoutError": "操作超时, 可能是命令卡死或系统负载过高, 可增大 --item-timeout",
            "OSError": "系统调用失败, 检查磁盘空间/文件系统只读/权限",
        }
        print_line()
        cprint("操作失败: %s" % err_type, "red")
        if err_msg:
            cprint("原因: %s" % err_msg[:200], "red")
        hint = hints.get(err_type)
        if hint:
            cprint("建议: %s" % hint, "yellow")
        cprint("详细堆栈已写入日志(/var/log/security-baseline/), 排查请加 --debug 或查看日志", "blue")
        sys.exit(1)

    # if config.mode=='fix':
