"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 声明式加固项类: 把 JSON 模板实例化为 BaseFix 子类,
# 与内置加固项走同一套 catch_items/run/check/backup/reset 体系。
from base_function import BaseFix, safe_print
from action_executor import execute_actions
from check_evaluator import evaluate_checks, current_config as _cc
from do_shell import run_shell
import os


class DeclarativeFix(BaseFix):
    """声明式加固项: 行为由 JSON 模板驱动, 无需编写 Python 代码。

    生命周期映射:
      run()      -> 按序执行模板 actions(操作原语)
      check()    -> 求值模板 checks(检测表达式, AND 语义)
      recovery() -> 执行模板 recover(若有); 否则回退快照/备份还原
      current_config() -> 逐项检测状态摘要(✓/✗)
    """

    def __init__(self, template_data, template_name=""):
        super().__init__()
        data = template_data
        self.id = data["id"]
        self.path = data["path"]
        self.description = data["description"]
        self.severity = data.get("severity", "medium")
        self.suggestion = data.get("suggestion", "")
        self.template_name = template_name or data.get("name", "")
        self._actions = data.get("actions", [])
        self._checks = data.get("checks", [])
        self._recover = data.get("recover", [])
        self._depends = data.get("depends", [])  # 依赖的加固项 ID 列表
        self._check_failures = []

    def run(self):
        """执行模板 actions, 打印修改统计。"""
        changed, errors = execute_actions(self.path, self._actions)
        if changed:
            safe_print("声明式加固项 %s: %d 个操作修改了配置" % (self.template_name, changed))
        else:
            safe_print("声明式加固项 %s: 配置已满足, 无需修改" % self.template_name)
        for err in errors:
            safe_print("  [错误] %s" % err)
        if errors:
            raise RuntimeError(
                "声明式加固项 %s 有 %d 个操作执行失败" % (self.template_name, len(errors)))

    def check(self):
        """求值模板 checks, AND 语义。失败明细存 _check_failures 供 current_config。"""
        satisfied, failures = evaluate_checks(self.path, self._checks)
        self._check_failures = failures
        return satisfied

    def recovery(self, backup_path=None):
        """执行模板 recover 原语(若有); 否则回退基类 reset_file 从备份还原。

        与内置项行为一致(修复功能缺口): 模板未定义 recover 时,
        不应只打印提示不还原(声明式项 fix 后无法通过 recovery() 还原,
        与内置项 recovery() 默认 reset_file 还原行为不一致)。
        """
        if self._recover:
            changed, errors = execute_actions(self.path, self._recover)
            if changed:
                safe_print("声明式恢复 %s: %d 个操作执行了恢复" % (self.template_name, changed))
            for err in errors:
                safe_print("  [错误] %s" % err)
        else:
            # 无 recover 原语: 回退基类 reset_file 从 backup/CAS 还原
            # (与内置项 recovery() 默认行为一致, 而非只打印提示)
            from base_function import reset_file, Initial_dir
            bp = backup_path or Initial_dir
            if reset_file(bp, self.path):
                safe_print("声明式恢复 %s: 已从备份还原 %s" % (self.template_name, self.path))
            else:
                safe_print(
                    "声明式恢复 %s: 无 recover 原语且无可用备份, "
                    "请用 --mode restore 走快照还原"
                    % self.template_name
                )

    def current_config(self):
        """返回逐项检测状态摘要(✓/✗), 展示差在哪个检测上。"""
        return _cc(self.path, self._checks)

    def check_failures(self):
        """返回最近一次 check() 的未通过检测明细。"""
        return self._check_failures

    def change_plan(self):
        """从操作原语自动生成修改计划(网页展示'会修改哪些配置')。

        把每个 action 原语翻译成人类可读的修改计划:
        修改哪个文件、做什么动作、具体内容是什么。
        """
        plans = []
        for action in self._actions:
            t = action.get("type")
            if t == "set_line":
                plans.append({
                    "file": self.path,
                    "action": "set_line",
                    "detail": "把匹配 '%s' 的行设为 '%s'(无匹配则追加)" % (
                        action.get("pattern"), action.get("line")),
                })
            elif t == "remove_lines":
                plans.append({
                    "file": self.path,
                    "action": "remove_lines",
                    "detail": "删除匹配 %s 的行" % (action.get("patterns"),),
                })
            elif t == "append_line":
                plans.append({
                    "file": self.path,
                    "action": "append_line",
                    "detail": "追加行 '%s'" % (action.get("line"),),
                })
            elif t == "remove_keyword_lines":
                plans.append({
                    "file": self.path,
                    "action": "remove_keyword_lines",
                    "detail": "删除包含关键字 '%s' 的行" % (action.get("keyword"),),
                })
            elif t == "shell":
                plans.append({
                    "file": self.path,
                    "action": "shell",
                    "detail": "执行命令: %s" % (action.get("command"),),
                })
            elif t == "chmod":
                plans.append({
                    "file": self.path,
                    "action": "chmod",
                    "detail": "权限设为 %s" % (action.get("mode"),),
                })
            elif t == "chown":
                plans.append({
                    "file": self.path,
                    "action": "chown",
                    "detail": "属主设为 %s" % (action.get("owner"),),
                })
            elif t == "comment_out":
                plans.append({
                    "file": self.path,
                    "action": "comment_out",
                    "detail": "注释掉匹配 '%s' 的行" % (action.get("pattern"),),
                })
            elif t == "replace_line":
                plans.append({
                    "file": self.path,
                    "action": "replace_line",
                    "detail": "把包含 '%s' 的行替换为 '%s'" % (
                        action.get("keyword"), action.get("line")),
                })
            else:
                plans.append({
                    "file": self.path,
                    "action": t or "unknown",
                    "detail": "未知操作: %s" % (action,),
                })
        return plans


def build_declarative_items(templates, on_conflict=None):
    """把校验通过的模板列表实例化为加固项字典。

    参数:
      templates    validate_all() 返回的 valid 模板列表
      on_conflict  可选回调(id, 已有模板名, 新模板名), 重复 id 时调用

    返回:
      dict: {id: [DeclarativeFix 实例, 模板名]}, 与 catch_items 结构兼容

    id 冲突处理(修复静默覆盖缺陷): 两个模板声明相同 id 时,
    后者不再静默顶掉前者(用户误以为两项共存实际一项丢失);
    保留先加载者, 跳过冲突项并通过 on_conflict 回调上报
    (调用方可记录日志/展示警告)。
    """
    items = {}
    for tpl in templates:
        item = DeclarativeFix(tpl["data"], tpl["name"])
        if item.id in items:
            if on_conflict is not None:
                on_conflict(item.id, items[item.id][1], tpl["name"])
            continue
        items[item.id] = [item, tpl["name"]]
    return items
