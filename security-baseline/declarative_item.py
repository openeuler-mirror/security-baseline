"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 声明式加固项类: 把 JSON 模板实例化为 BaseFix 子类,
# 与内置加固项走同一套 catch_items/run/check/backup/reset 体系。
from base_function import BaseFix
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
            print("声明式加固项 %s: %d 个操作修改了配置" % (self.template_name, changed))
        else:
            print("声明式加固项 %s: 配置已满足, 无需修改" % self.template_name)
        for err in errors:
            print("  [错误] %s" % err)
        if errors:
            raise RuntimeError(
                "声明式加固项 %s 有 %d 个操作执行失败" % (self.template_name, len(errors)))

    def check(self):
        """求值模板 checks, AND 语义。失败明细存 _check_failures 供 current_config。"""
        satisfied, failures = evaluate_checks(self.path, self._checks)
        self._check_failures = failures
        return satisfied

    def recovery(self, backup_path=None):
        """执行模板 recover 原语(若有); 否则提示走快照/备份还原。"""
        if self._recover:
            changed, errors = execute_actions(self.path, self._recover)
            if changed:
                print("声明式恢复 %s: %d 个操作执行了恢复" % (self.template_name, changed))
            for err in errors:
                print("  [错误] %s" % err)
        else:
            # 无 recover 原语: 依赖基类 reset() 走备份/CAS 还原
            print(
                "声明式恢复 %s: 模板未定义 recover, 请用 --mode restore 走快照/备份还原"
                % self.template_name
            )

    def current_config(self):
        """返回逐项检测状态摘要(✓/✗), 展示差在哪个检测上。"""
        return _cc(self.path, self._checks)

    def check_failures(self):
        """返回最近一次 check() 的未通过检测明细。"""
        return self._check_failures


def build_declarative_items(templates):
    """把校验通过的模板列表实例化为加固项字典。

    参数:
      templates  validate_all() 返回的 valid 模板列表

    返回:
      dict: {id: [DeclarativeFix 实例, 模板名]}, 与 catch_items 结构兼容
    """
    items = {}
    for tpl in templates:
        item = DeclarativeFix(tpl["data"], tpl["name"])
        items[item.id] = [item, tpl["name"]]
    return items
