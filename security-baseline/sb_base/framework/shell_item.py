"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# Shell 脚本加固项类: 把 Shell 脚本包装成 BaseFix 子类,
# 与内置项/声明式项走同一套 run/check/backup/reset 体系。
from base_function import BaseFix
from shell_item_executor import (
    invoke_check,
    invoke_fix,
    invoke_recover,
    invoke_current_config,
    load_shell_item,
    ShellItemError,
)


class ShellFix(BaseFix):
    """Shell 脚本加固项: 行为由 .sh 脚本驱动, 无需编写 Python 类。

    生命周期映射:
      run()      -> 调用脚本 sb_fix()
      check()    -> 调用脚本 sb_check()(退出码 0=满足)
      recovery() -> 调用脚本 sb_recover()(可选, 缺省提示走快照还原)
      current_config() -> 调用脚本 sb_current_config()(可选)
    """

    def __init__(self, script_path):
        super().__init__()
        meta = load_shell_item(script_path)
        self.id = meta["id"]
        self.description = meta["description"]
        self.severity = meta["severity"]
        self.suggestion = meta["suggestion"]
        self.path = meta["path"]  # 脚本操作的目标文件(脚本自定义, 这里用脚本路径标识)
        self.script_path = script_path
        self.template_name = "shell:%d" % self.id

    def run(self):
        """调用 sb_fix() 执行加固。"""
        try:
            _ok, output = invoke_fix(self.script_path)
            if output:
                print(output)
        except ShellItemError as e:
            raise RuntimeError("Shell 加固项 %d 执行失败: %s" % (self.id, e))

    def check(self):
        """调用 sb_check(), 退出码 0=满足。"""
        try:
            return invoke_check(self.script_path)
        except ShellItemError:
            return False

    def recovery(self, backup_path=None):
        """调用 sb_recover()(可选); 缺省提示走快照还原。"""
        try:
            ok, output = invoke_recover(self.script_path)
            if output:
                print(output)
            if not ok:
                print("Shell 加固项 %d: 脚本未定义 sb_recover, 请用 --mode restore 走快照还原" % self.id)
        except ShellItemError as e:
            raise RuntimeError("Shell 加固项 %d 恢复失败: %s" % (self.id, e))

    def current_config(self):
        """调用 sb_current_config()(可选)返回当前配置。"""
        try:
            return invoke_current_config(self.script_path)
        except ShellItemError:
            return "(读取失败)"
