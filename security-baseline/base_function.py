"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

import os
import shutil
import unicodedata
from do_shell import run_shell
from config import fixed_config


def _display_width(text):
    """计算字符串在终端的显示宽度(中文/全角按 2 列计)。"""
    width = 0
    for ch in str(text):
        if unicodedata.east_asian_width(ch) in ("F", "W", "A"):
            width += 2
        else:
            width += 1
    return width


def _pad_to_width(text, width):
    """把字符串右侧补空格到指定显示宽度。"""
    text = str(text)
    padding = width - _display_width(text)
    return text + " " * max(padding, 0)


def render_table(headers, rows):
    """渲染一个简单的 ASCII 表格, 正确处理中文列宽。

    替换原 prettytable.PrettyTable 的两处使用, 顺带摘除对
    prettytable 第三方包的依赖(目标机安装该包曾踩坑)。
    """
    headers = [str(h) for h in headers]
    rows = [[str(cell) for cell in row] for row in rows]
    col_count = len(headers)
    widths = [0] * col_count
    for i, h in enumerate(headers):
        widths[i] = max(widths[i], _display_width(h))
    for row in rows:
        for i in range(min(col_count, len(row))):
            widths[i] = max(widths[i], _display_width(row[i]))

    def _fmt(row):
        cells = [_pad_to_width(row[i], widths[i]) for i in range(col_count)]
        return "| " + " | ".join(cells) + " |"

    border = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
    lines = [border, _fmt(headers), border]
    for row in rows:
        lines.append(_fmt(row))
    lines.append(border)
    return "\n".join(lines)
import hashlib

config = fixed_config()
Initial_dir = config.Initial_dir


class BaseFix:
    def __init__(self):
        self.id = ""
        self.path = ""
        self.description = ""

    def run(self):
        pass

    def backup(
        self, show=True, force=False, backup_path=Initial_dir
    ):  # 对操作文件进行备份
        if self.path != "" and os.path.exists(self.path):
            backup_file(backup_path, self.path, force)
            if show:
                print("加固项", self.id, "操作文件" + self.path + "已备份。")
        else:
            if show:
                print("加固项", self.id, "无需备份(无操作文件或设置文件不存在)！")

    def reset(self, backup_path=Initial_dir):
        if self.path == "" or reset_file(Initial_dir, self.path):
            pass
        else:
            self.recovery()

    def recovery(self, backup_path=Initial_dir):
        pass

    def check(self):
        pass


def split_file_by_line(
    file, sym, condi, condi_order, out_order
):  # (`awk -F ":" '( $2 == "" ) { print $1 }' /etc/shadow`)
    # 按行检索文档,并以sym作为分割,返回第order个分割结果等于condi的所有结果
    result = []
    with open(file, "r") as f:
        lines = f.readlines()
        for l in lines:
            ls = l.split(sym)
            # print(ls)
            if ls[condi_order] == condi:
                result.append(ls[out_order])
    return result


def grep_find(para, file):  # 寻找指定的行
    command = 'grep "' + para + '" ' + file
    return run_shell(command, False)


def sed_replace(raw, new, file):  # 用new替换掉raw行
    command = 'sed -i "s#' + raw + "#" + new + '#g" ' + file
    run_shell(command, False)


def append_line(new_line, file):  # 向文件添加一行
    command = 'echo "' + new_line + '" >>' + file
    run_shell(command)


def remove_line(line, file):  # 删除文件中有特定内容中的行
    command = 'sed -i "/' + line + '/d" ' + file + " &> /dev/null"
    run_shell(command)


def cp_file(raw_path, new_path, show=True):
    command = r"\cp -p " + raw_path + " " + new_path + " &> /dev/null"
    run_shell(command, show)


def rm_file(raw_path, show=True):
    command = r"rm -f " + raw_path + " &> /dev/null"
    run_shell(command, show)


def get_file_md5(file_name):
    m = hashlib.md5()
    with open(file_name, "rb") as fp:
        while True:
            data = fp.read(4096)
            if not data:
                break
            m.update(data)
    return m.hexdigest()


def backup_file(Initial_dir, file, force=True):
    if not os.path.exists(Initial_dir):
        os.mkdir(Initial_dir)
    if not os.path.exists(
        os.path.join(Initial_dir, file.split("/")[-1] + "_initialbak")
    ) and os.path.exists(file):
        cp_file(file, os.path.join(Initial_dir, file.split("/")[-1] + "_initialbak"))
    else:
        if not os.path.exists(file):
            return
        # 强制覆盖配置滚动保存，确保可回溯
        if force == True:
            md5num = set()
            if os.path.exists(
                os.path.join(Initial_dir, file.split("/")[-1] + "_initialbak")
            ):
                md5num.add(
                    get_file_md5(
                        os.path.join(Initial_dir, file.split("/")[-1] + "_initialbak")
                    )
                )
                for i in range(10):
                    if not os.path.exists(
                        os.path.join(
                            Initial_dir, file.split("/")[-1] + "_initialbak." + str(i)
                        )
                    ):
                        if get_file_md5(file) not in md5num:
                            cp_file(
                                os.path.join(
                                    Initial_dir, file.split("/")[-1] + "_initialbak"
                                ),
                                os.path.join(
                                    Initial_dir,
                                    file.split("/")[-1] + "_initialbak." + str(i),
                                ),
                            )
                            cp_file(
                                file,
                                os.path.join(
                                    Initial_dir, file.split("/")[-1] + "_initialbak"
                                ),
                            )

                        break
                    else:
                        md5num.add(
                            get_file_md5(
                                os.path.join(
                                    Initial_dir,
                                    file.split("/")[-1] + "_initialbak." + str(i),
                                )
                            )
                        )
            else:
                cp_file(
                    file, os.path.join(Initial_dir, file.split("/")[-1] + "_initialbak")
                )


def reset_file(Initial_dir, file):
    if os.path.exists(os.path.join(Initial_dir, file.split("/")[-1] + "_initialbak")):
        cp_file(os.path.join(Initial_dir, file.split("/")[-1] + "_initialbak"), file)
        return True
    return False


def print_config(config):
    # 按"属性名"给出的固定描述
    attr_descriptions = {
        "mode": "运行模式",
        "fixed_things": "操作内容,空表示所有",
        "backup_path": "备份目录",
        "force_backup": "强制备份设置项",
        "need_version": "查询版本号",
        "daemon": "守护进程模式",
        "interval": "守护进程检测加固时间间隔",
        "allow_dangerous": "允许执行高危加固项",
        "dry_run": "演练模式,不真正修改系统",
    }
    # 按"mode 取值"给出的描述, 与 main.py 实际 mode 值对齐
    # (原字典 key 写的是 repair, 而 main.py 用 recovery, 永远命中不到)
    mode_descriptions = {
        "fix": "执行加固",
        "check": "加固检测",
        "recovery": "还原加固内容",
        "backup": "备份加固操作文件",
        "reset": "还原加固操作文件",
        "show": "展示加固相关设置和内容",
    }
    rows = []
    for c in vars(config):
        value = getattr(config, c)
        if c == "mode":
            description = mode_descriptions.get(value, "")
        elif isinstance(value, list):
            description = attr_descriptions.get(c, "操作内容,空表示所有")
        else:
            description = attr_descriptions.get(c, "")
        rows.append([c, value, description])
    print_line()
    print("设置项描述")
    print(render_table(["config", "set", "description"], rows))


def print_desc(fixed_items):
    rows = [
        [i, fixed_items[i][1], fixed_items[i][0].description]
        for i in fixed_items.keys()
    ]
    print_line()
    print("加固项描述")
    print(render_table(["id", "item", "description"], rows))
    print_line()


def print_line(sym=True):
    if sym:
        print("=====================================================================")
    else:
        print("---------------------------------------------------------------------")


def cprint(string, color):
    if color == "red":
        print("\033[31;1m" + string + "\033[0m")
    if color == "yellow":
        print("\033[33;1m" + string + "\033[0m")
    if color == "blue":
        print("\033[34;1m" + string + "\033[0m")
    if color == "green":
        print("\033[36;1m" + string + "\033[0m")


def replace_line(f, s, new_line):
    # 检查目标文件不存在,则不做处理
    if not os.path.exists(f):
        return

    # 备份
    if not os.path.exists(f + ".bak"):
        shutil.copyfile(f, f + ".bak")

    # 记录权限
    mode = os.stat(f).st_mode

    # 修改权限
    os.chmod(f, 0o755)

    # 读取文件
    fp = open(f, "r")
    lines = fp.readlines()
    fp.close()

    # 修改并写入文件
    is_find = False
    fp = open(f, "w")
    for line in lines:
        if line.find(s) == 0:
            is_find = True
            fp.write(new_line + "\n")
        else:
            fp.write(line)
    if is_find is False:
        fp.write(new_line + "\n")
    fp.close()

    # 修改回权限
    os.chmod(f, mode)


def comment_out_line(f, s, comment_str):
    # 检查目标文件不存在，则不做处理
    if not os.path.exists(f):
        return

    # 记录权限
    mode = os.stat(f).st_mode

    # 修改权限
    os.chmod(f, 0o755)

    # 读取文件
    fp = open(f, "r")
    lines = fp.readlines()
    fp.close()

    # 修改并写入文件
    fp = open(f, "w")
    for line in lines:
        if line.find(s) == 0:
            fp.write(comment_str + line)
        else:
            fp.write(line)
    fp.close()

    # 修改回权限
    os.chmod(f, mode)


def check_file_permission(file_path, mode_code="644"):
    # 获取文件的权限
    file_stat = os.stat(file_path)
    # 提取权限部分
    file_permission = oct(file_stat.st_mode)[-3:]
    # 检查是否为644
    if file_permission <= mode_code:
        return True
    else:
        return False
