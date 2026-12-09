"""
 (c) 2024 - Copyright CTyunOS Inc

 Authors:
   wukaishun <wuksh@chinatelecom.cn>

"""

import os
import secrets
import string

# ==================== 统一路径常量(0.1.1-11 缺陷修复) ====================
# 此前 /etc/security-baseline 与 /var/log/security-baseline 在 12+ 个模块硬编码,
# 改目录需改 12 处且易漏。统一收敛到 config(底层模块, 无循环导入风险)供全项目引用。
# 环境变量可覆盖(测试/容器化部署), 缺省保持原硬编码值不改行为。
CONFIG_DIR = os.environ.get("SB_CONFIG_DIR", "/etc/security-baseline")
LOG_DIR = os.environ.get("SB_LOG_DIR", "/var/log/security-baseline")


def safe_print(*args, **kwargs):
    """管道安全的 print(P2-5): config 是底层模块(被 base_function 导入),
    不能反向导入 base_function.safe_print(循环导入), 就地定义同款防护。
    捕获 BrokenPipeError/OSError(Web/守护进程调用时 stdout 已关闭不崩溃)。
    """
    try:
        print(*args, **kwargs)
    except (BrokenPipeError, OSError):
        try:
            import sys
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except (OSError, ValueError, AttributeError):
            pass


def _gen_password(length=16):
    """生成符合常见复杂度要求的随机密码: 大小写字母+数字+特殊字符。"""
    alphabet = string.ascii_letters + string.digits + "@#%&*+-_=:"
    # 确保四类字符都至少出现一次
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in pw)
            and any(c.isupper() for c in pw)
            and any(c.isdigit() for c in pw)
            and any(c in "@#%&*+-_=:" for c in pw)
        ):
            return pw


class fixed_config():
    def __init__(self):
        self.New_Port = "Port 22222"
        self.UserName = "safe_account"
        # 安全账户密码不再硬编码明文:
        # 1) 优先读环境变量 SECURITY_BASELINE_USERPASS
        # 2) 否则进程启动时生成随机密码(仅本次运行有效, 打印一次供记录)
        # 历史硬编码 "root@userpass" 已移除, 避免源码泄漏导致全网同密码。
        env_pass = os.environ.get("SECURITY_BASELINE_USERPASS", "").strip()
        if env_pass:
            self.UserPass = env_pass
        else:
            self.UserPass = _gen_password()
            # 只在真正随机生成时提示一次, 避免每次 import 都打印
            if not getattr(fixed_config, "_pass_hint_printed", False):
                safe_print(
                    "[security-baseline] 未设置 SECURITY_BASELINE_USERPASS, "
                    "已为安全账户生成随机密码(仅本次运行有效): " + self.UserPass
                )
                fixed_config._pass_hint_printed = True
        self.Lock_users = ['listen', 'gdm', 'webservd', 'nobody', 'nobody4', 'noaccess']
        self.Initial_dir = "/etc/._initialbak/"
