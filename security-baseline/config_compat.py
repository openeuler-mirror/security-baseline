"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 多版本配置适配: 检测并适配不同版本的配置文件路径与格式。
#
# 背景: 同一加固项在不同发行版/版本上配置文件路径或格式可能不同:
#   PAM: 老版本 /etc/pam.d/system-auth vs 新版本 /etc/pam.d/system-auth-local
#        vs 部分发行版 /etc/pam.d/common-auth
#   OpenSSH: 老版本 /etc/ssh/sshd_config vs 新版本可能拆分到
#        /etc/ssh/sshd_config.d/*.conf
#   rsyslog: 老版本 /etc/rsyslog.conf vs 新版本 /etc/rsyslog.d/*.conf
#
# 本模块提供:
#   detect_config_path  检测实际存在的配置文件路径(按优先级)
#   get_config_format   识别配置文件格式(key=value / 行配置 / 包含子配置)
#   is_version_supported 判断当前系统版本是否支持某加固项
import os
import re

# 配置文件路径候选表: 配置类型 -> 按优先级排序的候选路径列表
# 取第一个实际存在的路径; 都不存在时返回 None(调用方决定是新建还是报错)
CONFIG_PATH_CANDIDATES = {
    "pam_system_auth": [
        "/etc/pam.d/system-auth-local",
        "/etc/pam.d/system-auth",
        "/etc/pam.d/common-auth",
    ],
    "pam_password_auth": [
        "/etc/pam.d/password-auth-local",
        "/etc/pam.d/password-auth",
    ],
    "sshd_config": [
        "/etc/ssh/sshd_config",
        "/etc/ssh/sshd_config.d/00-security-baseline.conf",
    ],
    "sshd_config_d": [
        "/etc/ssh/sshd_config.d",
    ],
    "rsyslog": [
        "/etc/rsyslog.conf",
        "/etc/rsyslog.d/50-security-baseline.conf",
    ],
    "login_defs": [
        "/etc/login.defs",
    ],
    "sysctl": [
        "/etc/sysctl.conf",
        "/etc/sysctl.d/99-security-baseline.conf",
    ],
}


def detect_config_path(config_type, must_exist=True):
    """检测配置类型的实际文件路径。

    参数:
      config_type  配置类型(CONFIG_PATH_CANDIDATES 的键)
      must_exist   True 时只返回实际存在的路径(都不存在返回 None);
                   False 时都不存在则返回第一个候选(用于新建)

    返回:
      实际存在的路径, 或 None(must_exist=True 且都不存在)
    """
    candidates = CONFIG_PATH_CANDIDATES.get(config_type, [])
    for path in candidates:
        if os.path.exists(path):
            return path
    if must_exist:
        return None
    return candidates[0] if candidates else None


def get_config_format(path):
    """识别配置文件格式。

    返回:
      "key_value"    key=value 格式(如 sysctl.conf/login.defs)
      "line_config"  行配置格式(如 sshd_config, 每行一个配置项)
      "include_d"    包含子配置目录(如 sshd_config.d/*.conf)
      "unknown"      无法识别
    """
    if not os.path.exists(path):
        return "unknown"
    if os.path.isdir(path):
        return "include_d"
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except (IOError, OSError):
        return "unknown"

    key_value_count = 0
    line_config_count = 0
    for line in lines[:50]:  # 取前 50 行判断
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line and not line.startswith(" "):
            key_value_count += 1
        elif re.match(r"^\w+\s+\S+", line):
            line_config_count += 1
    if key_value_count > line_config_count:
        return "key_value"
    if line_config_count > 0:
        return "line_config"
    return "unknown"


def is_version_supported(config_type, required_format=None):
    """判断当前系统版本是否支持某加固项的配置格式。

    参数:
      config_type      配置类型
      required_format  要求的格式(可选, 如 "key_value" / "line_config")

    返回:
      (supported, actual_path, actual_format):
        supported      bool, 是否支持
        actual_path    实际配置文件路径
        actual_format  实际格式
    """
    path = detect_config_path(config_type, must_exist=True)
    if path is None:
        # 配置文件不存在: 返回第一个候选路径, 格式按候选判断
        path = detect_config_path(config_type, must_exist=False)
        if path is None:
            return False, None, "unknown"
    actual_format = get_config_format(path)
    if required_format is not None and actual_format != required_format:
        return False, path, actual_format
    return True, path, actual_format


def get_sshd_config_paths():
    """获取 OpenSSH 配置文件路径(支持多版本拆分)。

    返回 list[str]: 所有生效的 sshd 配置文件路径
    (主配置 + sshd_config.d/*.conf, 按读取顺序)。
    """
    paths = []
    main_conf = "/etc/ssh/sshd_config"
    if os.path.exists(main_conf):
        paths.append(main_conf)
    conf_d = "/etc/ssh/sshd_config.d"
    if os.path.isdir(conf_d):
        for name in sorted(os.listdir(conf_d)):
            if name.endswith(".conf"):
                paths.append(os.path.join(conf_d, name))
    return paths


def get_pam_config_paths(auth_type="system"):
    """获取 PAM 配置文件路径(支持多版本)。

    参数:
      auth_type  "system" / "password"
    返回:
      实际存在的 PAM 配置文件路径, 或 None。
    """
    config_type = "pam_%s_auth" % auth_type
    return detect_config_path(config_type, must_exist=True)
