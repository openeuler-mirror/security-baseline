"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 配置文件加载: /etc/security-baseline.conf 与 ~/.security-baseline.conf,
# 提供 argparse 默认值; 命令行显式参数始终优先于配置文件。
import os

CONFIG_PATHS = [
    "/etc/security-baseline.conf",
    os.path.expanduser("~/.security-baseline.conf"),
]

# 支持的配置键 -> (argparse dest, 类型转换)
_SUPPORTED_KEYS = {
    "mode": ("mode", str),
    "interval": ("interval", int),
    "backup_path": ("backup_path", str),
    "snapshot_max": ("snapshot_max", int),
    "template": ("template", str),
    "severity": ("severity", str),
    "report": ("report", str),
    "output": ("output", str),
    "sandbox": ("sandbox", str),
    "language": ("lang", str),
    "notify_script": ("notify_script", str),
    "daemon_web": ("daemon_web", lambda x: x.lower() not in ("off", "false", "0", "no")),
    "web_port": ("web_port", int),
    "web_host": ("web_host", str),
    "parallel": ("parallel", lambda x: x.lower() in ("on", "true", "1", "yes")),
    "parallel_workers": ("parallel_workers", int),
    "pre_fix_hook": ("pre_fix_hook", str),
    "post_fix_hook": ("post_fix_hook", str),
    "pre_check_hook": ("pre_check_hook", str),
    "post_check_hook": ("post_check_hook", str),
}


def _parse_value(raw, conv):
    try:
        return conv(raw)
    except (ValueError, TypeError):
        return None


def load_config():
    """加载配置文件, 返回 {dest: value} 字典。

    文件格式(INI 风格, 无 section, 每行 key=value):
      mode = check
      interval = 1800
      # 注释行与空行忽略

    后加载的文件(~/)覆盖先加载的(/etc); 非法行静默跳过。
    """
    result = {}
    for path in CONFIG_PATHS:
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
        except (IOError, OSError):
            continue
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, raw = line.partition("=")
            key = key.strip()
            raw = raw.strip()
            if key not in _SUPPORTED_KEYS:
                continue
            dest, conv = _SUPPORTED_KEYS[key]
            value = _parse_value(raw, conv)
            if value is not None:
                result[dest] = value
    return result


def apply_to_parser(parser):
    """把配置文件值设为 argparse 默认值。

    argparse 原生语义: parser.set_defaults() 设的值在命令行未显式
    指定对应参数时生效, 显式指定时被覆盖——正是配置文件应有的优先级。
    """
    config = load_config()
    if config:
        parser.set_defaults(**config)
    return config
