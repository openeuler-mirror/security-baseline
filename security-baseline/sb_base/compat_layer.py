"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 第三方库软依赖兼容层(0.1.1-10 起引入)。
#
# 设计原则(零依赖底线不破):
#   security-baseline 是服务器加固工具, 常跑在离线/气网环境, 不能硬依赖
#   第三方库。本模块对每个库做 try-import: 装了就用(增强效果/可用性),
#   没装就降级到标准库实现(功能完整但体验略简)。
#
# 每个 HAS_* 标志 + 惰性获取函数: 调用方先判 HAS_X 再决定走增强还是降级路径,
# 不要在未判 HAS_X 时直接用库(会 NameError)。
#
# 对应 RPM 打包: 这些库在 spec 里用 Recommends(弱依赖)而非 Requires,
# 离线最小化安装(仅 base)不需要它们, 装全功能时 yum 会自动带上。

# ---- psutil: 系统信息采集(CPU/内存/磁盘/进程), 替代脆弱的 /proc 手工解析 ----
try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    psutil = None
    HAS_PSUTIL = False


def get_psutil():
    """返回 psutil 模块(未装返回 None; 调用方先判 HAS_PSUTIL)。"""
    return psutil if HAS_PSUTIL else None


# ---- requests: HTTP 请求(告警 webhook), 替代 subprocess 调 curl ----
try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    requests = None
    HAS_REQUESTS = False


def get_requests():
    """返回 requests 模块(未装返回 None; 调用方先判 HAS_REQUESTS)。"""
    return requests if HAS_REQUESTS else None


# ---- PyYAML: YAML 配置文件解析(告警/策略), 向后兼容 JSON ----
try:
    import yaml
    HAS_YAML = True
except ImportError:
    yaml = None
    HAS_YAML = False


def get_yaml():
    """返回 yaml 模块(未装返回 None; 调用方先判 HAS_YAML)。"""
    return yaml if HAS_YAML else None


# ---- rich: 终端美化(表格/进度/彩色), 降级到自实现 cli_style ----
try:
    import rich  # noqa: F401  (仅探测可用性, 具体类在调用方惰性导入)
    HAS_RICH = True
except ImportError:
    rich = None
    HAS_RICH = False


def has_rich():
    """rich 是否可用(调用方据此选 rich 渲染还是自实现 cli_style)。"""
    return HAS_RICH


def available_libs():
    """返回当前可用的增强库清单(供诊断/环境检查展示)。"""
    return {
        "psutil": HAS_PSUTIL,
        "requests": HAS_REQUESTS,
        "yaml": HAS_YAML,
        "rich": HAS_RICH,
    }
