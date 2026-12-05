"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 加固项监测细化配置: 集中管理各加固项的可调阈值/参数。
# 用户编辑 /etc/security-baseline/policy.json 覆盖默认值,
# 无需改代码即可调整口令长度/锁定次数/超时时间等监测口径。
#
# 使用: from policy_config import get_policy
#       min_len = get_policy("password.min_length")
import copy
import json
import os

POLICY_FILE = "/etc/security-baseline/policy.json"

# 默认策略值(等保2.0三级基线口径), 与 policy.json 合并时
# policy.json 的同名字段覆盖默认值(深合并, 只覆盖指定键)。
DEFAULT_POLICY = {
    "password": {
        "min_length": 8,          # 口令最小长度
        "max_days": 90,           # 口令最长使用期限(天)
        "min_days": 1,            # 口令最短使用期限(天)
        "warn_age": 7,            # 到期前提醒天数
        "history": 5,             # 禁止使用最近 N 次旧口令
        "min_class": 3,           # 口令复杂度类别数(大写/小写/数字/特殊)
    },
    "login_lock": {
        "deny": 5,                # 连续失败 N 次锁定
        "unlock_time": 600,       # 锁定时长(秒)
        "even_deny_root": True,   # root 是否同样受锁定约束
    },
    "session": {
        "tmout": 300,             # 交互式会话空闲超时(秒)
        "login_grace_time": 60,   # SSH 登录宽限期(秒)
        "max_auth_tries": 4,      # SSH 单连接最大认证尝试
        "umask": "027",           # 默认文件权限掩码
    },
    "audit": {
        "log_keep_months": 6,     # 审计日志保留月数
        "max_log_file": 100,      # auditd 单日志文件大小(MB)
        "num_logs": 180,          # auditd 日志保留份数
    },
    "backup": {
        "keep_days": 30,          # 配置备份保留天数
        "schedule_hour": 2,       # 每日备份执行小时
    },
    "grub": {
        "password": None,         # GRUB 引导口令(等保364), 缺省 None 时 run 生成随机口令并警告,
                                  # 生产环境必须设置自定义强口令: --mode policy --schedule-action set --ext-name grub.password --file <强口令>
    },
    "lean": {
        # 精简模式包含的加固项 ID 集合(默认最初 22 个内置项 ID 1~28 去 15~20)。
        # 用户可配置为任意 ID 列表自定义精简范围: --mode policy --policy-action set
        #   --ext-name lean.items --file "[1,2,3,4,340,341]"
        # 设为 null 回退默认(22 内置项); 设为空列表 [] 表示不启用精简过滤。
        "items": None,
    },
}

_POLICY_CACHE = None


def _deep_merge(base, override):
    """深合并两个字典: override 的同名字段覆盖 base, 嵌套字典递归。"""
    result = dict(base)
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def load_policy(refresh=False):
    """加载策略配置(默认值 + policy.json 覆盖)。

    返回合并后的完整策略字典; policy.json 不存在/解析失败
    都用默认值兜底, 不抛异常(保证加固流程可用)。
    进程内缓存, refresh=True 强制重读(供守护进程热加载)。

    深拷贝返回: 防止调用方修改返回值污染模块级 DEFAULT_POLICY/
    _POLICY_CACHE(set_policy 沿路径下钻赋值曾踩此坑, 改了默认本体)。
    """
    global _POLICY_CACHE
    if _POLICY_CACHE is not None and not refresh:
        return copy.deepcopy(_POLICY_CACHE)
    policy = copy.deepcopy(DEFAULT_POLICY)
    if os.path.exists(POLICY_FILE):
        try:
            with open(POLICY_FILE, encoding="utf-8") as f:
                user = json.load(f)
            if isinstance(user, dict):
                policy = _deep_merge(policy, user)
        except (json.JSONDecodeError, IOError, OSError):
            pass  # 解析失败用默认值
    _POLICY_CACHE = policy
    return copy.deepcopy(policy)


def get_policy(path, default=None):
    """按点路径取策略值, 如 get_policy("password.min_length")。

    路径不存在返回 default(缺省 None), 不抛异常。
    """
    policy = load_policy()
    node = policy
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


def set_policy(path, value):
    """设置策略值并持久化到 policy.json(供 Web/CLI 调整阈值)。

    返回 (success, message)。只覆盖指定路径, 其他字段保留。

    并发安全(修复读-改-写非原子丢策略):
      多进程/多线程并发 set_policy 时, load_policy -> 修改 -> 写回非原子,
      A 读旧策略 -> B 读旧策略 -> A 写回 -> B 写回覆盖 A 的修改(丢策略);
      tmp+os.replace 只保证"写"原子, 不保证"读-改-写"原子。
      用 file_lock 把整个临界区串行化(fcntl.flock 排他锁)。
    """
    from base_function import file_lock
    with file_lock(POLICY_FILE):
        policy = load_policy(refresh=True)  # 已是深拷贝, 修改不污染 DEFAULT_POLICY
        parts = path.split(".")
        node = policy
        for part in parts[:-1]:
            if part not in node or not isinstance(node[part], dict):
                node[part] = {}
            node = node[part]
        node[parts[-1]] = value
        try:
            os.makedirs(os.path.dirname(POLICY_FILE), exist_ok=True)
            tmp = POLICY_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(policy, f, ensure_ascii=False, indent=2)
            os.replace(tmp, POLICY_FILE)
            load_policy(refresh=True)  # 刷新缓存
            return True, "策略已保存: %s = %s" % (path, value)
        except (IOError, OSError) as e:
            return False, "保存失败: %s" % e


def reset_policy():
    """重置为默认策略(删除 policy.json), 返回 (success, message)。"""
    global _POLICY_CACHE
    _POLICY_CACHE = None
    if os.path.exists(POLICY_FILE):
        try:
            os.remove(POLICY_FILE)
            return True, "已重置为默认策略"
        except OSError as e:
            return False, "重置失败: %s" % e
    return True, "已是默认策略(无 policy.json)"
