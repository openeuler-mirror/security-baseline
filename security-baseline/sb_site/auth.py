"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# Web 认证与用户管理: 管理员账户登录(PBKDF2 密码哈希) +
# 会话管理(token 生成/校验/过期) + 登录守卫。
#
# 设计要点:
#   - 密码用 PBKDF2-HMAC-SHA256(100k 迭代)哈希存储, 不存明文;
#   - 会话 token 用 secrets.token_urlsafe(32) 生成, 默认 8 小时过期,
#     滑动过期(每次访问刷新), 重启后失效(内存态, 不落盘);
#   - 默认管理员 admin(首次启动强制改密), 账户存 /etc/security-baseline/users.json;
#   - 登录失败限流(同 IP 连续 5 次失败锁定 5 分钟), 防暴力破解;
#   - Web 面板必须用系统管理员账户登录才能使用, 否则无法进入。
import hashlib
import hmac
import json
import os
import secrets
import time
from config import CONFIG_DIR, LOG_DIR

USERS_FILE = os.path.join(CONFIG_DIR, "users.json")
SESSION_TTL = 8 * 3600  # 会话有效期 8 小时(滑动过期)
PBKDF2_ITERATIONS = 100000  # PBKDF2 迭代次数(防彩虹表/暴力破解)
MAX_LOGIN_FAILURES = 5  # 连续失败次数上限
LOCKOUT_SECONDS = 300  # 锁定秒数(连续失败后)

# 内存态会话存储: {token: {"username": str, "expires_at": float}}
# 不落盘(重启后失效), 避免 token 泄露风险; 生产可换 Redis 等外部存储
_SESSIONS = {}

# 登录失败限流: {ip: {"count": int, "lock_until": float}}
_LOGIN_FAILURES = {}

# ---- 浏览器授权(0.1.1-12 功能拓展, 学 openclaw 免密授权) ----
# 一次性授权码: 文件持久化(LOG_DIR/pending_auth_code.json, CLI 与 web 进程共享)。
# CLI --authorize 生成授权码落盘并打印链接, web 端 /api/auth/authorize 验证时
# 读文件+删除(用过即焚); 5 分钟过期; 一次性使用。落盘是因 CLI 与 web 是独立进程,
# 内存态无法共享(文件是唯一跨进程通道, 等效于物理访问权限的授权凭证)。
_AUTH_CODE_FILE = os.path.join(LOG_DIR, "pending_auth_code.json")
_AUTH_CODE_TTL = 300  # 授权码有效期 5 分钟

# 长期 token: {token: {"username": str, "expires_at": float}}
# 与 _SESSIONS(8h 内存态)不同: 长期 token 持久化到文件(30 天滑动过期,
# 重启后仍有效), 用于浏览器授权后"后续登录不失效"; 每次访问续期。
_LONG_TOKENS_FILE = os.path.join(CONFIG_DIR, "long_tokens.json")
_LONG_TOKEN_TTL = 30 * 86400  # 长期 token 有效期 30 天(滑动过期)
_LONG_TOKENS = {}
_LONG_TOKENS_LOADED = False


def _load_long_tokens():
    """加载长期 token 文件(首次访问时读, 软降级: 缺失/损坏返回空)。"""
    global _LONG_TOKENS, _LONG_TOKENS_LOADED
    if _LONG_TOKENS_LOADED:
        return _LONG_TOKENS
    _LONG_TOKENS_LOADED = True
    if not os.path.exists(_LONG_TOKENS_FILE):
        _LONG_TOKENS = {}
        return _LONG_TOKENS
    try:
        with open(_LONG_TOKENS_FILE, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            # 清理过期 token(惰性清理, 读时剔除)
            now = time.time()
            _LONG_TOKENS = {t: v for t, v in data.items()
                            if isinstance(v, dict) and v.get("expires_at", 0) > now}
        else:
            _LONG_TOKENS = {}
    except (json.JSONDecodeError, IOError, OSError):
        _LONG_TOKENS = {}
    return _LONG_TOKENS


def _save_long_tokens():
    """原子写长期 token 文件(失败不阻断, 权限 600)。"""
    try:
        os.makedirs(os.path.dirname(_LONG_TOKENS_FILE), exist_ok=True)
        tmp = _LONG_TOKENS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(_LONG_TOKENS, f, ensure_ascii=False, indent=2)
        os.replace(tmp, _LONG_TOKENS_FILE)
        os.chmod(_LONG_TOKENS_FILE, 0o600)
    except (IOError, OSError):
        pass  # 保存失败不影响本次 token 使用(内存态仍在)


def create_auth_code(username):
    """创建一次性浏览器授权码(CLI --authorize 用, 落盘共享给 web 进程)。

    返回 32 字节 URL 安全随机码; 5 分钟有效, 用过即焚(消费时删文件)。
    写文件原子化(临时文件+改名), 权限 600; 写失败返回 None。
    """
    code = secrets.token_urlsafe(32)
    data = {
        "code": code,
        "username": username,
        "expires_at": time.time() + _AUTH_CODE_TTL,
    }
    try:
        os.makedirs(os.path.dirname(_AUTH_CODE_FILE), exist_ok=True)
        tmp = _AUTH_CODE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, _AUTH_CODE_FILE)
        os.chmod(_AUTH_CODE_FILE, 0o600)
        return code
    except (IOError, OSError):
        return None


def consume_auth_code(code):
    """验证并消费一次性授权码(读文件+删除, 用过即焚防重放)。

    返回 username(有效)或 None(无效/过期/文件不存在)。
    无论成败都删文件(一次性, 防同一码反复尝试)。
    """
    if not code or not os.path.exists(_AUTH_CODE_FILE):
        return None
    try:
        with open(_AUTH_CODE_FILE, encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, IOError, OSError):
        data = None
    # 一次性: 无论验证结果都删除授权文件(用过即焚, 防重放)
    try:
        os.unlink(_AUTH_CODE_FILE)
    except OSError:
        pass
    if not data or data.get("code") != code:
        return None
    if data.get("expires_at", 0) < time.time():
        return None
    return data.get("username")


def create_long_token(username):
    """签发长期 token(浏览器授权后用, 30 天滑动过期, 重启不失效)。

    持久化到文件(原子写), 与内存态 _SESSIONS 并存;
    返回 token 字符串。
    """
    _load_long_tokens()
    token = secrets.token_urlsafe(32)
    _LONG_TOKENS[token] = {
        "username": username,
        "expires_at": time.time() + _LONG_TOKEN_TTL,
    }
    _save_long_tokens()
    return token


def validate_long_token(token):
    """验证长期 token(滑动过期: 每次访问续期 30 天)。

    返回 username(有效)或 None(无效/过期); 有效时自动续期并落盘。
    """
    tokens = _load_long_tokens()
    if not token or token not in tokens:
        return None
    entry = tokens[token]
    if entry["expires_at"] < time.time():
        del tokens[token]
        _save_long_tokens()
        return None
    # 滑动过期: 续期 30 天并落盘(活跃用户永不过期)
    entry["expires_at"] = time.time() + _LONG_TOKEN_TTL
    _save_long_tokens()
    return entry["username"]


def revoke_long_token(token):
    """吊销指定长期 token(登出/用户管理吊销用, 0.1.1-12 浏览器授权)。

    从持久化文件删除该 token, 立即失效; 不存在静默返回(幂等)。
    """
    tokens = _load_long_tokens()
    if token and token in tokens:
        del tokens[token]
        _save_long_tokens()


def revoke_user_long_tokens(username):
    """吊销某用户的全部长期 token(用户被删除/改密码时强制重新登录)。

    返回吊销数量。用户管理高危操作的配套(删用户后其长期 token 必须全失效)。
    """
    tokens = _load_long_tokens()
    to_revoke = [t for t, v in tokens.items()
                 if isinstance(v, dict) and v.get("username") == username]
    for t in to_revoke:
        del tokens[t]
    if to_revoke:
        _save_long_tokens()
    return len(to_revoke)


def _pbkdf2_hash(password, salt=None):
    """PBKDF2-HMAC-SHA256 哈希密码。

    返回 "salt_hex:hash_hex" 格式(盐与哈希一起存, 校验时拆分);
    salt 缺省生成 16 字节随机盐(每次哈希不同盐, 防彩虹表)。
    """
    if salt is None:
        salt = secrets.token_bytes(16)
    elif isinstance(salt, str):
        salt = bytes.fromhex(salt)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return "%s:%s" % (salt.hex(), dk.hex())


def _verify_password(password, stored):
    """校验密码与存储的 PBKDF2 哈希是否匹配(常数时间比较防时序攻击)。"""
    try:
        salt_hex, hash_hex = stored.split(":", 1)
        computed = _pbkdf2_hash(password, salt_hex).split(":", 1)[1]
        return hmac.compare_digest(computed, hash_hex)
    except (ValueError, AttributeError):
        return False


def _load_users():
    """加载用户文件, 不存在返回空 dict(首次启动需创建管理员)。"""
    if not os.path.exists(USERS_FILE):
        return {}
    try:
        with open(USERS_FILE, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, IOError, OSError):
        return {}


def _save_users(users):
    """保存用户文件(原子写, 权限 600 仅 root 可读写)。"""
    os.makedirs(os.path.dirname(USERS_FILE), exist_ok=True)
    tmp = USERS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(users, f, ensure_ascii=False, indent=2)
    os.replace(tmp, USERS_FILE)
    os.chmod(USERS_FILE, 0o600)


def user_count():
    """返回当前用户数(0 表示首次启动需创建管理员)。"""
    return len(_load_users())


def create_user(username, password, role="admin"):
    """创建用户(管理员)。

    返回 (success, message)。username 仅允许字母数字下划线连字符,
    密码至少 8 位; role 缺省 admin(系统管理员, 可登录 Web 面板)。
    """
    if not username or not username.replace("_", "").replace("-", "").isalnum():
        return False, "用户名仅允许字母/数字/下划线/连字符"
    if not password or len(password) < 8:
        return False, "密码至少 8 位"
    users = _load_users()
    if username in users:
        return False, "用户 '%s' 已存在" % username
    users[username] = {
        "password_hash": _pbkdf2_hash(password),
        "role": role,
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "must_change_password": False,
    }
    _save_users(users)
    return True, "用户 '%s' 已创建(%s)" % (username, role)


def ensure_default_admin():
    """首次启动无用户时创建默认管理员 admin(密码随机生成并打印, 强制首登改密)。

    返回 (created, username, password): created=True 表示本次创建了默认管理员。
    """
    if user_count() > 0:
        return False, None, None
    password = secrets.token_urlsafe(12)
    ok, _ = create_user("admin", password, role="admin")
    if not ok:
        return False, None, None
    # 标记强制首登改密(安全: 默认密码不能长期使用)
    users = _load_users()
    users["admin"]["must_change_password"] = True
    _save_users(users)
    return True, "admin", password


def set_password(username, password):
    """直接设置用户密码(0.1.1-12 功能拓展, CLI --mode set-password 用)。

    与 change_password 的区别: 不验旧密码(管理员以 root 权限直接重置,
    是忘记密码的救命通道——只能在本机 root 下执行, 等效于物理访问权限)。
    用户不存在时自动创建(admin 角色); 已存在则覆盖密码哈希。
    返回 (success, message)。
    """
    if not username or not isinstance(username, str):
        return False, "用户名不能为空"
    if len(username) > 64 or not all(c.isalnum() or c in "._-" for c in username):
        return False, "非法用户名(仅允许字母数字/._-, ≤64 字符)"
    if not password or len(password) < 8:
        return False, "密码至少 8 位"
    if len(password) > 128:
        return False, "密码过长(最大 128 字符)"
    users = _load_users()
    if username in users:
        users[username]["password_hash"] = _pbkdf2_hash(password)
        users[username]["must_change_password"] = False
        action = "重置"
    else:
        users[username] = {
            "password_hash": _pbkdf2_hash(password),
            "role": "admin",
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "must_change_password": False,
        }
        action = "创建"
    # _save_users 无返回值(原子写, 内部异常才抛), 用 try/except 判断成败;
    # 不能用 if _save_users():(None 恒为 falsy 会误报失败——本函数 0.1.1-12 曾踩此坑)
    try:
        _save_users(users)
    except (IOError, OSError) as e:
        return False, "保存用户文件失败: %s" % e
    return True, "用户 %s 密码已%s(立即生效, 可用新密码登录面板)" % (username, action)


def change_password(username, old_password, new_password):
    """修改密码(需验旧密码)。返回 (success, message)。"""
    if not new_password or len(new_password) < 8:
        return False, "新密码至少 8 位"
    users = _load_users()
    if username not in users:
        return False, "用户不存在"
    if not _verify_password(old_password, users[username]["password_hash"]):
        return False, "旧密码错误"
    users[username]["password_hash"] = _pbkdf2_hash(new_password)
    users[username]["must_change_password"] = False
    _save_users(users)
    return True, "密码已修改"


def delete_user(username):
    """删除用户(不能删除最后一个管理员)。返回 (success, message)。"""
    users = _load_users()
    if username not in users:
        return False, "用户不存在"
    admins = [u for u, d in users.items() if d.get("role") == "admin"]
    if users[username].get("role") == "admin" and len(admins) <= 1:
        return False, "不能删除最后一个管理员账户"
    del users[username]
    _save_users(users)
    # 同时清除该用户的所有会话
    revoke_user_sessions(username)
    return True, "用户 '%s' 已删除" % username


def list_users():
    """列出用户(不含密码哈希)。返回 [{username, role, created_at, must_change_password}]。"""
    users = _load_users()
    return [
        {
            "username": u,
            "role": d.get("role", "admin"),
            "created_at": d.get("created_at", ""),
            "must_change_password": d.get("must_change_password", False),
        }
        for u, d in sorted(users.items())
    ]


def _client_ip_key(ip):
    """登录失败限流的 IP 键。"""
    return ip or "unknown"


def _is_locked_out(ip):
    """检查 IP 是否因连续失败被锁定。"""
    rec = _LOGIN_FAILURES.get(_client_ip_key(ip))
    if not rec:
        return False
    return time.time() < rec.get("lock_until", 0)


def _record_login_failure(ip):
    """记录一次登录失败, 连续失败达上限则锁定。"""
    key = _client_ip_key(ip)
    rec = _LOGIN_FAILURES.get(key, {"count": 0, "lock_until": 0})
    rec["count"] = rec.get("count", 0) + 1
    if rec["count"] >= MAX_LOGIN_FAILURES:
        rec["lock_until"] = time.time() + LOCKOUT_SECONDS
        rec["count"] = 0  # 锁定后重置计数
    _LOGIN_FAILURES[key] = rec


def _clear_login_failure(ip):
    """登录成功后清除失败记录。"""
    _LOGIN_FAILURES.pop(_client_ip_key(ip), None)


def verify_login(username, password, client_ip=None):
    """验证登录(含失败限流)。

    返回 (success, message, must_change_password):
      success               用户名密码是否正确
      message               提示信息(锁定/密码错误/用户不存在)
      must_change_password  是否强制首登改密(默认管理员)
    """
    if _is_locked_out(client_ip):
        return False, "连续登录失败次数过多, 已锁定 %d 秒, 请稍后再试" % LOCKOUT_SECONDS, False
    users = _load_users()
    if username not in users:
        _record_login_failure(client_ip)
        return False, "用户名或密码错误", False
    if not _verify_password(password, users[username]["password_hash"]):
        _record_login_failure(client_ip)
        return False, "用户名或密码错误", False
    _clear_login_failure(client_ip)
    return True, "登录成功", users[username].get("must_change_password", False)


def create_session(username):
    """创建会话, 返回 token。"""
    _maybe_cleanup()
    token = secrets.token_urlsafe(32)
    _SESSIONS[token] = {
        "username": username,
        "expires_at": time.time() + SESSION_TTL,
    }
    return token


def validate_session(token):
    """校验会话 token 是否有效(未过期), 有效则滑动续期并返回用户名。

    滑动过期: 每次访问刷新 expires_at, 活跃用户不会过期;
    返回 None 表示无效/过期。
    """
    if not token or token not in _SESSIONS:
        return None
    sess = _SESSIONS[token]
    if time.time() > sess["expires_at"]:
        del _SESSIONS[token]
        return None
    # 滑动续期
    sess["expires_at"] = time.time() + SESSION_TTL
    return sess["username"]


def revoke_session(token):
    """注销会话(登出)。"""
    _SESSIONS.pop(token, None)


def revoke_user_sessions(username):
    """注销某用户的所有会话(改密/删除用户时调用)。"""
    to_del = [t for t, s in _SESSIONS.items() if s["username"] == username]
    for t in to_del:
        del _SESSIONS[t]


def get_session_user(token):
    """取会话对应的用户名(不校验过期, 仅取信息)。"""
    sess = _SESSIONS.get(token)
    return sess["username"] if sess else None


def cleanup_expired_sessions():
    """清理过期会话与过期登录失败记录(定期调用, 防内存泄漏)。

    修复双重泄漏:
    1. _SESSIONS 过期 token 只增不删(本函数此前无调用点, 死代码);
    2. _LOGIN_FAILURES 失败 IP 记录永久驻留(公网面板被扫描器撑大内存);
       锁定已过期且计数为 0 的记录清除(锁定中的保留, 防绕过限流)。
    """
    now = time.time()
    expired = [t for t, s in _SESSIONS.items() if now > s["expires_at"]]
    for t in expired:
        del _SESSIONS[t]
    # 清理已解锁且不再计数的失败记录(锁定中的保留)
    stale_ips = [ip for ip, rec in _LOGIN_FAILURES.items()
                 if now >= rec.get("lock_until", 0) and rec.get("count", 0) == 0]
    for ip in stale_ips:
        del _LOGIN_FAILURES[ip]
    return len(expired)


# 上次清理时间(懒触发节流: 每小时最多清一次, 不每次请求都扫)
_last_cleanup = 0.0


def _maybe_cleanup():
    """惰性触发清理(登录成功路径调用): 无独立调度线程, 每小时清一次。"""
    global _last_cleanup
    now = time.time()
    if now - _last_cleanup >= 3600:
        _last_cleanup = now
        try:
            cleanup_expired_sessions()
        except Exception:
            pass  # 清理失败不影响登录主流程
