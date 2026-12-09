"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 基线扫描报告防篡改签名: 报告生成时计算 HMAC-SHA256 签名,
# 下载时带签名, 验证签名确保报告未被篡改(完整性校验)。
#
# 设计要点:
#   - 签名用 HMAC-SHA256(密钥 + 报告内容哈希), 防伪造;
#   - 密钥从 /etc/security-baseline/report_sign_key 读取(首次启动生成随机密钥,
#     权限 600 仅 root 可读写); 支持环境变量 SECURITY_BASELINE_REPORT_KEY 覆盖;
#   - 签名嵌入报告文件(HTML 注释 <!--SB-SIGN:hex--> 或 JSON 字段 signature);
#   - 验证时重新计算签名与报告内嵌签名比对(hmac.compare_digest 常数时间比较
#     防时序攻击); 签名不匹配说明报告被篡改;
#   - 签名内容含报告正文 + 生成时间戳 + 主机名(防重放/跨主机伪造)。
import hashlib
import hmac
import json
import os
import secrets
import time
from config import CONFIG_DIR

SIGN_KEY_FILE = os.path.join(CONFIG_DIR, "report_sign_key")
SIGN_MARKER_PREFIX = "<!--SB-SIGN:"
SIGN_MARKER_SUFFIX = "-->"


def _get_sign_key():
    """获取报告签名密钥(首次启动生成随机密钥并保存, 权限 600)。

    返回 bytes 密钥; 环境变量 SECURITY_BASELINE_REPORT_KEY 可覆盖(测试/多机部署)。
    """
    env_key = os.environ.get("SECURITY_BASELINE_REPORT_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")
    if os.path.exists(SIGN_KEY_FILE):
        try:
            with open(SIGN_KEY_FILE, encoding="utf-8") as f:
                key_hex = f.read().strip()
            return bytes.fromhex(key_hex)
        except (IOError, OSError, ValueError):
            pass  # 读取失败重新生成
    # 首次启动生成随机密钥(32 字节, hex 存储)
    key = secrets.token_bytes(32)
    try:
        os.makedirs(os.path.dirname(SIGN_KEY_FILE), exist_ok=True)
        tmp = SIGN_KEY_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(key.hex())
        os.replace(tmp, SIGN_KEY_FILE)
        os.chmod(SIGN_KEY_FILE, 0o600)
    except (IOError, OSError):
        pass  # 保存失败不影响本次使用(内存态密钥)
    return key


def _normalize_json_content(content):
    """规范化 JSON 内容为稳定的序列化格式(签名计算与验证统一用)。

    缺陷修复: 签名时用原 content 字符串(可能是紧凑格式 '{"a":1}'),
    验证时 _extract_signature 重新 json.dumps(indent=2) 序列化(变成带缩进格式),
    格式不同导致 body 不同签名不匹配; 统一用 json.dumps(indent=2, sort_keys=True)
    规范化序列化, 签名计算与验证都用同一格式, 格式无关一致。
    """
    try:
        data = json.loads(content) if isinstance(content, str) else content
        if isinstance(data, (dict, list)):
            return json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True)
    except (json.JSONDecodeError, TypeError):
        pass
    return content if isinstance(content, str) else str(content)


def _compute_signature(content, ts, hostname):
    """计算报告内容的 HMAC-SHA256 签名。

    签名内容: 报告正文(JSON 格式先规范化序列化) + 生成时间戳 + 主机名
    (防重放/跨主机伪造); 返回 hex 签名(64 字符)。
    """
    key = _get_sign_key()
    payload = "%s\n%s\n%s" % (ts, hostname, content)
    return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def sign_report(content, ts=None, hostname=None, fmt="html"):
    """给报告内容嵌入防篡改签名。

    参数:
      content  报告正文(HTML/JSON/文本)
      ts       生成时间戳(缺省当前时间)
      hostname 主机名(缺省当前主机)
      fmt      报告格式(html/json/text), 决定签名嵌入方式
    返回:
      带签名的报告内容(HTML 在 <!--SB-SIGN:ts:hostname:hex--> 注释,
      JSON 在 signature/ts/hostname 字段, 文本在末尾 # SB-SIGN: ts:hostname:hex 行)。

    签名标记同时嵌入 ts/hostname(验证时还原签名上下文, 否则
    verify_report 用当前时间重算导致签名不匹配; JSON 已存字段,
    HTML 注释之前只存签名未存 ts/hostname 导致验证失败踩此坑)。
    """
    if ts is None:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
    if hostname is None:
        try:
            import socket
            hostname = socket.gethostname()
        except Exception:
            hostname = "unknown"
    signature = _compute_signature(content, ts, hostname)
    if fmt == "json":
        # JSON 格式: 先规范化序列化(签名计算与验证统一格式),
        # 再在末尾加 signature 字段
        try:
            data = json.loads(content) if isinstance(content, str) else content
            if isinstance(data, dict):
                # 用规范化后的内容计算签名(与验证时提取 body 后规范化一致)
                normalized = _normalize_json_content(data)
                signature = _compute_signature(normalized, ts, hostname)
                data["signature"] = signature
                data["signature_ts"] = ts
                data["signature_hostname"] = hostname
                return json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True)
        except (json.JSONDecodeError, TypeError):
            pass
        # 非 JSON 对象时按文本处理
        return "%s\n# SB-SIGN: %s:%s:%s\n" % (content, ts, hostname, signature)
    if fmt == "html":
        # HTML 格式: 在 </body> 前嵌入签名注释(含 ts/hostname 供验证还原)
        marker = "%s%s:%s:%s%s" % (SIGN_MARKER_PREFIX, ts, hostname, signature, SIGN_MARKER_SUFFIX)
        if "</body>" in content:
            return content.replace("</body>", marker + "\n</body>", 1)
        return content + "\n" + marker + "\n"
    # 文本格式: 末尾加签名行(含 ts/hostname)
    return "%s\n# SB-SIGN: %s:%s:%s\n" % (content, ts, hostname, signature)


def _extract_signature(content, fmt="html"):
    """从报告内容提取内嵌签名与时间戳。

    返回 (signature, ts, hostname, body): 提取到的签名/时间戳/主机名/报告正文;
    未找到签名返回 (None, None, None, content)。
    """
    if fmt == "json":
        try:
            data = json.loads(content) if isinstance(content, str) else content
            if isinstance(data, dict) and "signature" in data:
                signature = data.pop("signature")
                ts = data.pop("signature_ts", "")
                hostname = data.pop("signature_hostname", "")
                # body 用规范化序列化(与签名时 _normalize_json_content 一致,
                # 否则重新序列化格式不同导致签名不匹配)
                body = _normalize_json_content(data)
                return signature, ts, hostname, body
        except (json.JSONDecodeError, TypeError):
            pass
    # HTML/文本: 提取 <!--SB-SIGN:ts:hostname:hex--> 或 # SB-SIGN: ts:hostname:hex 标记
    if SIGN_MARKER_PREFIX in content:
        start = content.index(SIGN_MARKER_PREFIX) + len(SIGN_MARKER_PREFIX)
        end = content.index(SIGN_MARKER_SUFFIX, start)
        payload = content[start:end].strip()
        # 解析 ts:hostname:signature(从后往前拆, hostname 可能含连字符)
        parts = payload.rsplit(":", 2)
        if len(parts) == 3:
            ts, hostname, signature = parts[0], parts[1], parts[2]
        else:
            # 兼容旧格式(仅 signature 无 ts/hostname)
            ts, hostname, signature = None, None, payload
        # 精确还原 body: sign_report 在 </body> 前插入 "marker + \n",
        # 提取时必须删除 "marker + \n"(含插入的换行)才能还原原始内容,
        # 否则 body 与签名时不一致导致验证误报"签名不匹配"
        marker_with_newline = SIGN_MARKER_PREFIX + payload + SIGN_MARKER_SUFFIX + "\n"
        if marker_with_newline in content:
            body = content.replace(marker_with_newline, "", 1)
        else:
            # 兼容无换行场景(文本格式)
            body = content.replace(SIGN_MARKER_PREFIX + payload + SIGN_MARKER_SUFFIX, "", 1)
        return signature, ts, hostname, body
    # 文本行 # SB-SIGN: ts:hostname:hex
    for line in content.splitlines():
        if line.startswith("# SB-SIGN:"):
            payload = line.split(":", 1)[1].strip()
            parts = payload.rsplit(":", 2)
            if len(parts) == 3:
                ts, hostname, signature = parts[0], parts[1], parts[2]
            else:
                ts, hostname, signature = None, None, payload
            body = content.replace(line + "\n", "", 1)
            return signature, ts, hostname, body
    return None, None, None, content


def verify_report(content, fmt="html", ts=None, hostname=None):
    """验证报告防篡改签名(完整性校验)。

    返回 (valid, message, signature):
      valid=True 签名匹配(报告未被篡改); False 签名不匹配(被篡改/伪造)或无签名。
    """
    signature, embedded_ts, embedded_hostname, body = _extract_signature(content, fmt)
    if not signature:
        return False, "报告无内嵌签名(可能是旧版报告或被篡改), 无法验证完整性", None
    # 用内嵌的时间戳/主机名验证(防重放/跨主机伪造); 缺省用传入值
    verify_ts = embedded_ts or ts or ""
    verify_hostname = embedded_hostname or hostname or ""
    if not verify_hostname:
        try:
            import socket
            verify_hostname = socket.gethostname()
        except Exception:
            verify_hostname = "unknown"
    expected = _compute_signature(body, verify_ts, verify_hostname)
    # 常数时间比较防时序攻击
    if hmac.compare_digest(expected, signature):
        return True, "签名验证通过, 报告未被篡改", signature
    return False, "签名不匹配, 报告已被篡改或伪造(内容/时间戳/主机名被修改)", signature


def get_report_info(content, fmt="html"):
    """提取报告内嵌签名信息(供展示, 不验证)。

    返回 {has_signature, signature_prefix, ts, hostname}:
    供前端显示"报告已签名防篡改"标记与签名信息。
    """
    signature, ts, hostname, _ = _extract_signature(content, fmt)
    return {
        "has_signature": bool(signature),
        "signature_prefix": signature[:16] + "..." if signature else "",
        "signature_full": signature or "",
        "ts": ts or "",
        "hostname": hostname or "",
    }


def rotate_sign_key():
    """轮换报告签名密钥(安全管理操作, 旧签名报告将无法验证)。

    返回 (success, message, new_key_prefix):
    用于密钥泄露后的应急轮换; 轮换后旧密钥签名的报告验证失败(预期行为)。
    """
    new_key = secrets.token_bytes(32)
    try:
        os.makedirs(os.path.dirname(SIGN_KEY_FILE), exist_ok=True)
        # 备份旧密钥(供审计追溯, 权限 600)
        if os.path.exists(SIGN_KEY_FILE):
            backup = SIGN_KEY_FILE + ".bak." + time.strftime("%Y%m%d%H%M%S")
            try:
                import shutil
                shutil.copy2(SIGN_KEY_FILE, backup)
                os.chmod(backup, 0o600)
            except (IOError, OSError):
                pass
        tmp = SIGN_KEY_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(new_key.hex())
        os.replace(tmp, SIGN_KEY_FILE)
        os.chmod(SIGN_KEY_FILE, 0o600)
        return True, "签名密钥已轮换(旧签名报告将无法验证)", new_key.hex()[:16] + "..."
    except (IOError, OSError) as e:
        return False, "密钥轮换失败: %s" % e, ""
