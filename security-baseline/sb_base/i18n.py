"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 双语支持(i18n): 默认中文, 系统不支持中文时自动英文, 可手动切换。
#
# 语言决策优先级(从高到低):
#   1. 配置文件 /etc/security-baseline.conf 中 language = zh_CN|en_US
#   2. 环境变量 SECURITY_BASELINE_LANG = zh_CN|en_US
#   3. 系统 locale 检测(LANG/LC_ALL): 不含 zh 时自动英文
#   4. 默认 zh_CN(中文)
#
# 使用方式:
#   from i18n import _
#   print(_("执行系统加固"))  # 中文环境原样输出, 英文环境输出翻译
import locale
import os

LANG_ZH = "zh_CN"
LANG_EN = "en_US"

# 当前语言(模块级缓存, init_language 时确定)
_CURRENT_LANG = None


def _detect_system_lang():
    """检测系统 locale 是否支持中文, 返回 LANG_ZH 或 LANG_EN。"""
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        value = os.environ.get(var, "")
        if value:
            if "zh" in value.lower():
                return LANG_ZH
            return LANG_EN
    # 无环境变量时尝试 locale 模块
    try:
        loc = locale.getlocale()[0] or ""
        if "zh" in loc.lower():
            return LANG_ZH
    except (ValueError, locale.Error):
        pass
    return LANG_EN


def _load_config_lang():
    """从配置文件读取语言设置。"""
    try:
        from conf_loader import load_config
        cfg = load_config()
        lang = cfg.get("language", "")
        if lang in (LANG_ZH, LANG_EN):
            return lang
    except Exception:
        pass
    return None


def init_language(force=None):
    """初始化语言设置, 返回当前语言代码。

    参数 force: 强制指定语言(zh_CN/en_US), 用于 --lang 参数显式切换。
    """
    global _CURRENT_LANG
    if force in (LANG_ZH, LANG_EN):
        _CURRENT_LANG = force
        return _CURRENT_LANG
    # 1. 配置文件
    lang = _load_config_lang()
    if lang:
        _CURRENT_LANG = lang
        return lang
    # 2. 环境变量
    env_lang = os.environ.get("SECURITY_BASELINE_LANG", "")
    if env_lang in (LANG_ZH, LANG_EN):
        _CURRENT_LANG = env_lang
        return env_lang
    # 3. 系统 locale 检测
    _CURRENT_LANG = _detect_system_lang()
    return _CURRENT_LANG


def get_language():
    """获取当前语言代码, 未初始化时自动初始化。"""
    global _CURRENT_LANG
    if _CURRENT_LANG is None:
        init_language()
    return _CURRENT_LANG


def is_chinese():
    """当前是否中文环境。"""
    return get_language() == LANG_ZH


# 翻译表: {中文: 英文}
# 只收录程序输出的固定字符串; 动态内容(文件名/错误详情)保持原样。
_TRANSLATIONS = {
    # 模式标题
    "执行系统加固": "Execute System Hardening",
    "执行加固状态检测": "Execute Hardening Status Check",
    "执行加固需操作文件备份": "Execute Hardening Files Backup",
    "执行加固项数值修复": "Execute Hardening Items Recovery",
    "执行加固操作文件还原": "Execute Hardening Files Reset",
    "展示加固相关设置和内容": "Show Hardening Settings and Content",
    "开启系统加固守护模式": "Start Hardening Daemon Mode",
    # 状态输出
    "满足加固需求。": "Hardening requirement satisfied.",
    "满足加固要求。": "Hardening requirement satisfied.",
    "注意：该加固项检测未通过。": "WARNING: This hardening item check failed.",
    "加固项不满足，执行加固。": "Item not satisfied, applying hardening.",
    "加固完成。": "Hardening applied.",
    "检测加固项,编号": "Checking item, id",
    ",名称：": ", name: ",
    # 通用
    "已完成,加固操作文件还原。": "Done, hardening files reset.",
    "暂无快照, 执行 --mode fix 时会自动创建。": "No snapshots yet. Run --mode fix to create one.",
    "已创建快照": "Snapshot created",
}


def _(text):
    """翻译文本: 中文环境原样返回, 英文环境返回翻译(无翻译时原样返回)。

    注意: 函数名 _ 与 Python '丢弃变量' 惯例冲突——如果调用模块的
    某个函数里有 `x, _ = ...` 这样的赋值, Python 会把 _ 视为该函数
    的局部变量, 导致 _() 调用报 UnboundLocalError。
    有冲突的模块请改用 T()(功能完全相同的别名)。
    """
    if is_chinese():
        return text
    return _TRANSLATIONS.get(text, text)


def T(text):
    """_() 的别名, 用于函数内已有 _ 赋值的模块(如 main.py)。"""
    return _(text)


def register_translations(mapping):
    """注册额外翻译(供扩展/声明式项使用)。"""
    _TRANSLATIONS.update(mapping)
