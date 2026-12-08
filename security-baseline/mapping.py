"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 功能映射模块,实现自动映射加固项和编号
from account_fixed import *
from service_fixed import *
import account_fixed
import service_fixed

# 显式导入 BaseFix, 不依赖 star-import 是否重导出
from base_function import BaseFix

# 扩展加固项模块(网络/系统/服务, ID 200+ 与内置项隔离)
try:
    import account_fixed_ext
    import network_fixed_ext
    import service_fixed_ext
    import filesystem_fixed_ext
    import kernel_fixed_ext
    import audit_fixed_ext
    import access_fixed_ext
    import service_security_ext
    import dengbao_identity_ext
    import dengbao_audit_ext
    import dengbao_integrity_ext
    import dengbao_data_ext
    _EXT_MODULES = (
        account_fixed_ext,
        network_fixed_ext,
        service_fixed_ext,
        filesystem_fixed_ext,
        kernel_fixed_ext,
        audit_fixed_ext,
        access_fixed_ext,
        service_security_ext,
        dengbao_identity_ext,
        dengbao_audit_ext,
        dengbao_integrity_ext,
        dengbao_data_ext,
    )
except ImportError as _ext_import_err:
    # 扩展模块导入失败: 打印明确警告而非静默降级, 避免
    # pyinstaller 打包漏 hidden-import 时 _EXT_MODULES=() 静默丢 80+ 项
    # 难以排查。打包环境(sys.frozen)下丢项后果更严重, 额外标注。
    import sys as _sys
    _frozen = getattr(_sys, "frozen", False)
    print("[扩展加固项警告] 扩展模块导入失败, 扩展项不可用: %s%s" % (
        _ext_import_err,
        " (pyinstaller 打包环境, 检查 spec --hidden-import)" if _frozen else ""))
    _EXT_MODULES = ()

# catch_items 结果缓存: 加固项类在进程生命周期内不会变, 重复反射
# 实例化纯属浪费; daemon 模式每轮调用 main.run() 都会走到这里。
# 返回的是同一组实例的引用, 调用方不应就地修改实例属性。
_CATCH_ITEMS_CACHE = None

# 模板目录 mtime 缓存: 用于声明式模板热重载检测
_TEMPLATE_MTIME_CACHE = None

# 热重载检测节流: 1 秒内重复调用直接复用上次检测结果,
# 避免 daemon 高频巡检 + Web 每次 _get_items 都重复
# os.path.getmtime + os.listdir 扫模板目录(I/O 浪费);
# 模板变更最多延迟 1 秒生效, 对加固场景可接受
_TEMPLATES_CHECK_THROTTLE = 1.0  # 秒
_templates_last_check = 0.0
_templates_last_result = False


def _templates_changed():
    """检测声明式模板目录是否有变更(新增/修改/删除模板文件)。

    返回 True 表示有变更, 应丢弃缓存重新加载。
    基于目录 mtime + 文件列表快速判断, 不读取文件内容。

    节流优化: 1 秒内重复调用直接复用上次结果(缓存命中不扫目录),
    避免高频路径(daemon 巡检/Web _get_items)重复 I/O。
    """
    global _TEMPLATE_MTIME_CACHE, _templates_last_check, _templates_last_result
    import time as _time
    now = _time.time()
    if now - _templates_last_check < _TEMPLATES_CHECK_THROTTLE:
        return _templates_last_result
    try:
        from item_template import TEMPLATE_DIRS
    except ImportError:
        _templates_last_check = now
        _templates_last_result = False
        return False
    current = {}
    for d in TEMPLATE_DIRS:
        if not os.path.isdir(d):
            continue
        try:
            current[d] = (os.path.getmtime(d), len(os.listdir(d)))
        except (OSError, IOError):
            continue
    changed = False
    if _TEMPLATE_MTIME_CACHE is None:
        changed = False
    elif current != _TEMPLATE_MTIME_CACHE:
        changed = True
    _TEMPLATE_MTIME_CACHE = current
    _templates_last_check = now
    _templates_last_result = changed
    return changed


def _catch_declarative_items():
    """收集声明式加固项(模板驱动), 与内置项合并。

    加载模板目录 -> schema 校验 -> 实例化 DeclarativeFix。
    模板加载/校验错误打印警告但不中断内置项可用性。

    返回:
      dict: {id: [DeclarativeFix, 模板名]}
    """
    try:
        from item_template import load_templates
        from template_schema import validate_all
        from declarative_item import build_declarative_items
    except ImportError:
        return {}
    templates, load_errors = load_templates()
    valid, schema_errors = validate_all(templates)
    for err in load_errors + schema_errors:
        print("[声明式模板警告] %s" % err)

    def _on_id_conflict(item_id, existing_tpl, new_tpl):
        print("[声明式模板警告] 模板 '%s' 的加固项 id=%d 与 '%s' 冲突, 已跳过(保留先加载者)"
              % (new_tpl, item_id, existing_tpl))

    return build_declarative_items(valid, on_conflict=_on_id_conflict)


def _catch_extension_items():
    """收集扩展加固项: items.d 下的 .sh(Shell 脚本)与 .py(Python 类)。

    加载前统一走 item_validator 校验, 不符合语法规范的一律拒绝加载
    并打印警告, 不中断其他扩展与内置项可用性。

    返回:
      dict: {id: [实例, 名称]}
    """
    result = {}
    try:
        from extension_manager import installed_extensions
        from item_validator import validate_extension
    except ImportError:
        return result
    for entry in installed_extensions():
        path = entry["path"]
        valid, errors = validate_extension(path)
        if not valid:
            for err in errors:
                print("[扩展加固项警告] %s" % err)
            continue
        try:
            if entry["type"] == ".sh":
                from shell_item import ShellFix
                item = ShellFix(path)
                result[item.id] = [item, entry["name"]]
            elif entry["type"] == ".py":
                item = _load_python_item(path)
                if item is not None:
                    result[item.id] = [item, entry["name"]]
        except Exception as e:
            print("[扩展加固项警告] %s: 实例化失败 %s: %s" % (path, type(e).__name__, e))
    return result


def _load_python_item(path):
    """加载 .py 扩展: 动态 import 并实例化第一个 BaseFix 子类。"""
    import importlib.util
    from base_function import BaseFix
    module_name = "ext_item_" + str(abs(hash(path)))
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for name in dir(module):
        cls = getattr(module, name, None)
        if (isinstance(cls, type) and issubclass(cls, BaseFix)
                and cls is not BaseFix and cls.__module__ == module.__name__):
            return cls()
    return None


# 精简模式开关: True 时 catch_items 只加载最初的 22 个内置加固项
# (account_fixed 14 + service_fixed 8), 跳过 164 个扩展项与声明式模板,
# 用于最小化加固(快速达标/低影响场景/兼容性验证)。
# 由 CLI --lean 或环境变量 SECURITY_BASELINE_LEAN=1 开启。
_LEAN_MODE = False


def set_lean_mode(enabled=True):
    """开启/关闭精简模式(丢弃缓存, 下次 catch_items 重新收集)。"""
    global _LEAN_MODE, _CATCH_ITEMS_CACHE
    _LEAN_MODE = bool(enabled)
    _CATCH_ITEMS_CACHE = None


def is_lean_mode():
    """当前是否精简模式(含环境变量 SECURITY_BASELINE_LEAN 兜底)。"""
    import os as _os
    return _LEAN_MODE or _os.environ.get("SECURITY_BASELINE_LEAN", "").strip() in ("1", "true", "yes")


def catch_items(refresh=False, lean=None):
    """收集两个模块中全部 BaseFix 子类, 实例化并按 id 排序返回。

    原实现用 eval(item)() 实例化: 模块中任何顶层名字都会被当成
    类调用一次, 既脆弱(名字冲突/非类对象直接炸)也不安全。
    改为显式按 "BaseFix 子类且定义在本模块" 过滤后实例化。
    声明式加固项(模板驱动)在内置项之后合入, 按 id 统一排序。

    参数 refresh: True 时丢弃缓存重新收集, 默认走进程内缓存。
    声明式模板热重载: 模板目录有变更时自动丢弃缓存重新加载,
    daemon 模式下新增/修改模板无需重启即可生效。

    参数 lean: True 时精简模式, 只加载最初的 22 个内置加固项
    (跳过扩展模块/声明式模板/.sh/.py 扩展), None 时取 is_lean_mode()。
    """
    if lean is None:
        lean = is_lean_mode()
    global _CATCH_ITEMS_CACHE
    # 热重载: 声明式模板目录变更时自动刷新缓存
    if _CATCH_ITEMS_CACHE is not None and _templates_changed():
        _CATCH_ITEMS_CACHE = None
        print("[声明式模板热重载] 检测到模板变更, 已重新加载加固项")
    if _CATCH_ITEMS_CACHE is not None and not refresh:
        return _CATCH_ITEMS_CACHE

    fix_items = {}
    # 内置模块(1~28)
    builtin_modules = (account_fixed, service_fixed)
    # 精简模式只加载内置项; 否则叠加扩展模块(200+)
    all_modules = builtin_modules if lean else builtin_modules + _EXT_MODULES
    for module in all_modules:
        for name in dir(module):
            cls = getattr(module, name, None)
            if not (isinstance(cls, type) and issubclass(cls, BaseFix)):
                continue
            if cls is BaseFix:  # 基类本身不算加固项
                continue
            if cls.__module__ != module.__name__:  # 只收本模块定义的类
                continue
            fix_item = cls()
            fix_items[fix_item.id] = [fix_item, name]

    # 精简模式跳过声明式模板与 .sh/.py 扩展; 否则合入
    if not lean:
        fix_items.update(_catch_declarative_items())
        fix_items.update(_catch_extension_items())

    # 精简模式自定义范围: policy.json 的 lean.items 策略(默认 None=22 内置项)
    # 用户可配置为任意 ID 列表自定义精简范围(如 [1,2,3,340,341]);
    # 精简模式下先按内置项收集, 再按 lean.items 过滤(若配置了)。
    if lean:
        try:
            from policy_config import get_policy
            lean_items = get_policy("lean.items")
            if isinstance(lean_items, list) and lean_items:
                lean_ids = set(int(i) for i in lean_items if isinstance(i, (int, str)) and str(i).lstrip('-').isdigit())
                # 自定义范围可含扩展项: 补收集扩展模块再过滤
                if any(i >= 200 for i in lean_ids):
                    ext_modules = builtin_modules + _EXT_MODULES
                    for module in ext_modules:
                        for name in dir(module):
                            cls = getattr(module, name, None)
                            if not (isinstance(cls, type) and issubclass(cls, BaseFix)):
                                continue
                            if cls is BaseFix or cls.__module__ != module.__name__:
                                continue
                            fix_item = cls()
                            fix_items[fix_item.id] = [fix_item, name]
                fix_items = {k: v for k, v in fix_items.items() if k in lean_ids}
        except Exception:
            pass  # policy 读取失败回退默认(22 内置项)
    fix_items = dict(sorted(fix_items.items(), key=lambda x: x[0]))
    _CATCH_ITEMS_CACHE = fix_items
    return fix_items
