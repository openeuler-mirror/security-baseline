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

# catch_items 结果缓存: 加固项类在进程生命周期内不会变, 重复反射
# 实例化纯属浪费; daemon 模式每轮调用 main.run() 都会走到这里。
# 返回的是同一组实例的引用, 调用方不应就地修改实例属性。
_CATCH_ITEMS_CACHE = None

# 模板目录 mtime 缓存: 用于声明式模板热重载检测
_TEMPLATE_MTIME_CACHE = None


def _templates_changed():
    """检测声明式模板目录是否有变更(新增/修改/删除模板文件)。

    返回 True 表示有变更, 应丢弃缓存重新加载。
    基于目录 mtime + 文件列表快速判断, 不读取文件内容。
    """
    global _TEMPLATE_MTIME_CACHE
    try:
        from item_template import TEMPLATE_DIRS
    except ImportError:
        return False
    current = {}
    for d in TEMPLATE_DIRS:
        if not os.path.isdir(d):
            continue
        try:
            current[d] = (os.path.getmtime(d), len(os.listdir(d)))
        except (OSError, IOError):
            continue
    if _TEMPLATE_MTIME_CACHE is None:
        _TEMPLATE_MTIME_CACHE = current
        return False
    if current != _TEMPLATE_MTIME_CACHE:
        _TEMPLATE_MTIME_CACHE = current
        return True
    return False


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
    return build_declarative_items(valid)


def catch_items(refresh=False):
    """收集两个模块中全部 BaseFix 子类, 实例化并按 id 排序返回。

    原实现用 eval(item)() 实例化: 模块中任何顶层名字都会被当成
    类调用一次, 既脆弱(名字冲突/非类对象直接炸)也不安全。
    改为显式按 "BaseFix 子类且定义在本模块" 过滤后实例化。
    声明式加固项(模板驱动)在内置项之后合入, 按 id 统一排序。

    参数 refresh: True 时丢弃缓存重新收集, 默认走进程内缓存。
    声明式模板热重载: 模板目录有变更时自动丢弃缓存重新加载,
    daemon 模式下新增/修改模板无需重启即可生效。
    """
    global _CATCH_ITEMS_CACHE
    # 热重载: 声明式模板目录变更时自动刷新缓存
    if _CATCH_ITEMS_CACHE is not None and _templates_changed():
        _CATCH_ITEMS_CACHE = None
        print("[声明式模板热重载] 检测到模板变更, 已重新加载加固项")
    if _CATCH_ITEMS_CACHE is not None and not refresh:
        return _CATCH_ITEMS_CACHE

    fix_items = {}
    for module in (account_fixed, service_fixed):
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

    # 合入声明式加固项(模板驱动), 与内置项统一按 id 排序
    fix_items.update(_catch_declarative_items())
    fix_items = dict(sorted(fix_items.items(), key=lambda x: x[0]))
    _CATCH_ITEMS_CACHE = fix_items
    return fix_items
