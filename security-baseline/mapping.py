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


def catch_items(refresh=False):
    """收集两个模块中全部 BaseFix 子类, 实例化并按 id 排序返回。

    原实现用 eval(item)() 实例化: 模块中任何顶层名字都会被当成
    类调用一次, 既脆弱(名字冲突/非类对象直接炸)也不安全。
    改为显式按 "BaseFix 子类且定义在本模块" 过滤后实例化。

    参数 refresh: True 时丢弃缓存重新收集, 默认走进程内缓存。
    """
    global _CATCH_ITEMS_CACHE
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
    fix_items = dict(sorted(fix_items.items(), key=lambda x: x[0]))
    _CATCH_ITEMS_CACHE = fix_items
    return fix_items
