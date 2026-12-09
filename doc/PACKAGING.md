# 分包结构与按需安装(PACKAGING)

> 0.1.1-10 起，security-baseline 从单一 pyinstaller 包拆分为 4 个 RPM 子包，
> 按需安装、避免"装一堆用不到的功能"。本文说明子包划分、依赖关系、
> 源码目录映射与按需安装方法。

## 子包划分

| 子包 | 内容 | 依赖 | 源码目录 | 适用场景 |
|------|------|------|----------|----------|
| **security-baseline** | 核心 CLI + 内置 ~22 加固项 + 声明式模板/扩展加载/报告导出框架 + 核心 systemd 单元 | (无) | `security-baseline/sb_base/` | 只需基础加固/检测 |
| **security-baseline-extra** | 等保 2.0(GB/T 22239-2019, ID 340+)与扩展加固项(ID 200+)共 12 个模块 | base | `security-baseline/sb_extra/` | 需等保合规/完整加固项 |
| **security-baseline-improve** | 快照(备份/还原/CAS)、定时任务、告警通知、审计日志、系统管理、分组、报告签名 | base | `security-baseline/sb_improve/` | 需快照回滚/定时巡检/告警 |
| **security-baseline-site** | 内嵌 HTTP 服务器 + 118 REST API + 单页监控面板 + 认证/CSRF + 沙箱 | base + extra + improve | `security-baseline/sb_site/` | 需 Web 图形化管理 |

**依赖闭环**：base 是被依赖的根；extra/improve 只依赖 base；site 依赖
base+extra+improve（装 site 自动带齐全部功能，符合"site 依赖其它所有包"）。

## 按需安装

```bash
# 最小化：只要基础加固(22 内置项 + CLI)
yum install security-baseline

# 加等保/扩展加固项(完整 192 项)
yum install security-baseline security-baseline-extra

# 加快照/定时/告警(不含 Web)
yum install security-baseline security-baseline-improve

# 全功能(含 Web 面板): 装 site 自动带齐 base+extra+improve
yum install security-baseline-site
```

## 优雅降级语义

子包可独立装/卸，缺失的功能自动降级而非报错：

- **未装 extra**：`mapping.py` 对 12 个扩展模块做整体 try-import，缺失时
  `_EXT_MODULES=()`，`catch_items` 只返回内置 ~22 项，并在启动时打印一条
  扩展项不可用警告。
- **未装 improve**：`main.py` 对 snapshot/schedule/groups/audit_log/daemon_log
  等只做函数内局部 import，运行到对应模式才提示；基础 fix/check/backup 不受影响。
- **未装 site**：`--mode web` 提示组件缺失，CLI 其余模式正常。

## 安装布局(0.1.1-10 起)

```
/usr/bin/security-baseline            # launcher 脚本(设 sys.path 后跑 main.py)
/usr/share/security-baseline/
    sb_base/    sb_extra/    sb_improve/    sb_site/   # 4 个子包源码目录
    # sb_base 内部按功能再分 5 组(平铺 import 不变, launcher 递归加 sys.path):
    #   sb_base/core/       基础函数/配置加载/shell 执行/策略/模块映射
    #   sb_base/cli/        CLI 入口与交互(main.py 在此)
    #   sb_base/items/      内置 22 加固项实现
    #   sb_base/framework/  声明式模板/扩展项加载/检测评估/执行框架
    #   sb_base/extra/      报告/预检/并行/风险库/沙箱等辅助能力
    examples/                                          # 声明式模板示例
/etc/security-baseline/items.d/                        # 用户自定义模板目录
/usr/lib/systemd/system/
    security-baseline.service          # base: 守护巡检
    security-baseline-check.service/.timer   # base: 定时检测
    security-baseline-schedule.service/.timer # improve: 定时任务调度
```

### launcher 工作原理

`/usr/bin/security-baseline` 是薄封装 `security-baseline-launcher`：
自 0.1.1-12 起改为**递归**把 `/usr/share/security-baseline/` 下全部源码目录
（含 sb_base 再分组后的 core/cli/items/framework/extra 子目录，排除
`__pycache__`）加入 `sys.path`（缺失目录由 `os.walk` 自然跳过），再用
`runpy.run_module("main", run_name="__main__")` 触发 `sb_base/cli/main.py`
的 `__main__` 入口块。`sys.argv` 原样透传给 argparse，因此所有 CLI 参数与
拆分前完全一致。平铺 import 不变，再分组不影响任何 `import xxx` 语句。

> 注意：systemd 单元的 `ExecStart` 仍指向 `/usr/bin/security-baseline`，
> 路径未变，升级时无需改 unit。

## 从源码运行(开发/调试)

```bash
cd security-baseline/                  # 含 4 个子包目录的源码根
python3 security-baseline-launcher --mode list     # 回退用源码相对路径
# 或跑测试
python3 tests/run_tests.py             # 测试运行器已加 4 子目录到 sys.path
```

launcher 优先找 `/usr/share/security-baseline`，找不到则回退脚本所在目录
（源码树），因此源码树内可直接运行。

## 构建 RPM

```bash
# 1. 打源码 tar 包(顶层目录须为 security-baseline/, spec %prep 直接解包)
./gen.sh                               # 生成 security-baseline-0.1.1.tar.gz

# 2. 构建(会产出 4 个 RPM: base/extra/improve/site)
rpmbuild -ba security-baseline.spec \
    --define "_sourcedir $(pwd)"
# 产物在 ~/rpmbuild/RPMS/noarch/:
#   security-baseline-0.1.1-10.noarch.rpm
#   security-baseline-extra-0.1.1-10.noarch.rpm
#   security-baseline-improve-0.1.1-10.noarch.rpm
#   security-baseline-site-0.1.1-10.noarch.rpm
```

> 与旧版差异：不再需要 pyinstaller/pip，构建只做字节码编译校验
> （`python3 -m compileall`），noarch，纯标准库零第三方依赖。

## 子包文件清单维护

新增 Python 模块时，按功能归入对应子包目录即可——spec 的 `%files` 用
`sb_xxx/` 目录整体包含，无需逐个列文件。归属性判断：

- 只被 CLI/内置项用 → `sb_base`
- 是加固项模块(`*_fixed_ext`/`dengbao_*_ext`)→ `sb_extra`
- 运维增强(快照/告警/审计/调度/系统管理)→ `sb_improve`
- Web 服务器/API/前端/认证/沙箱 → `sb_site`

**铁律**：被依赖少的包**不得**模块级 import 依赖多的包
（base 不得 import extra/improve/site；extra/improve 不得 import site）。
跨包调用一律用函数内局部 import + try/except 降级。详见 `doc/LOCKING.md`
同级的依赖方向约定。

## 版本同步

`Version`/`Release` 三处保持一致：`security-baseline.spec`、`%changelog`
最新条目、`sb_base/cli/main.py` 的 `VERSION` 常量（当前 0.1.1-10）。
