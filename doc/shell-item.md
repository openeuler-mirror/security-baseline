# Shell 脚本加固项语法参考

> 用 Shell 脚本定义新加固项, 无需编写 Python 代码。
> 本文件是 Shell 脚本加固项的**权威语法定义**, 与 `shell_item_schema.py`
> 的校验规则保持同步; 冲突时以校验代码为准。

## 1. 放置与加载

| 位置 | 优先级 | 说明 |
|---|---|---|
| `/etc/security-baseline/items.d/*.sh` | 高 | 系统级, 推荐 |
| `~/.security-baseline/items.d/*.sh` | 低 | 用户级 |

- 一个文件定义**一个**加固项, 扩展名必须 `.sh`
- 脚本必须可执行(安装时自动 `chmod 755`)
- 加载前统一走 `item_validator` 校验, **不符合语法规范一律拒绝加载**

## 2. 元数据注释(必需)

脚本头部(前 50 行内)用 `# @key value` 格式声明元数据:

```bash
#!/bin/bash
# @id 100                    # 加固项编号(必需, 必须 >= 100, 与内置项隔离)
# @description 描述文本       # 加固项描述(必需)
# @severity high|medium|low  # 危害等级(可选, 默认 medium)
# @suggestion 建议文本        # 加固建议(可选)
```

| 字段 | 必需 | 说明 |
|---|---|---|
| `@id` | **是** | 整型, **必须 >= 100** |
| `@description` | **是** | 加固项描述 |
| `@severity` | 否 | `high`/`medium`/`low`, 默认 `medium` |
| `@suggestion` | 否 | 加固建议(报告展示) |

## 3. 必需函数

脚本必须实现以下两个函数, 缺失则校验失败拒绝加载:

### sb_check() — 检测函数

```bash
sb_check() {
    # 返回 0 表示满足加固要求, 非 0 表示不满足
    [ -f "/etc/ssh/banner" ] && grep -q "^Authorized" "/etc/ssh/banner"
}
```

### sb_fix() — 加固函数

```bash
sb_fix() {
    # 执行加固操作, 返回 0 表示成功, 非 0 表示失败
    echo "Authorized users only." > /etc/ssh/banner
    chmod 644 /etc/ssh/banner
}
```

## 4. 可选函数

### sb_recover() — 恢复函数(可选)

```bash
sb_recover() {
    # 还原到加固前状态(可选, 缺省时用快照/备份还原)
    rm -f /etc/ssh/banner
}
```

### sb_current_config() — 当前配置(可选)

```bash
sb_current_config() {
    # 输出当前配置内容(用于报告的"当前配置"列)
    [ -f "/etc/ssh/banner" ] && cat /etc/ssh/banner || echo "(未配置)"
}
```

## 5. 执行模型

- 每个函数调用都是**独立的 bash 子进程**: `bash -c 'source <script> && <function>'`
- 环境变量最小化(只传 `PATH`/`HOME`/`LANG`), 不继承全部环境
- 每个调用有 **60s 超时**, 防止脚本卡死
- 脚本应**只定义函数与变量**, 不应在顶层直接执行修改系统的命令

## 6. 危险命令黑名单

以下命令出现在脚本中**直接拒绝加载**:

| 模式 | 说明 |
|---|---|
| `rm -rf /` | 删除根目录 |
| `mkfs` | 格式化设备 |
| `dd of=/dev/...` | 写入块设备 |
| `:(){ :\|:& };:` | fork 炸弹 |
| `> /dev/sdX` | 直接覆写磁盘设备 |

## 7. 完整示例

```bash
#!/bin/bash
# @id 100
# @description SSH 登录横幅合规声明
# @severity low
# @suggestion 设置登录横幅为合规声明文本, 起到法律警示作用

BANNER_FILE="/etc/ssh/banner"
BANNER_TEXT="Authorized users only. All activities may be monitored and reported."

sb_check() {
    [ -f "$BANNER_FILE" ] && grep -q "^Authorized users only" "$BANNER_FILE"
}

sb_fix() {
    echo "$BANNER_TEXT" > "$BANNER_FILE"
    chmod 644 "$BANNER_FILE"
    echo "已设置登录横幅"
}

sb_recover() {
    rm -f "$BANNER_FILE"
    echo "已删除登录横幅"
}

sb_current_config() {
    if [ -f "$BANNER_FILE" ]; then
        cat "$BANNER_FILE"
    else
        echo "(未配置)"
    fi
}
```

## 8. 使用流程

```bash
# 1. 写脚本放到 items.d
vim /etc/security-baseline/items.d/ssh-banner.sh
chmod +x /etc/security-baseline/items.d/ssh-banner.sh

# 2. 校验语法(离线, 供 CI 集成)
security-baseline --mode item-validate --validate /etc/security-baseline/items.d/ssh-banner.sh

# 3. 单项试运行(开发调试)
security-baseline --mode item-run --validate /etc/security-baseline/items.d/ssh-banner.sh

# 4. 检测(扩展项已自动合入, id=100)
security-baseline --mode check --opt 100

# 5. 加固
security-baseline --mode fix --opt 100

# 6. 卸载
security-baseline --mode item-uninstall --name ssh-banner
```

## 9. 与声明式 JSON 模板的关系

| 维度 | Shell 脚本 | 声明式 JSON |
|---|---|---|
| 表达能力 | 任意 bash 逻辑 | 9 种操作原语 |
| 学习成本 | 需懂 bash | 零编码, 填 JSON 即可 |
| 校验严格度 | 语法+危险命令 | 完整 schema 校验 |
| 适用场景 | 复杂逻辑(循环/条件/命令组合) | 标准配置修改 |

选择建议: 配置修改类用声明式 JSON, 需要复杂逻辑时用 Shell 脚本。
