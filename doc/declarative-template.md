# 声明式加固项模板语法参考

> 用 JSON 模板定义新加固项, 无需编写 Python 代码。
> 本文件是声明式模板引擎的**权威语法定义**, 与 `template_schema.py` 的
> `ACTION_TYPES`/`CHECK_TYPES` 保持同步; 冲突时以 schema 代码为准。

## 1. 模板放置与加载

| 位置 | 优先级 | 说明 |
|---|---|---|
| `/etc/security-baseline/items.d/*.json` | 高 | 系统级, 推荐 |
| `~/.security-baseline/items.d/*.json` | 低 | 用户级 |

- 一个文件定义**一个**加固项, 文件名任意(建议与 `name` 一致)
- 模板名跨文件**不可重复**, 重复时后加载的被忽略并打印警告
- 声明式项 **id 必须 >= 100**(内置项占 1~28, 避免冲突)
- 查看模板加载/校验状态: `security-baseline --mode item-templates`

## 2. 顶层字段

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `name` | string | 否 | 模板名, 缺省取文件名(去 .json) |
| `id` | int | **是** | 加固项编号, **必须 >= 100** |
| `description` | string | **是** | 加固项描述 |
| `severity` | string | **是** | 危害等级: `high` / `medium` / `low` |
| `suggestion` | string | 否 | 加固建议(报告展示) |
| `path` | string | **是** | 操作的目标文件, **绝对路径** |
| `actions` | array | **是** | 操作原语列表, fix 时按序执行 |
| `checks` | array | **是** | 检测表达式列表, **全部通过**才算已加固(AND 语义) |
| `recover` | array | 否 | 恢复操作原语列表, recovery 时执行; 缺省走快照/备份还原 |

## 3. 操作原语(actions / recover)

每个原语是一个含 `type` 字段的对象, `type` 决定该原语的行为与必填参数。
所有原语**必须幂等**: 重复执行不产生重复配置。

### 3.1 set_line — 设置配置行

有匹配行则替换, 无匹配行则追加(幂等, 已是目标值则跳过)。

```json
{"type": "set_line", "pattern": "^MAX_CONN", "line": "MAX_CONN = 100"}
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `pattern` | 是 | grep 正则, 定位目标行 |
| `line` | 是 | 目标行内容 |
| `skip_commented` | 否 | true 时跳过 `#` 开头的注释行, 只改生效行 |

### 3.2 remove_lines — 删除匹配行

删除匹配各 pattern 的行(幂等, 已删则无动作)。

```json
{"type": "remove_lines", "patterns": ["^TMOUT", "^export TMOUT"]}
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `patterns` | 是 | grep 正则, 单个字符串或字符串数组 |

### 3.3 append_line — 追加整行

追加一行(内部走幂等 append_line, 已存在相同行则跳过)。

```json
{"type": "append_line", "line": "*.* @192.168.0.1"}
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `line` | 是 | 要追加的行内容 |

### 3.4 remove_keyword_lines — 删除含关键字的行(危险)

删除包含指定关键字的行。**必须显式 `confirm: true`** 才执行。

```json
{"type": "remove_keyword_lines", "keyword": "password", "confirm": true}
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `keyword` | 是 | 关键字 |
| `confirm` | 是 | 必须为 `true`, 否则拒绝执行 |

### 3.5 shell — 执行 shell 命令

执行任意 shell 命令。有状态命令应配 `idempotent_check` 保证幂等。

```json
{"type": "shell", "command": "systemctl restart sshd",
 "idempotent_check": "systemctl is-active sshd"}
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `command` | 是 | 要执行的命令 |
| `idempotent_check` | 否 | 检查命令, 退出码为 0 时跳过执行(幂等) |

### 3.6 chmod — 设置文件权限

```json
{"type": "chmod", "mode": "600"}
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `mode` | 是 | 八进制权限字符串, 已是目标权限则跳过 |

### 3.7 chown — 设置文件属主

```json
{"type": "chown", "owner": "root:root"}
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `owner` | 是 | `user:group` 或 `user`; 用户/组必须存在 |

### 3.8 comment_out — 注释掉匹配行

```json
{"type": "comment_out", "pattern": "^PermitRootLogin"}
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `pattern` | 是 | grep 正则, 已注释的行跳过 |

### 3.9 replace_line — 替换含关键字的行

```json
{"type": "replace_line", "keyword": "anonymous_enable", "line": "anonymous_enable=NO"}
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `keyword` | 是 | 定位行的关键字 |
| `line` | 是 | 替换后的内容 |

## 4. 检测表达式(checks)

每个检测是一个含 `type` 字段的对象, 返回 True/False。
`check()` 要求**全部检测通过**才算"已加固"(AND 语义)。

### 4.1 line_exists — 存在匹配行

```json
{"type": "line_exists", "pattern": "^umask", "active_only": true}
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `pattern` | 是 | grep 正则 |
| `active_only` | 否 | true 时只算非注释行 |

### 4.2 line_absent — 不存在匹配行

```json
{"type": "line_absent", "pattern": "^telnet"}
```

### 4.3 line_contains — 行内容包含子串

```json
{"type": "line_contains", "pattern": "^PASS_MAX_DAYS", "text": "90"}
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `pattern` | 是 | grep 正则定位行 |
| `text` | 是 | 行内容必须包含的子串 |

### 4.4 mode_equals — 文件权限等于

```json
{"type": "mode_equals", "mode": "600"}
```

### 4.5 shell_ok — shell 命令退出码为 0

```json
{"type": "shell_ok", "command": "systemctl is-active sshd"}
```

### 4.6 file_exists — 文件存在/不存在

```json
{"type": "file_exists"}
{"type": "file_exists", "negate": true}
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `negate` | 否 | true 时要求文件**不存在** |

## 5. 完整示例

```json
{
  "name": "app_hardening",
  "id": 100,
  "description": "应用安全加固",
  "severity": "high",
  "suggestion": "限制连接数并关闭调试模式, 防止资源耗尽与信息泄漏",
  "path": "/etc/myapp/app.conf",
  "actions": [
    {"type": "set_line", "pattern": "^MAX_CONN", "line": "MAX_CONN = 100"},
    {"type": "set_line", "pattern": "^DEBUG", "line": "DEBUG = false"},
    {"type": "chmod", "mode": "640"}
  ],
  "checks": [
    {"type": "line_contains", "pattern": "^MAX_CONN", "text": "100"},
    {"type": "line_contains", "pattern": "^DEBUG", "text": "false"},
    {"type": "mode_equals", "mode": "640"}
  ],
  "recover": [
    {"type": "set_line", "pattern": "^MAX_CONN", "line": "MAX_CONN = 1000"},
    {"type": "set_line", "pattern": "^DEBUG", "line": "DEBUG = true"}
  ]
}
```

## 6. 使用流程

```bash
# 1. 写模板放到 items.d
vim /etc/security-baseline/items.d/app.json

# 2. 查看模板加载/校验状态
security-baseline --mode item-templates

# 3. 检测(声明式项已自动合入, id=100 出现在列表)
security-baseline --mode check --opt 100

# 4. 模拟加固(sandbox 先验证)
security-baseline --mode fix --opt 100 --sandbox /tmp/sb

# 5. 真实加固(自动创建快照, 可用 restore 还原)
security-baseline --mode fix --opt 100

# 6. 还原
security-baseline --mode restore --snapshot latest
```

## 7. 错误处理

| 错误 | 行为 |
|---|---|
| JSON 解析失败 | 该模板跳过, 打印警告, 不中断其他模板 |
| 缺必填字段 | 校验失败, `--mode item-templates` 标记"校验失败" |
| id < 100 | 校验失败, 提示与内置项隔离 |
| 重名/重 id | 后加载的被忽略, 打印警告 |
| 未知原语类型 | 校验失败, 列出支持的类型 |
| 执行时原语失败 | 单原语失败不中断后续, 错误汇总; run() 有失败时整体抛错(配合 --atomic 回滚) |
