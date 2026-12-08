# 锁层级约定(LOCKING)

> 目的：防止未来改动引入死锁。本约定梳理 security-baseline 当前的锁分布与
> 获取顺序规则。**任何新增锁前请先阅读本文。**

## 现状(2026-12 快照)

全项目共 32 处锁，两类：

- **进程内锁** `threading.Lock`：保护内存共享状态(缓存/计数器/注册表)
- **进程间锁** `file_lock`：保护磁盘文件并发读写(状态/日志/配置文件)

模块分布(锁数量)：

| 模块 | 锁数 | 类型 | 保护对象 |
|------|------|------|----------|
| web_api.py | 14 | threading.Lock | status 缓存/worker 泄漏计数/各类注册表 |
| state_tracker.py | 6 | threading.Lock | fix 状态跟踪表 |
| groups.py | 6 | threading.Lock + file_lock | 分组定义(groups.json) |
| daemon_log.py | 5 | file_lock | daemon.jsonl 追加+轮转 |
| sysadmin.py | 4 | threading.Lock + file_lock | 性能历史/告警历史 JSONL |
| policy_config.py | 3 | threading.Lock | 策略缓存 |
| audit_log.py | 3 | file_lock | audit.jsonl 追加+轮转 |
| command_tracker.py | 2 | threading.Lock + file_lock | 命令追踪记录 |
| base_function.py | 2 | file_lock | 通用文件锁实现 |
| web_lifecycle.py | 1 | threading.Lock | 生命周期钩子 |
| dengbao_identity_ext.py | 1 | threading.Lock | 身份信息缓存 |

**当前无跨类型锁嵌套**(2026-12 grep 验证)——无模块在 file_lock 临界区内再
获取 threading.Lock，也未发现反向。

## 锁层级规则(硬性)

如未来必须在同一调用路径获取多把锁，**必须**按以下顺序，禁止反向：

```
Level 1: threading.Lock(进程内内存锁, 如 status 缓存锁)
   ↓ 可在持有 Level 1 时获取 Level 2
Level 2: file_lock(进程间文件锁, 如 audit/daemon 日志锁)
   ↓ 可在持有 Level 2 时执行 Level 3
Level 3: 纯文件 IO(原子写/读, 无额外锁)
```

**禁止**：

1. 持有 `file_lock` 时再获取任何 `threading.Lock`——file_lock 临界区可能
   阻塞(等他进程释放), 若内部再等内存锁, 会放大阻塞面甚至死锁。
2. 同一把锁的递归获取(除非明确用 `threading.RLock`)。
3. 在锁临界区内调用可能再入锁的回调(如锁内调 progress_callback, 而回调
   又写同一受保护资源)。

## 安全模式(推荐)

- **窄临界区**：锁内只做状态交换, 把 IO/回调移出锁外：

  ```python
  with lock:
      snapshot = dict(shared_state)   # 只复制
  # 锁外处理(可能耗时/回调)
  process(snapshot)
  ```

- **超时防护**：file_lock 获取建议带超时(base_function.file_lock 已支持),
  避免无限等锁拖死请求。

- **读写分离**：读多写少的共享状态(如配置缓存), 用"读时取快照"而非全程持锁。

## 新增锁检查清单

- [ ] 这把锁保护什么共享资源？是否已有锁覆盖(避免重复加锁)？
- [ ] 是否会与现有锁形成嵌套？若是，顺序是否符合 Level 1→2→3？
- [ ] 临界区内是否有 IO/回调/锁再入？是否可移出锁外？
- [ ] file_lock 是否带超时？
- [ ] 是否更新了本文的模块分布表？

## 历史决策

- audit_log/daemon_log 的 file_lock 临界区内**只允许**文件追加与轮转 IO,
  不允许获取模块级 threading.Lock(2026-12 确立, 防日志路径死锁)。
- web_api 的 status 缓存锁(`_get_status_cache_lock`)与 worker 泄漏计数锁
  (`_get_leaked_worker_lock`)是**独立的两把锁**, 永不嵌套, 各自临界区
  仅做内存状态读写。
