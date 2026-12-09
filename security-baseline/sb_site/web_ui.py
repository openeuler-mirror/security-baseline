"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# Web 前端: 监控面板 HTML/CSS/JS(内置, 无外部文件依赖)。
#
# 单页应用结构:
#   顶部: 标题 + 状态统计卡片(总数/满足/未通过/高危未过)
#   中部: 加固项表格(编号/描述/危害/状态/操作按钮)
#   侧边: 操作面板(检测/加固/快照/定时任务)
#   自动刷新: 每 30s 拉取 /api/status 更新统计
from web_server import route, Response

# raw 前缀(0.1.1-12 缺陷修复): 整个 _HTML 是嵌入 JS/CSS 的页面模板,
# 大量含 JS 转义(\' 引号拼接、\\ 反斜杠正则、\n 换行、\ufeff BOM)。
# 非 raw 三引号会被 Python 先吃一层转义: 源码 \\' → 渲染 \(正则/字符串
# 非法, node 实测 SyntaxError), 导致整个 <script> 块浏览器解析失败。
# raw 字符串让 153 处 JS 转义按字面透传给浏览器(无需逐个加倍源码)。
# 前置审计确认: \n x45/\u x1/\\ x11/\' x102 全是为 JS 写的转义,
# 无 HTML/Python 端依赖转义的内容, raw 安全。
_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>security-baseline 安全基线监控</title>
<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif;
       background: #f5f7fa; color: #2c3e50; padding: 20px; }
.container { max-width: 1200px; margin: 0 auto; }
.header { display: flex; justify-content: space-between; align-items: center;
          margin-bottom: 20px; }
.header h1 { font-size: 24px; color: #2c3e50; }
.header .meta { color: #7f8c8d; font-size: 13px; }
/* 看板 5 卡片一行排开(0.1.1-12 美化: 原 4 列导致第 5 个健康评分卡换行,
   第二行只有孤零零一个卡片显得太空; 改 5 列一行排满) */
.stats { display: grid; grid-template-columns: repeat(5, 1fr); gap: 15px;
         margin-bottom: 20px; }
.stat-card { background: #fff; border-radius: 8px; padding: 20px;
             box-shadow: 0 2px 4px rgba(0,0,0,0.06); text-align: center; }
.stat-card .num { font-size: 32px; font-weight: bold; margin-bottom: 5px; }
.stat-card .label { font-size: 13px; color: #7f8c8d; }
.stat-card.total .num { color: #3498db; }
.stat-card.passed .num { color: #27ae60; }
.stat-card.failed .num { color: #e67e22; }
.stat-card.high .num { color: #c0392b; }
/* 面板改 flex 行布局(0.1.1-12 美化: 左侧深色菜单 + 右侧内容区);
   padding 移到 .tab-content, overflow:hidden 保证侧栏不越出圆角 */
.panel { background: #fff; border-radius: 8px; padding: 0;
         box-shadow: 0 2px 4px rgba(0,0,0,0.06); margin-bottom: 20px;
         display: flex; overflow: hidden; }
.panel h2 { font-size: 18px; margin-bottom: 15px; padding-bottom: 10px;
            border-bottom: 2px solid #ecf0f1; }
.actions { display: flex; gap: 10px; margin-bottom: 15px; flex-wrap: wrap; }
.btn { padding: 8px 16px; border: none; border-radius: 5px; cursor: pointer;
       font-size: 14px; transition: all 0.2s; white-space: nowrap; display: inline-block; }
.btn-primary { background: #3498db; color: #fff; }
.btn-primary:hover { background: #2980b9; }
.btn-success { background: #27ae60; color: #fff; }
.btn-success:hover { background: #229954; }
.btn-warning { background: #e67e22; color: #fff; }
.btn-warning:hover { background: #d35400; }
.btn-danger { background: #c0392b; color: #fff; }
.btn-danger:hover { background: #a93226; }
.btn-sm { padding: 4px 10px; font-size: 12px; white-space: nowrap; display: inline-block; }
.btn:disabled { opacity: 0.5; cursor: not-allowed; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 10px; text-align: left; border-bottom: 1px solid #ecf0f1; }
th { background: #f8f9fa; font-weight: 600; font-size: 13px; }
tr:hover { background: #f8f9fa; }
/* 徽章禁止换行(0.1.1-12 缺陷修复): 中文短文本(开机自启/内置/已启用)在窄空间
   被强制换行导致汉字错开不在一行; 加 nowrap + inline-block 保证徽章始终一行显示 */
.badge { padding: 3px 8px; border-radius: 3px; font-size: 12px; color: #fff;
         white-space: nowrap; display: inline-block; }
.badge.ok { background: #27ae60; }
.badge.fail { background: #c0392b; }
.badge.high { background: #c0392b; }
.badge.medium { background: #e67e22; }
.badge.low { background: #27ae60; }
.loading { text-align: center; padding: 40px; color: #7f8c8d; }
.toast { position: fixed; top: 20px; right: 20px; padding: 15px 20px;
         border-radius: 5px; color: #fff; z-index: 1000; display: none; }
.toast.success { background: #27ae60; }
.toast.error { background: #c0392b; }
.toast.info { background: #3498db; }
/* 左侧深色竖排菜单(0.1.1-12 美化: 原顶部横排 tab 改侧栏, 更正式;
   data-tab/ID 不变, JS 切换逻辑零改动) */
.tabs { display: flex; flex-direction: column; gap: 2px; margin-bottom: 0;
        width: 176px; min-width: 176px; background: #2c3e50; padding: 14px 0;
        border-bottom: none; }
.tab { padding: 11px 18px; cursor: pointer; border: none; background: none;
       font-size: 13px; color: #aeb9c5; text-align: left;
       border-bottom: none; border-left: 3px solid transparent; margin-bottom: 0;
       transition: background 0.15s, color 0.15s; }
.tab:hover { color: #fff; background: rgba(255,255,255,0.07); }
.tab.active { color: #fff; background: #3498db; border-left-color: #2980b9;
              border-bottom-color: transparent; font-weight: 600; }
/* 内容区占满剩余宽度(隐藏的 tab-content 被 flex 忽略, active 的成为 flex 项) */
.tab-content { display: none; flex: 1; min-width: 0; padding: 20px; }
.tab-content.active { display: block; }
/* 小屏回退为顶部横排(避免侧栏挤压内容) */
@media (max-width: 900px) {
  .panel { flex-direction: column; }
  .tabs { flex-direction: row; flex-wrap: wrap; width: 100%; min-width: 0;
          padding: 8px; background: #2c3e50; }
  .tab { border-left: none; border-bottom: 2px solid transparent; padding: 8px 12px; }
  .tab.active { border-left-color: transparent; border-bottom-color: #2980b9;
                background: transparent; color: #fff; }
  .stats { grid-template-columns: repeat(2, 1fr); }
}
.modal { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%;
         background: rgba(0,0,0,0.5); z-index: 999; }
.modal.show { display: flex; justify-content: center; align-items: center; }
.modal-content { background: #fff; border-radius: 8px; padding: 30px;
                 max-width: 500px; width: 90%; }
.modal-content h3 { margin-bottom: 20px; }
.form-group { margin-bottom: 15px; }
.form-group label { display: block; margin-bottom: 5px; font-size: 13px; }
.form-group input, .form-group select { width: 100%; padding: 8px;
       border: 1px solid #ddd; border-radius: 4px; font-size: 14px; }
.refresh-info { font-size: 12px; color: #95a5a6; text-align: right; }

/* 策略配置页美化 */
.policy-section { background: #fff; border-radius: 8px; padding: 18px;
                  margin-bottom: 18px; box-shadow: 0 1px 3px rgba(0,0,0,.08);
                  animation: fadeIn .3s ease; }
.policy-section h3 { margin: 0 0 12px; font-size: 15px; color: #2c3e50;
                     padding-bottom: 8px; border-bottom: 2px solid #ecf0f1; }
.policy-changed { background: #fef9e7; }
.policy-changed:hover { background: #fdf3d0 !important; }
@keyframes fadeIn { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: none; } }

/* 精简模式标记 */
.lean-badge { font-size: 13px; background: #9b59b6; color: #fff;
             padding: 3px 10px; border-radius: 12px; vertical-align: middle;
             margin-left: 8px; font-weight: 600; letter-spacing: 1px; }

/* 用户徽章(当前登录账户) */
.user-badge { font-size: 13px; color: #7f8c8d; }
.user-badge a { text-decoration: none; }

/* 报告签名标记(报告已嵌入 HMAC-SHA256 防篡改签名) */
.sign-badge { font-size: 12px; background: #27ae60; color: #fff;
              padding: 3px 10px; border-radius: 12px; font-weight: 600;
              cursor: help; }

/* 安全更新徽章(有安全更新时高亮提示) */
.sec-badge { font-size: 12px; padding: 3px 10px; border-radius: 12px;
             font-weight: 600; margin-left: auto; }
.sec-badge-warning { background: #c0392b; color: #fff; animation: pulse 2s infinite; }
.sec-badge-ok { background: #27ae60; color: #fff; }
@keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.6; } }

/* 系统管理(tab-sysadmin)美化 */
.sysadmin-section { background: #fff; border-radius: 8px; padding: 18px;
                    margin-bottom: 18px; box-shadow: 0 1px 3px rgba(0,0,0,.08);
                    animation: fadeIn .3s ease; }
.sysadmin-section h3 { margin: 0 0 12px; font-size: 15px; color: #2c3e50;
                       padding-bottom: 8px; border-bottom: 2px solid #ecf0f1;
                       display: flex; align-items: center; }
.sys-cards { display: flex; gap: 14px; flex-wrap: wrap; }
.sys-card { flex: 1; min-width: 160px; background: #f8f9fa; border-radius: 8px;
            padding: 14px; text-align: center; border: 1px solid #ecf0f1; }
.sys-card-label { font-size: 12px; color: #7f8c8d; margin-bottom: 6px; }
.sys-card-value { font-size: 22px; font-weight: 700; color: #2c3e50; }
.sys-card-sub { font-size: 11px; color: #95a5a6; margin-top: 6px; word-break: break-all; }
.sys-card-meter { text-align: left; }
.meter { height: 8px; background: #e0e0e0; border-radius: 4px; overflow: hidden; margin-top: 8px; }
.meter-fill { height: 100%; border-radius: 4px; transition: width .5s ease; }
.log-view { background: #2c3e50; color: #ecf0f1; padding: 12px; border-radius: 6px;
            font-family: monospace; font-size: 12px; max-height: 400px; overflow: auto;
            white-space: pre-wrap; word-break: break-all; }
.term-output { background: #1a1a1a; color: #00ff00; padding: 12px; border-radius: 6px;
               font-family: monospace; font-size: 13px; max-height: 400px; overflow-y: auto;
               min-height: 120px; }
.term-line { margin-bottom: 4px; white-space: pre-wrap; word-break: break-all; }
.term-cmd { color: #3498db; font-weight: 600; }
.term-ok { color: #00ff00; }
.term-err { color: #e74c3c; }
.error { color: #c0392b; padding: 1em; text-align: center; }

/* 登录覆盖层(未登录时全屏, 必须使用系统管理员账户登录才能进入) */
.login-overlay { position: fixed; inset: 0; background: linear-gradient(135deg, #2c3e50 0%, #34495e 100%);
                 display: flex; align-items: center; justify-content: center; z-index: 9999; }
.login-box { background: #fff; border-radius: 12px; padding: 40px 36px; width: 380px;
             box-shadow: 0 10px 40px rgba(0,0,0,.3); text-align: center;
             animation: loginFadeIn .4s ease; }
@keyframes loginFadeIn { from { opacity: 0; transform: translateY(-20px); } to { opacity: 1; transform: none; } }
.login-icon { font-size: 48px; margin-bottom: 12px; }
.login-box h2 { margin: 0 0 6px; color: #2c3e50; font-size: 22px; }
.login-hint { color: #7f8c8d; font-size: 13px; margin: 0 0 24px; }
.login-box .form-group { text-align: left; }
.login-box .form-group label { font-weight: 600; color: #2c3e50; }
.login-box input { padding: 10px 12px; font-size: 14px; }
.login-error { color: #c0392b; font-size: 13px; min-height: 20px; margin: 8px 0; }
.login-btn { width: 100%; padding: 12px; font-size: 15px; margin-top: 8px; }

/* 加固项表格 toolbar(搜索/过滤/分页)美化 */
.toolbar { display: flex; gap: 12px; align-items: center; margin: 12px 0;
           padding: 12px 14px; background: #fff; border-radius: 8px;
           box-shadow: 0 1px 3px rgba(0,0,0,.06); flex-wrap: wrap; }
.toolbar input[type=search] { flex: 1; min-width: 200px; padding: 8px 12px;
       border: 1px solid #ddd; border-radius: 6px; font-size: 14px;
       transition: border-color .2s; }
.toolbar input[type=search]:focus { border-color: #3498db; outline: none; }
.toolbar select { padding: 7px 10px; border: 1px solid #ddd; border-radius: 6px;
                  font-size: 13px; background: #fff; }
.toolbar .item-count { margin-left: auto; color: #7f8c8d; font-size: 13px; }
.toolbar .pager { display: flex; gap: 6px; align-items: center; font-size: 13px; color: #555; }
.toolbar .pager button { padding: 4px 10px; }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <h1>🛡️ security-baseline <span id="leanBadge" style="display:none" class="lean-badge">精简模式</span></h1>
      <div class="meta">安全基线监控面板</div>
    </div>
    <div style="display:flex;gap:12px;align-items:center">
      <span id="userBadge" class="user-badge" style="display:none"></span>
      <div class="meta" id="lastUpdate">最后更新: -</div>
    </div>
  </div>

  <div class="stats">
    <div class="stat-card total"><div class="num" id="statTotal">-</div><div class="label">总项数</div></div>
    <div class="stat-card passed"><div class="num" id="statPassed">-</div><div class="label">满足</div></div>
    <div class="stat-card failed"><div class="num" id="statFailed">-</div><div class="label">未通过</div></div>
    <div class="stat-card high"><div class="num" id="statHigh">-</div><div class="label">高危未过</div></div>
    <div class="stat-card" id="healthCard" style="cursor:pointer" onclick="showHealthDetail()" title="点击查看健康评分详情">
      <div class="num" id="statHealth">-</div><div class="label">健康评分 <span style="font-size:11px;color:#95a5a6">详情 ›</span></div>
    </div>
  </div>

  <div class="panel">
    <div class="tabs">
      <button class="tab active" data-tab="items">加固项监控</button>
      <button class="tab" data-tab="timeline">操作时间线</button>
      <button class="tab" data-tab="snapshots">快照管理</button>
      <button class="tab" data-tab="schedule">定时任务</button>
      <button class="tab" data-tab="logs">加固日志</button>
      <button class="tab" data-tab="sandbox">隔离环境</button>
      <button class="tab" data-tab="groups">分组管理</button>
      <button class="tab" data-tab="policy">策略配置</button>
      <button class="tab" data-tab="sysadmin">系统管理</button>
      <button class="tab" data-tab="users">用户管理</button>
    </div>

    <div id="tab-items" class="tab-content active">
      <div class="actions">
        <button class="btn btn-primary" onclick="runCheck()">🔍 检测全部</button>
        <button class="btn btn-success" onclick="runFixSelected()">🛠️ 加固选中</button>
        <button class="btn btn-primary" onclick="showSaveTemplateModal()" title="把当前勾选的加固项保存为自定义模板(供批量复用, 危险项 22/23 自动剔除)">💾 存为模板</button>
        <button class="btn btn-warning" onclick="showTemplateManagerModal()" title="管理内置与自定义模板(查看/编辑/删除自定义模板, 点击应用勾选)">📋 模板管理</button>
        <button class="btn btn-success" onclick="runFixAllFailed()" title="一键加固当前过滤出的全部未通过项(自动跳过危险项 22/23)">⚡ 加固全部未通过</button>
        <label style="margin-left:10px;font-size:13px"><input type="checkbox" id="parallelFix"> 并行执行</label>
        <button class="btn btn-warning" onclick="loadItems()">🔄 刷新</button>
        <span style="margin-left:auto;display:flex;gap:8px;align-items:center">
          <button class="btn btn-primary" onclick="downloadReport('html')">📥 下载报告(HTML)</button>
          <button class="btn btn-primary" onclick="downloadReport('json')">📥 下载报告(JSON)</button>
          <button class="btn btn-warning" onclick="showVerifyReportModal()">🔏 验证报告</button>
          <span id="reportSignBadge" class="sign-badge" style="display:none" title="报告已嵌入 HMAC-SHA256 防篡改签名">🔏 已签名</span>
        </span>
      </div>
      <div class="toolbar">
        <input type="search" id="itemSearch" placeholder="搜索编号/描述..." oninput="onItemFilterChange()">
        <select id="itemSeverity" onchange="onItemFilterChange()">
          <option value="">全部危害</option>
          <option value="high">高危</option>
          <option value="medium">中危</option>
          <option value="low">低危</option>
        </select>
        <select id="itemStatus" onchange="onItemFilterChange()">
          <option value="">全部状态</option>
          <option value="failed">未通过</option>
          <option value="satisfied">已满足</option>
          <option value="unknown">未检测</option>
        </select>
        <label style="font-size:13px;color:#555"><input type="checkbox" id="itemOnlyFail" onchange="onItemFilterChange()"> 只看未通过</label>
        <label style="font-size:13px;color:#555"><input type="checkbox" id="itemOnlyFav" onchange="onItemFilterChange()"> ⭐ 只看收藏</label>
        <span id="itemCount" class="item-count"></span>
        <span class="pager">
          <button class="btn btn-sm" onclick="itemPage(-1)">‹</button>
          <span id="itemPageInfo"></span>
          <button class="btn btn-sm" onclick="itemPage(1)">›</button>
          <select id="itemPageSize" onchange="onItemPageSizeChange()">
            <option value="20">20/页</option>
            <option value="50" selected>50/页</option>
            <option value="100">100/页</option>
            <option value="500">全部</option>
          </select>
        </span>
      </div>
      <div id="itemsTable"><div class="loading">加载中...</div></div>
    </div>

    <div id="tab-timeline" class="tab-content">
      <div class="actions">
        <select id="timelineSource" onchange="loadTimeline()" style="margin-right:8px">
          <option value="">全部来源</option>
          <option value="audit">审计日志</option>
          <option value="daemon">自动加固</option>
          <option value="alert">告警历史</option>
        </select>
        <select id="timelineLimit" onchange="loadTimeline()" style="margin-right:8px">
          <option value="50">最近 50 条</option>
          <option value="100" selected>最近 100 条</option>
          <option value="200">最近 200 条</option>
        </select>
        <button class="btn btn-warning" onclick="loadTimeline()">🔄 刷新</button>
      </div>
      <div id="timelineTable"><div class="loading">加载中...</div></div>
    </div>

    <div id="tab-snapshots" class="tab-content">
      <div class="actions">
        <button class="btn btn-warning" onclick="loadSnapshots()">🔄 刷新快照</button>
      </div>
      <div id="snapshotsTable"><div class="loading">加载中...</div></div>
    </div>

    <div id="tab-schedule" class="tab-content">
      <div class="actions">
        <button class="btn btn-primary" onclick="showScheduleModal()">➕ 创建任务</button>
        <button class="btn btn-warning" onclick="loadSchedule()">🔄 刷新</button>
        <span style="margin-left:auto;display:flex;gap:6px">
          <button class="btn btn-sm" id="scheduleViewList" onclick="setScheduleView('list')" style="background:#3498db;color:#fff">📋 列表</button>
          <button class="btn btn-sm" id="scheduleViewCal" onclick="setScheduleView('calendar')">📅 日历</button>
        </span>
      </div>
      <div id="scheduleTable"><div class="loading">加载中...</div></div>
      <div id="scheduleCalendar" style="display:none"></div>
    </div>

    <div id="tab-logs" class="tab-content">
      <div class="actions">
        <select id="logType" onchange="loadLogs()">
          <option value="daemon">自动加固日志</option>
          <option value="audit">审计日志</option>
          <option value="command">命令追踪日志</option>
        </select>
        <input id="logItemId" placeholder="加固项 ID(可选)" style="width:120px">
        <button class="btn btn-primary" onclick="loadLogs()">🔍 查询</button>
        <button class="btn btn-warning" onclick="loadLogs()">🔄 刷新</button>
      </div>
      <div id="logsTable"><div class="loading">加载中...</div></div>
    </div>

    <div id="tab-sandbox" class="tab-content">
      <div class="actions">
        <button class="btn btn-primary" onclick="createSandbox()">➕ 创建隔离环境</button>
        <button class="btn btn-warning" onclick="loadSandboxes()">🔄 刷新</button>
      </div>
      <div id="sandboxesTable"><div class="loading">加载中...</div></div>
      <div id="sandboxExec" style="display:none;margin-top:20px">
        <h3>隔离环境操作: <span id="currentSandbox"></span></h3>
        <div class="form-group">
          <label>执行命令</label>
          <div style="display:flex;gap:10px">
            <input id="execCommand" placeholder="如: cat /etc/passwd" style="flex:1">
            <button class="btn btn-primary" onclick="execInSandbox()">执行</button>
          </div>
        </div>
        <div id="execResult" style="background:#2c3e50;color:#ecf0f1;padding:15px;border-radius:5px;font-family:monospace;font-size:13px;max-height:300px;overflow:auto;display:none"></div>
        <div class="form-group" style="margin-top:15px">
          <label>读取文件</label>
          <div style="display:flex;gap:10px">
            <input id="readFilePath" placeholder="如: /etc/passwd" style="flex:1">
            <button class="btn btn-primary" onclick="readSandboxFile()">读取</button>
          </div>
        </div>
        <div id="fileContent" style="background:#f8f9fa;padding:15px;border-radius:5px;font-family:monospace;font-size:13px;max-height:200px;overflow:auto;display:none"></div>
      </div>
    </div>

    <div id="tab-groups" class="tab-content">
      <div class="actions">
        <button class="btn btn-primary" onclick="showGroupModal()">➕ 创建分组</button>
        <button class="btn btn-warning" onclick="loadGroups()">🔄 刷新</button>
        <select id="serviceGroup" onchange="runServiceFix()" style="padding:6px">
          <option value="">按服务加固...</option>
          <option value="ssh">SSH</option>
          <option value="nginx">Nginx</option>
          <option value="httpd">Apache</option>
          <option value="mysql">MySQL</option>
          <option value="redis">Redis</option>
          <option value="postgresql">PostgreSQL</option>
        </select>
      </div>
      <div id="groupsTable"><div class="loading">加载中...</div></div>
      <div id="groupEdit" style="display:none;margin-top:20px">
        <h3>编辑分组: <span id="editGroupName"></span></h3>
        <div class="form-group">
          <label>描述</label>
          <input id="editGroupDesc" style="width:100%">
        </div>
        <div class="form-group">
          <label>加固项(勾选)</label>
          <div id="editGroupItems" style="max-height:300px;overflow:auto;border:1px solid #ddd;padding:10px;border-radius:4px"></div>
        </div>
        <div style="display:flex;gap:10px;justify-content:flex-end">
          <button class="btn" onclick="hideGroupEdit()">取消</button>
          <button class="btn btn-primary" onclick="saveGroup()">保存</button>
        </div>
      </div>
    </div>

    <div id="tab-sysadmin" class="tab-content">
      <div class="sysadmin-section">
        <h3>📊 系统状态 <button class="btn btn-sm btn-primary" onclick="exportSystemReport()" style="margin-left:10px" title="导出系统状态/安全合规/健康评分为 HTML 报告, 供存档或工单">📥 导出系统报告</button></h3>
        <div id="sysInfoCards" class="sys-cards"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>⚙️ 服务健康 <button class="btn btn-sm btn-warning" onclick="loadSysServices()" style="margin-left:10px">🔄</button></h3>
        <div class="actions" style="margin-bottom:10px">
          <select id="svcStatusFilter" onchange="loadSysServices()" style="padding:6px">
            <option value="">全部状态</option>
            <option value="active">运行中</option>
            <option value="inactive">已停止</option>
            <option value="failed">失败</option>
          </select>
          <input type="search" id="svcSearch" placeholder="搜索服务名..." oninput="onSvcSearchChange()" style="flex:1;max-width:220px">
        </div>
        <div id="sysServicesTable"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>🌐 网络状况 <button class="btn btn-sm btn-warning" onclick="loadSysNetwork()" style="margin-left:10px">🔄</button></h3>
        <div id="sysNetworkInfo"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>📦 软件包 <button class="btn btn-sm btn-warning" onclick="loadSysPackages()" style="margin-left:10px">🔄</button></h3>
        <div class="actions" style="margin-bottom:10px">
          <input type="search" id="pkgSearch" placeholder="搜索包名..." oninput="onPkgSearchChange()" style="flex:1;max-width:220px">
          <span id="pkgCount" style="color:#7f8c8d;font-size:13px"></span>
        </div>
        <div id="sysPackagesTable"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>📋 系统日志 <button class="btn btn-sm btn-warning" onclick="loadSysLogs()" style="margin-left:10px">🔄</button></h3>
        <div class="actions" style="margin-bottom:10px">
          <select id="logSource" onchange="loadSysLogs()" style="padding:6px">
            <option value="journal">systemd journal</option>
            <option value="file">/var/log/messages</option>
            <option value="dmesg">dmesg(内核日志)</option>
          </select>
          <select id="logLines" onchange="loadSysLogs()" style="padding:6px">
            <option value="50">50 行</option>
            <option value="100" selected>100 行</option>
            <option value="200">200 行</option>
            <option value="500">500 行</option>
          </select>
          <input id="logUnit" placeholder="服务名过滤(可选)" style="width:150px">
          <button class="btn btn-primary" onclick="loadSysLogs()">🔍 查询</button>
        </div>
        <div id="sysLogsView" class="log-view"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>📝 审计日志 <button class="btn btn-sm btn-warning" onclick="loadAuditLogs()" style="margin-left:10px">🔄</button></h3>
        <div class="actions" style="margin-bottom:10px">
          <select id="auditAction" onchange="loadAuditLogs()" style="padding:6px">
            <option value="">全部动作</option>
            <option value="fix">加固(fix)</option>
            <option value="restore">还原(restore)</option>
            <option value="recovery">回滚(recovery)</option>
            <option value="service_start">启动服务</option>
            <option value="service_stop">停止服务</option>
            <option value="service_restart">重启服务</option>
            <option value="kill_process">结束进程</option>
            <option value="terminal">终端命令</option>
            <option value="set_hostname">设置主机名</option>
            <option value="set_selinux_mode">SELinux 模式</option>
            <option value="add_cron_job">添加计划任务</option>
            <option value="delete_cron_job">删除计划任务</option>
            <option value="add_watch_file">添加监控文件</option>
            <option value="remove_watch_file">移除监控文件</option>
            <option value="clear_perf_history">清空性能历史</option>
          </select>
          <input id="auditItemId" placeholder="加固项 ID(可选)" style="width:120px">
          <select id="auditResult" onchange="loadAuditLogs()" style="padding:6px" title="按操作结果过滤">
            <option value="">全部结果</option>
            <option value="success">成功</option>
            <option value="failed">失败</option>
            <option value="dry_run">试运行</option>
            <option value="pending">待处理</option>
          </select>
          <input id="auditKeyword" placeholder="关键词(可选)" style="width:130px" title="匹配动作/详情/快照, 大小写不敏感" onkeydown="if(event.key==='Enter')loadAuditLogs()">
          <input id="auditSince" type="date" style="padding:5px" title="起始日期" onchange="loadAuditLogs()">
          <span style="color:#7f8c8d;font-size:12px">至</span>
          <input id="auditUntil" type="date" style="padding:5px" title="截止日期" onchange="loadAuditLogs()">
          <select id="auditLimit" onchange="loadAuditLogs()" style="padding:6px">
            <option value="50">50 条</option>
            <option value="100" selected>100 条</option>
            <option value="200">200 条</option>
            <option value="500">500 条</option>
          </select>
          <button class="btn btn-primary" onclick="loadAuditLogs()">🔍 查询</button>
          <button class="btn btn-warning btn-sm" onclick="clearAuditFilters()" title="清除所有过滤条件">✕ 重置</button>
          <button class="btn btn-primary btn-sm" onclick="exportAuditLogs()" title="导出审计日志为 CSV(按当前过滤条件, 含全部字段), 合规留存">📥 导出</button>
          <span id="auditLogSize" style="color:#7f8c8d;font-size:12px;margin-left:auto"></span>
        </div>
        <div id="auditLogsTable"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>🔔 告警通知 <button class="btn btn-sm btn-warning" onclick="loadAlertConfig()" style="margin-left:10px">🔄</button></h3>
        <div class="actions" style="margin-bottom:10px">
          <button class="btn btn-primary" onclick="showTestAlertModal()">📤 发送测试告警</button>
          <button class="btn btn-warning" onclick="loadAlertHistory()">📜 告警历史</button>
          <button class="btn btn-success" onclick="runAlertChecks()">🔍 一键巡检</button>
          <button class="btn btn-warning" onclick="testAllAlertRules()" title="批量试运行全部告警规则(真实读当前系统状态, 拦截实际发送), 一次看所有规则改完配置后会不会触发">▶️ 试运行全部</button>
          <button class="btn btn-primary" onclick="showDigestModal()" title="生成告警摘要报告(级别/来源分布+静默与持续触发规则), 可预览后一键发送到通知渠道">📋 告警摘要</button>
          <button class="btn btn-warning" onclick="restoreAlertConfigBackup()" title="恢复告警配置到上次保存前的备份(改错 webhook URL/脚本路径导致告警失联时救命)">↩️ 恢复备份</button>
          <button class="btn btn-primary" onclick="exportAlertConfig()" title="导出告警配置为 JSON 文件(多渠道+规则+阈值), 供多机同步或备份">📤 导出配置</button>
          <button class="btn btn-primary" onclick="importAlertConfig()" title="从 JSON 文件导入告警配置(自动备份当前, 字段白名单+格式校验)">📥 导入配置</button>
          <button class="btn btn-sm" onclick="showConfigHistoryModal()" title="告警配置变更历史(字段级 diff, 追溯谁改了什么——webhook URL 改错导致告警失联时定位变更者与原值)">📋 变更历史</button>
          <input type="file" id="alertConfigFileInput" accept=".json" style="display:none" onchange="_handleAlertConfigFile(this)">
          <span id="alertChannelBadge" class="sec-badge" style="display:none"></span>
          <button class="btn btn-sm btn-warning" onclick="showMaintenanceModal()" title="维护窗口: 指定时长内抑制所有告警发送(运维变更/批量加固防告警风暴)" style="margin-left:8px">🛠️ 维护窗口</button>
        </div>
        <div id="maintenanceBanner" style="display:none"></div>
        <div id="alertStatsCards" style="margin-bottom:14px"></div>
        <div id="alertChannelsTable"><div class="loading">加载中...</div></div>
        <div id="lastCheckIndicator" style="margin-top:10px"></div>
        <div id="alertCheckResult" style="display:none;margin-top:14px"></div>
        <div id="alertRulesTable" style="margin-top:16px"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>⏰ 计划任务(crontab) <button class="btn btn-sm btn-warning" onclick="loadCronJobs()" style="margin-left:10px">🔄</button></h3>
        <div class="actions" style="margin-bottom:10px">
          <button class="btn btn-primary" onclick="showAddCronModal()">➕ 添加任务</button>
          <button class="btn btn-warning" onclick="showCronNextRunsModal()">⏱️ 预览执行时间</button>
          <input id="cronUser" placeholder="用户(缺省当前用户)" style="width:150px;margin-left:auto">
          <button class="btn btn-warning" onclick="loadCronJobs()">查询</button>
        </div>
        <div id="cronJobsTable"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>🔝 TOP 进程 <button class="btn btn-sm btn-warning" onclick="loadTopProcesses()" style="margin-left:10px">🔄</button></h3>
        <div class="actions" style="margin-bottom:10px">
          <select id="topProcSort" onchange="loadTopProcesses()" style="padding:6px">
            <option value="cpu">按 CPU 降序</option>
            <option value="mem">按内存降序</option>
          </select>
          <select id="topProcN" onchange="loadTopProcesses()" style="padding:6px">
            <option value="10">前 10 个</option>
            <option value="20">前 20 个</option>
            <option value="50">前 50 个</option>
          </select>
          <input type="search" id="procSearch" placeholder="搜索进程名/命令..." oninput="onProcSearchChange()" style="flex:1;max-width:220px">
        </div>
        <div id="topProcessesTable"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>📋 进程列表 <button class="btn btn-sm btn-warning" onclick="loadSysProcesses()" style="margin-left:10px">🔄</button></h3>
        <div class="actions" style="margin-bottom:10px">
          <select id="procSortBy" onchange="loadSysProcesses()" style="padding:6px">
            <option value="cpu">按 CPU 降序</option>
            <option value="mem">按内存降序</option>
            <option value="pid">按 PID 升序</option>
          </select>
          <select id="procLimit" onchange="loadSysProcesses()" style="padding:6px">
            <option value="100">100 个</option>
            <option value="200" selected>200 个</option>
            <option value="500">500 个</option>
          </select>
        </div>
        <div id="sysProcessesTable"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>💻 模拟终端(受限命令)</h3>
        <div class="actions" style="margin-bottom:10px">
          <input id="termCwd" placeholder="cwd(缺省 /root)" style="width:150px">
          <input id="termCmd" placeholder="输入只读系统管理命令, 如 ls /etc, df -h, ps aux" style="flex:1" onkeydown="if(event.key==='Enter')execTerm()">
          <button class="btn btn-primary" onclick="execTerm()">执行</button>
        </div>
        <div id="termOutput" class="term-output"></div>
        <div class="hint" style="color:#7f8c8d;font-size:12px;margin-top:6px">仅允许只读系统管理命令(ls/cat/df/free/ps/ss/ip/journalctl 等), 危险命令(rm/mkfs/dd/shutdown)被禁止</div>
      </div>
      <div class="sysadmin-section">
        <h3>📈 性能趋势 <button class="btn btn-sm btn-warning" onclick="loadPerfHistory()" style="margin-left:10px">🔄</button></h3>
        <div class="actions" style="margin-bottom:10px">
          <select id="perfHours" onchange="loadPerfHistory()" style="padding:6px">
            <option value="1">最近 1 小时</option>
            <option value="6">最近 6 小时</option>
            <option value="24" selected>最近 24 小时</option>
          </select>
          <button class="btn btn-primary" onclick="collectPerfSample()">📸 采集采样点</button>
          <button class="btn btn-primary btn-sm" onclick="exportPerfHistory()" title="导出性能历史为 CSV(按当前时间范围), 容量规划/复盘留存">📥 导出</button>
          <button class="btn btn-danger" onclick="clearPerfHistory()">🗑️ 清空历史</button>
        </div>
        <div id="perfSummaryCards"><div class="loading">加载中...</div></div>
        <div id="perfChart" style="margin-top:14px"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>💾 磁盘 IO <button class="btn btn-sm btn-warning" onclick="loadDiskIO()" style="margin-left:10px">🔄</button></h3>
        <div class="actions" style="margin-bottom:10px">
          <label style="font-size:13px;color:#7f8c8d">实时速率(自动刷新):</label>
          <label style="font-size:13px"><input type="checkbox" id="diskIOAutoRefresh" onchange="toggleDiskIORefresh()"> 开启</label>
          <span id="diskIOInterval" style="color:#7f8c8d;font-size:12px"></span>
        </div>
        <div id="diskIOTable"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>⚙️ 内核参数 <button class="btn btn-sm btn-warning" onclick="loadSysctl()" style="margin-left:10px">🔄</button></h3>
        <div class="actions" style="margin-bottom:10px">
          <select id="sysctlPrefix" onchange="loadSysctl()" style="padding:6px">
            <option value="">全部参数</option>
            <option value="net.ipv4">net.ipv4(网络)</option>
            <option value="net.ipv6">net.ipv6</option>
            <option value="kernel">kernel(内核)</option>
            <option value="vm">vm(内存)</option>
            <option value="fs">fs(文件系统)</option>
          </select>
          <input type="search" id="sysctlSearch" placeholder="搜索参数名..." oninput="onSysctlSearchChange()" style="flex:1;max-width:220px">
          <button class="btn btn-warning" onclick="loadSysctlSecurity()">🛡️ 安全合规检查</button>
        </div>
        <div id="sysctlTable"><div class="loading">加载中...</div></div>
        <!-- 0.1.1-11 功能扩充 C: 内核参数可编辑表格(白名单安全基线参数) -->
        <div class="actions" style="margin:10px 0 6px">
          <button class="btn btn-primary" onclick="loadSysctlEditable()">✏️ 可编辑参数(白名单)</button>
          <button class="btn btn-success" onclick="restoreSysctlBaseline()" title="一键恢复全部内核参数到安全基线目标值">🛡️ 恢复基线值</button>
          <span style="font-size:12px;color:#7f8c8d;margin-left:8px">仅安全基线相关内核参数可改, 防误改致内核不稳</span>
        </div>
        <div id="sysctlEditableTable" style="display:none"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>🛡️ auditd 审计策略 <button class="btn btn-sm btn-warning" onclick="loadAuditdConfig()" style="margin-left:10px">🔄</button>
          <span id="auditdStatusBadge" style="margin-left:8px;font-size:12px"></span></h3>
        <div class="actions" style="margin-bottom:8px">
          <button class="btn btn-warning btn-sm" onclick="restoreAuditdBackup()" title="恢复 auditd.conf 到上次修改前的备份(改错配置导致审计丢失时救命)">↩️ 恢复上次备份</button>
          <span style="font-size:12px;color:#7f8c8d;margin-left:8px">配置修改前自动备份到 auditd.conf.bak</span>
        </div>
        <div id="auditdConfigTable"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>📈 审计日志统计 <button class="btn btn-sm btn-warning" onclick="loadAuditLogStats()" style="margin-left:10px">🔄</button></h3>
        <div class="actions" style="margin-bottom:10px">
          <select id="auditLogHours" onchange="loadAuditLogStats()" style="padding:6px">
            <option value="6">最近 6 小时</option>
            <option value="24" selected>最近 24 小时</option>
            <option value="72">最近 3 天</option>
            <option value="168">最近 7 天</option>
          </select>
          <input type="search" id="auditLogSearch" placeholder="搜索类型/命令/路径..." oninput="onAuditLogFilterChange()" style="flex:1;max-width:220px;margin-left:8px">
          <span id="auditLogCount" style="font-size:12px;color:#7f8c8d;margin-left:8px"></span>
        </div>
        <div id="auditLogChart"></div>
        <div id="auditLogTable" style="margin-top:12px"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>📋 文件完整性 <button class="btn btn-sm btn-warning" onclick="loadIntegrity()" style="margin-left:10px">🔄</button></h3>
        <div class="actions" style="margin-bottom:10px">
          <button class="btn btn-primary" onclick="buildIntegrityBaseline()">📸 建立基线</button>
          <button class="btn btn-warning" onclick="loadWatchFiles()">📁 监控文件</button>
          <span id="integrityBadge" class="sec-badge" style="display:none"></span>
          <span id="baselineTs" style="color:#7f8c8d;font-size:12px;margin-left:auto"></span>
        </div>
        <div id="integrityTable"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>🔐 证书管理 <button class="btn btn-sm btn-warning" onclick="loadCertificates()" style="margin-left:10px">🔄</button></h3>
        <div class="actions" style="margin-bottom:10px">
          <select id="certWarnDays" onchange="loadCertificates()" style="padding:6px">
            <option value="30">30 天内到期提醒</option>
            <option value="60">60 天内到期提醒</option>
            <option value="90">90 天内到期提醒</option>
          </select>
          <button class="btn btn-warning" onclick="loadCertExpiry()">⚠️ 到期检查</button>
          <span id="certExpiryBadge" class="sec-badge" style="display:none"></span>
        </div>
        <div id="certificatesTable"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>🔄 系统更新 <button class="btn btn-sm btn-warning" onclick="loadSysUpdates()" style="margin-left:10px">🔄</button></h3>
        <div class="actions" style="margin-bottom:10px">
          <select id="updateFilter" onchange="loadSysUpdates()" style="padding:6px">
            <option value="">全部可更新包</option>
            <option value="security">仅安全更新</option>
          </select>
          <button class="btn btn-warning" onclick="loadUpdateHistory()">📜 更新历史</button>
          <span id="securityUpdateBadge" class="sec-badge" style="display:none"></span>
        </div>
        <div id="sysUpdatesTable"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>🔥 防火墙 <button class="btn btn-sm btn-warning" onclick="loadFirewall()" style="margin-left:10px">🔄</button></h3>
        <div id="firewallInfo"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>🛡️ SELinux <button class="btn btn-sm btn-warning" onclick="loadSelinux()" style="margin-left:10px">🔄</button></h3>
        <div id="selinuxInfo"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>🔧 网络配置</h3>
        <div id="sysNetConfig"><div class="loading">加载中...</div></div>
        <div class="actions" style="margin-top:12px">
          <label style="font-size:13px">主机名:</label>
          <input id="newHostname" placeholder="新主机名" style="width:200px">
          <button class="btn btn-primary" onclick="setHostname()">设置</button>
        </div>
      </div>
    </div>

    <div id="tab-users" class="tab-content">
      <div class="sysadmin-section">
        <h3>👥 用户管理(系统管理员账户)</h3>
        <div class="actions" style="margin-bottom:12px">
          <button class="btn btn-primary" onclick="showCreateUserModal()">➕ 创建用户</button>
          <button class="btn btn-warning" onclick="loadUsers()">🔄 刷新</button>
        </div>
        <div id="usersTable"><div class="loading">加载中...</div></div>
      </div>
      <div class="sysadmin-section">
        <h3>🔑 修改当前用户密码</h3>
        <div class="form-group" style="max-width:400px">
          <label>旧密码</label>
          <input id="ucOldPass" type="password" placeholder="输入当前密码">
        </div>
        <div class="form-group" style="max-width:400px">
          <label>新密码(至少 8 位)</label>
          <input id="ucNewPass" type="password" placeholder="输入新密码">
        </div>
        <div class="form-group" style="max-width:400px">
          <label>确认新密码</label>
          <input id="ucNewPass2" type="password" placeholder="再次输入新密码">
        </div>
        <button class="btn btn-primary" onclick="changeMyPassword()">修改密码</button>
      </div>
    </div>

    <div id="tab-policy" class="tab-content">
      <div class="actions">
        <button class="btn btn-warning" onclick="loadPolicy()">🔄 刷新</button>
        <button class="btn btn-danger" onclick="resetPolicy()" title="重置全部策略为默认值">↩️ 重置为默认</button>
        <button class="btn btn-primary" onclick="exportConfig()" title="导出策略/告警渠道/定时任务配置为 JSON 文件, 供跨环境迁移">📤 导出配置包</button>
        <button class="btn btn-success" onclick="showImportConfig()" title="从导出的 JSON 配置包还原策略/告警/定时任务">📥 导入配置包</button>
        <button class="btn btn-warning" onclick="showPolicyHistory()" title="查看最近的策略变更记录(谁改了哪个键, 变更前后值)">📜 变更历史</button>
        <button class="btn btn-primary" onclick="exportPolicy()" title="只导出策略单文件(用户覆盖部分+元信息), 适合单独备份策略或多机同步">📤 导出策略</button>
        <button class="btn btn-success" onclick="importPolicy()" title="从策略单文件还原; 支持深合并(默认)或整体替换, 导入前自动备份 policy.json.bak">📥 导入策略</button>
        <input type="file" id="policyFileInput" accept=".json" style="display:none" onchange="_handlePolicyFile(this)">
      </div>
      <div class="actions" style="margin-bottom:8px">
        <input type="search" id="policySearch" placeholder="搜索策略键/说明/加固项..." oninput="onPolicyFilterChange()" style="flex:1;max-width:280px">
        <label style="font-size:13px;color:#555;margin-left:10px"><input type="checkbox" id="policyOnlyChanged" onchange="onPolicyFilterChange()"> 只看已修改</label>
        <span id="policyCount" style="font-size:12px;color:#7f8c8d;margin-left:auto"></span>
        <span class="hint" style="font-size:12px;color:#7f8c8d;margin-left:10px">修改阈值即时生效于 check 判定</span>
      </div>
      <div id="policyTable"><div class="loading">加载中...</div></div>
    </div>
  </div>
  <div class="refresh-info">自动刷新: 每 30 秒</div>
</div>

<div class="toast" id="toast"></div>

<div class="modal" id="scheduleModal">
  <div class="modal-content">
    <h3>创建定时任务</h3>
    <!-- 快捷模板(0.1.1-11 功能优化): 一键填充常用场景 -->
    <div style="margin-bottom:12px;padding:8px;background:#f0fdf4;border-left:4px solid #27ae60;border-radius:4px;font-size:12px">
      <div style="color:#555;margin-bottom:6px">⚡ 快捷模板(点击填充):</div>
      <button class="btn btn-sm" onclick="applyScheduleTemplate('cancel-1h')" title="1 小时后取消全部加固(临时试用回滚)">1小时后取消</button>
      <button class="btn btn-sm" onclick="applyScheduleTemplate('cancel-30m')" title="30 分钟后取消全部加固(快速临时试用)">30分钟后取消</button>
      <button class="btn btn-sm" onclick="applyScheduleTemplate('cancel-4h')" title="4 小时后取消全部加固(较长时间临时试用)">4小时后取消</button>
      <button class="btn btn-sm" onclick="applyScheduleTemplate('restore-daily')" title="每天 2 点全量恢复加固(每日自动巡检)">每日2点巡检</button>
      <button class="btn btn-sm" onclick="applyScheduleTemplate('restore-6h')" title="每 6 小时全量恢复加固(高频巡检, 首次立即)">每6小时巡检</button>
      <button class="btn btn-sm" onclick="applyScheduleTemplate('restore-weekly')" title="每周日 3 点全量恢复加固(每周自动巡检)">每周巡检</button>
      <button class="btn btn-sm" onclick="applyScheduleTemplate('restore-weekend')" title="每周六 3 点全量恢复加固(周末巡检, 工作日不打扰)">周末巡检</button>
    </div>
    <div class="form-group">
      <label>动作类型</label>
      <select id="schedAction">
        <option value="cancel">取消加固(cancel)</option>
        <option value="restore">恢复加固(restore)</option>
      </select>
    </div>
    <div class="form-group">
      <label>加固项 ID(逗号分隔, 空表示全部)</label>
      <input id="schedIds" placeholder="如: 1,4,7">
    </div>
    <div class="form-group">
      <label>延迟执行(秒, 0 表示立即)</label>
      <input id="schedDelay" type="number" value="60" oninput="_updateSchedulePreview()">
    </div>
    <div class="form-group">
      <label>重复间隔(秒, 0 表示一次性)</label>
      <input id="schedRepeat" type="number" value="0" oninput="_updateSchedulePreview()">
    </div>
    <div id="schedPreview" style="font-size:12px;color:#7f8c8d;margin:-6px 0 10px 2px"></div>
    <div style="display:flex;gap:10px;justify-content:flex-end">
      <button class="btn" onclick="hideScheduleModal()">取消</button>
      <button class="btn btn-primary" onclick="createSchedule()">创建</button>
    </div>
  </div>
</div>

<div class="modal" id="genericModal">
  <div class="modal-content" style="max-width:700px">
    <h3 id="modalTitle"></h3>
    <div id="modalBody" style="max-height:500px;overflow:auto"></div>
    <div style="display:flex;justify-content:flex-end;margin-top:15px">
      <button class="btn" onclick="hideModal()">关闭</button>
    </div>
  </div>
</div>

<script>
// HTML 转义(存储型 XSS 防护): 后端可控数据(服务名/进程命令行/日志/
// cron 命令/分组名/快照 ID/告警内容)拼入 innerHTML 前必须转义;
// 系统对象名可被本地用户构造(如名为 <img onerror=...> 的服务/进程),
// 不转义则管理员打开面板即以其会话执行脚本
function esc(s) {
  if (s === null || s === undefined) return '';
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
// JS 字符串字面量转义(嵌入 onclick 等事件属性的字符串参数):
// 防服务名含引号时断出字符串上下文执行注入代码
function escJs(s) {
  if (s === null || s === undefined) return '';
  return String(s).replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/"/g, '\\"')
    .replace(/</g, '\\x3c').replace(/>/g, '\\x3e');
}

let allItems = [];
let itemState = { page: 1, pageSize: 50, search: '', severity: '', status: '', onlyFail: false, onlyFav: false };
let _searchTimer = null;

function onItemFilterChange() {
  // 搜索防抖(300ms), 避免每次按键都重渲染; 其他过滤立即生效
  clearTimeout(_searchTimer);
  _searchTimer = setTimeout(() => {
    itemState.search = document.getElementById('itemSearch').value.toLowerCase();
    itemState.severity = document.getElementById('itemSeverity').value;
    itemState.status = document.getElementById('itemStatus') ? document.getElementById('itemStatus').value : '';
    itemState.onlyFail = document.getElementById('itemOnlyFail').checked;
    itemState.onlyFav = document.getElementById('itemOnlyFav') ? document.getElementById('itemOnlyFav').checked : false;
    itemState.page = 1;
    renderItems(allItems);
  }, 300);
}

// ============ #12 可用性增强: 加固项收藏/置顶 ============
// 纯前端 localStorage 持久化(无需后端改动): 收藏状态跨会话保留,
// 收藏项在列表中自动置顶, 可配合"只看收藏"快速定位重点关注项。
const _FAV_KEY = 'sb_item_favorites';

function _loadFavorites() {
  try {
    const raw = localStorage.getItem(_FAV_KEY);
    return raw ? new Set(JSON.parse(raw)) : new Set();
  } catch (e) {
    return new Set();
  }
}

function _saveFavorites(favSet) {
  try {
    localStorage.setItem(_FAV_KEY, JSON.stringify(Array.from(favSet)));
  } catch (e) {
    // localStorage 满/禁用时静默降级(收藏仅当前会话有效)
  }
}

function toggleFavorite(id) {
  const favs = _loadFavorites();
  if (favs.has(id)) {
    favs.delete(id);
  } else {
    favs.add(id);
  }
  _saveFavorites(favs);
  renderItems(allItems);
}

function onItemPageSizeChange() {
  itemState.pageSize = parseInt(document.getElementById('itemPageSize').value);
  itemState.page = 1;
  renderItems(allItems);
}

function itemPage(delta) {
  const total = filteredItems().length;
  const pages = Math.max(1, Math.ceil(total / itemState.pageSize));
  itemState.page = Math.min(pages, Math.max(1, itemState.page + delta));
  renderItems(allItems);
}

function filteredItems() {
  const favs = _loadFavorites();
  const filtered = allItems.filter(it => {
    if (itemState.severity && it.severity !== itemState.severity) return false;
    if (itemState.onlyFail && it.satisfied === true) return false;
    // 状态过滤(#2 可用性增强): failed(未通过)/satisfied(已满足)/unknown(未检测)
    if (itemState.status === 'failed' && it.satisfied !== false) return false;
    if (itemState.status === 'satisfied' && it.satisfied !== true) return false;
    if (itemState.status === 'unknown' && it.satisfied !== undefined && it.satisfied !== null) return false;
    // #12: 只看收藏
    if (itemState.onlyFav && !favs.has(it.id)) return false;
    if (itemState.search) {
      const hay = (it.id + ' ' + (it.description || '')).toLowerCase();
      if (hay.indexOf(itemState.search) < 0) return false;
    }
    return true;
  });
  // #12: 收藏项自动置顶(收藏在前, 其余按原顺序)
  filtered.sort((a, b) => {
    const fa = favs.has(a.id) ? 0 : 1;
    const fb = favs.has(b.id) ? 0 : 1;
    if (fa !== fb) return fa - fb;
    return a.id - b.id;
  });
  return filtered;
}

// #1 可用性增强: 一键加固当前过滤出的全部未通过项(自动跳过危险项 22/23,
// 与 runFixSelected 共用 doFix 统一流程(含 409 风险确认))
function runFixAllFailed() {
  const failed = filteredItems().filter(it => it.satisfied === false).map(it => it.id);
  if (failed.length === 0) {
    showToast('当前过滤结果无未通过项(先点"检测全部"获取最新状态)', 'error');
    return;
  }
  if (!confirm('确定一键加固当前过滤出的 ' + failed.length + ' 个未通过项吗?\n(自动跳过危险项 22/23, 将自动创建快照)')) return;
  doFix({ids: failed, parallel: document.getElementById('parallelFix')?.checked || false});
}


function showToast(msg, type) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast ' + (type || 'info');
  t.style.display = 'block';
  setTimeout(() => t.style.display = 'none', 3000);
}

// ============ 长期 token 存储与注入(0.1.1-12 浏览器授权) ============
// 长期 token 存 localStorage(30 天滑动续期, 重启浏览器不失效);
// api() 优先带 Authorization: ***(长期 token), 回退同源 Cookie(8h 会话)。
const _AUTH_TOKEN_KEY = 'sb_long_token';
const _AUTH_USER_KEY = 'sb_auth_user';

function _getLongToken() {
  try { return localStorage.getItem(_AUTH_TOKEN_KEY) || ''; } catch (e) { return ''; }
}

function _setLongToken(token, username) {
  try {
    if (token) {
      localStorage.setItem(_AUTH_TOKEN_KEY, token);
      if (username) localStorage.setItem(_AUTH_USER_KEY, username);
    } else {
      localStorage.removeItem(_AUTH_TOKEN_KEY);
      localStorage.removeItem(_AUTH_USER_KEY);
    }
  } catch (e) { /* localStorage 满/禁用时静默降级(只用 Cookie 会话) */ }
}

function api(path, opts) {
  opts = opts || {};
  // 统一带凭证(同源 Cookie sb_token 登录会话)
  opts.credentials = 'same-origin';
  // CSRF 防护头(服务端校验写操作必须带): 跨站请求无法附加自定义头
  opts.headers = opts.headers || {};
  opts.headers['X-Requested-With'] = 'XMLHttpRequest';
  // 长期 token 优先(0.1.1-12 浏览器授权): 有则带 Authorization header,
  // 服务端 _check_auth 先查 _SESSIONS 再查 _LONG_TOKENS(回退兼容)
  const longToken = _getLongToken();
  if (longToken && !opts.headers['Authorization']) {
    opts.headers['Authorization'] = 'Bearer ' + longToken;
  }
  return fetch(path, opts).then(r => {
    // 401 未登录: 显示登录覆盖层, 登录成功后重试当前请求
    if (r.status === 401) {
      return r.json().then(d => {
        if (d.need_login) {
          // 长期 token 失效(被吊销/过期): 清除本地存储, 避免带着坏 token 反复 401
          if (longToken) _setLongToken('');
          showLoginOverlay();
          return Promise.reject({need_login: true});
        }
        return Promise.reject(d);
      });
    }
    return r.json();
  });
}

// 登录覆盖层: 未登录时全屏显示登录框(必须使用系统管理员账户登录才能进入)
function showLoginOverlay() {
  let overlay = document.getElementById('loginOverlay');
  if (!overlay) {
    overlay = document.createElement('div');
    overlay.id = 'loginOverlay';
    overlay.className = 'login-overlay';
    document.body.appendChild(overlay);
  }
  overlay.innerHTML = '<div class="login-box">' +
    '<div class="login-icon">🛡️</div>' +
    '<h2>security-baseline</h2>' +
    '<p class="login-hint">请使用系统管理员账户登录</p>' +
    '<div class="form-group"><label>用户名</label><input id="loginUser" autocomplete="username" placeholder="admin"></div>' +
    '<div class="form-group"><label>密码</label><input id="loginPass" type="password" autocomplete="current-password" placeholder="密码"></div>' +
    '<div id="loginError" class="login-error"></div>' +
    '<button class="btn btn-primary login-btn" onclick="doLogin()">登 录</button>' +
    // 授权登录区(0.1.1-12 功能拓展, 学 openclaw 免密授权): 复制命令到 root 终端
    // 执行拿一次性授权码, 粘贴回来点授权登录即进; 签发 30 天 token 后续免登录
    '<div style="margin-top:14px;border-top:1px solid #ecf0f1;padding-top:12px">' +
    '<div style="font-size:13px;color:#555;font-weight:600;margin-bottom:8px;text-align:center">授权登录(免密码, 推荐)</div>' +
    '<div style="font-size:12px;color:#7f8c8d;margin-bottom:6px">在服务器以 root 执行下面命令, 把输出的授权码粘贴到输入框:</div>' +
    '<code id="authorizeCmd" style="display:block;background:#2c3e50;color:#a9dfbf;padding:8px 10px;border-radius:4px;font-size:12px;word-break:break-all;cursor:pointer;margin-bottom:8px" onclick="_copyForgotCmd(this)" title="点击复制命令">security-baseline --mode web --authorize-code</code>' +
    '<div style="display:flex;gap:8px">' +
    '<input id="authCodeInput" type="text" autocomplete="off" placeholder="粘贴一次性授权码(5 分钟有效)" style="flex:1;padding:8px 10px;border:1px solid #dfe4ea;border-radius:4px;font-family:monospace;font-size:12px" onkeydown="if(event.key===\'Enter\')doAuthorize()">' +
    '<button class="btn btn-success" onclick="doAuthorize()" style="white-space:nowrap">授权登录</button>' +
    '</div>' +
    '<div id="authorizeError" style="color:#c0392b;font-size:12px;margin-top:6px;min-height:16px"></div>' +
    '<div style="font-size:11px;color:#95a5a6;margin-top:6px">授权码一次性使用, 5 分钟过期; 登录后 30 天免登录(滑动续期)</div>' +
    '</div>' +
    // 忘记密码指引(0.1.1-12 功能拓展): 展示 CLI 重置命令, 默认折叠避免干扰;
    // 点击展开显示命令(用户复制到 root 终端执行即可重置, 无需改 users.json)
    '<div style="margin-top:14px;text-align:center">' +
    '<span onclick="document.getElementById(\'forgotPwdHint\').style.display=document.getElementById(\'forgotPwdHint\').style.display===\'none\'?\'block\':\'none\'" style="cursor:pointer;color:#7f8c8d;font-size:12px;text-decoration:underline">忘记密码?</span>' +
    '<div id="forgotPwdHint" style="display:none;margin-top:10px;background:#f8f9fa;border:1px solid #ecf0f1;border-radius:6px;padding:10px;text-align:left">' +
    '<div style="font-size:12px;color:#555;margin-bottom:6px">在服务器上以 root 执行以下命令重置密码:</div>' +
    '<code id="forgotPwdCmd" style="display:block;background:#2c3e50;color:#a9dfbf;padding:8px 10px;border-radius:4px;font-size:12px;word-break:break-all;cursor:pointer" onclick="_copyForgotCmd(this)" title="点击复制命令">security-baseline --mode set-password --opt admin</code>' +
    '<div style="font-size:11px;color:#95a5a6;margin-top:6px">按提示输入新密码(至少 8 位), 立即生效; 或一次性指定: <code style="background:#eee;padding:1px 4px;border-radius:3px">--opt admin:新密码</code></div>' +
    '</div></div>' +
    '</div>';
  overlay.style.display = 'flex';
  // 回车提交登录
  document.getElementById('loginPass').onkeydown = (e) => { if (e.key === 'Enter') doLogin(); };
  setTimeout(() => document.getElementById('loginUser').focus(), 100);
}

// 授权登录(0.1.1-12 功能拓展, 学 openclaw 免密授权): 验证粘贴的授权码,
// 换 30 天长期 token 存 localStorage, 进入面板(后续免登录)
function doAuthorize() {
  const codeEl = document.getElementById('authCodeInput');
  const errEl = document.getElementById('authorizeError');
  const code = (codeEl.value || '').trim();
  if (!code) { errEl.textContent = '请粘贴授权码'; codeEl.focus(); return; }
  errEl.textContent = '验证中...';
  fetch('/api/auth/authorize?code=' + encodeURIComponent(code), {
    credentials: 'same-origin'
  }).then(r => r.json()).then(d => {
    if (d.success && d.token) {
      _setLongToken(d.token, d.username);
      // 隐藏登录浮层, 记录当前用户, 刷新主页数据(与密码登录同款收尾)
      document.getElementById('loginOverlay').style.display = 'none';
      currentUser = d.username;
      updateUserBadge();
      loadStatus();
      loadItems();
      showToast('✓ ' + (d.message || '授权成功'), 'success');
    } else {
      errEl.textContent = d.error || '授权码无效/已过期/已使用';
      codeEl.value = '';
      codeEl.focus();
    }
  }).catch(() => {
    errEl.textContent = '授权请求失败, 请检查网络';
  });
}

// 忘记密码命令复制(0.1.1-12 功能拓展): 点击命令复制到剪贴板
function _copyForgotCmd(el) {
  const text = el.textContent;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => {
      el.style.background = '#27ae60';
      setTimeout(() => { el.style.background = '#2c3e50'; }, 600);
    }).catch(() => {});
  }
}

function doLogin() {
  const username = document.getElementById('loginUser').value.trim();
  const password = document.getElementById('loginPass').value;
  const errEl = document.getElementById('loginError');
  if (!username || !password) { errEl.textContent = '请输入用户名和密码'; return; }
  errEl.textContent = '登录中...';
  fetch('/api/login', {method: 'POST', headers: {'Content-Type': 'application/json'},
    credentials: 'same-origin',
    body: JSON.stringify({username: username, password: password})}).then(r => r.json()).then(d => {
    if (d.success) {
      // 登录成功: 隐藏覆盖层, 记录当前用户, 刷新主页数据
      document.getElementById('loginOverlay').style.display = 'none';
      currentUser = d.username;
      // 存 30 天长期 token(0.1.1-12 浏览器授权): 密码登录也享"后续免登录",
      // localStorage 持久化, 重启浏览器不失效; 后续 api() 自动带 Authorization
      if (d.long_token) _setLongToken(d.long_token, d.username);
      updateUserBadge();
      if (d.must_change_password) {
        showChangePasswordModal(d.username);
      }
      loadStatus();
      loadItems();
      showToast('登录成功, 欢迎 ' + d.username + (d.long_token ? '(30 天免登录已启用)' : ''), 'success');
    } else {
      errEl.textContent = d.error || '用户名或密码错误';
      document.getElementById('loginPass').value = '';
      document.getElementById('loginPass').focus();
    }
  }).catch(() => {
    errEl.textContent = '登录请求失败, 请检查网络';
  });
}

function doLogout() {
  if (!confirm('确定登出吗?(将同时吊销 30 天免登录 token)')) return;
  fetch('/api/logout', {method: 'POST', credentials: 'same-origin'}).then(() => {
    // 清除长期 token(0.1.1-12 浏览器授权): 登出必须同时吊销免登录凭证,
    // 否则 localStorage 里的长期 token 仍能调用 API(违背登出语义)
    _setLongToken('');
    currentUser = null;
    showLoginOverlay();
  });
}

let currentUser = null;

function updateUserBadge() {
  const badge = document.getElementById('userBadge');
  if (badge && currentUser) {
    badge.innerHTML = '👤 ' + esc(currentUser) + ' <a href="javascript:void(0)" onclick="doLogout()" style="color:#3498db;margin-left:8px">登出</a>';
    badge.style.display = 'inline-block';
  }
}

// 检查当前登录状态(页面加载时): 已登录显示用户徽章, 未登录显示登录覆盖层
function checkLoginStatus() {
  // 长期 token 优先(0.1.1-12 浏览器授权): 有则带 Authorization header,
  // 刷新页面时用长期 token 自动登录(不再依赖 8h Cookie 会话, 刷新不失效);
  // 无长期 token 回退 Cookie 会话(same-origin)。
  const headers = {};
  const longToken = _getLongToken();
  if (longToken) headers['Authorization'] = 'Bearer ' + longToken;
  fetch('/api/current-user', {credentials: 'same-origin', headers: headers}).then(r => {
    if (r.status === 401) {
      // 长期 token 失效(被吊销/过期): 清除本地存储, 避免带着坏 token 反复 401
      if (longToken) _setLongToken('');
      showLoginOverlay();
      return;
    }
    return r.json().then(d => {
      currentUser = d.username;
      updateUserBadge();
    });
  }).catch(() => showLoginOverlay());
}

function showChangePasswordModal(username) {
  let html = '<h3>首次登录请修改密码</h3>' +
    '<p style="color:#e67e22;font-size:13px">默认管理员密码仅用于首次登录, 请立即修改为自定义强密码(至少 8 位)</p>' +
    '<div class="form-group"><label>旧密码</label><input id="cpOld" type="password"></div>' +
    '<div class="form-group"><label>新密码</label><input id="cpNew" type="password"></div>' +
    '<div class="form-group"><label>确认新密码</label><input id="cpNew2" type="password"></div>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end">' +
    '<button class="btn btn-primary" onclick="doChangePassword(\'' + username + '\')">修改密码</button></div>';
  showModal('修改密码', html);
}

function doChangePassword(username) {
  const oldP = document.getElementById('cpOld').value;
  const newP = document.getElementById('cpNew').value;
  const newP2 = document.getElementById('cpNew2').value;
  if (newP !== newP2) { showToast('两次输入的新密码不一致', 'error'); return; }
  if (newP.length < 8) { showToast('新密码至少 8 位', 'error'); return; }
  fetch('/api/users/change-password', {method: 'POST', headers: {'Content-Type': 'application/json'},
    credentials: 'same-origin',
    body: JSON.stringify({username: username, old_password: oldP, new_password: newP})}).then(r => r.json()).then(d => {
    if (d.success) {
      hideModal();
      showToast('密码已修改, 请用新密码重新登录', 'success');
      doLogout();
    } else {
      showToast(d.error || '修改失败', 'error');
    }
  });
}

function loadStatus() {
  api('/api/status').then(d => {
    document.getElementById('statTotal').textContent = d.total;
    document.getElementById('statPassed').textContent = d.passed;
    document.getElementById('statFailed').textContent = d.failed;
    document.getElementById('statHigh').textContent = d.by_severity.high.failed;
    document.getElementById('lastUpdate').textContent = '最后更新: ' + d.ts;
    // 精简模式标记(lean_mode=true 时 header 显示, 只加载最初 22 个内置项)
    document.getElementById('leanBadge').style.display = d.lean_mode ? 'inline-block' : 'none';
    // #9 可用性增强: 健康评分(加权通过率, high×3/medium×2/low×1)
    _renderHealthScore(d);
  });
}

// 健康评分: 高危权重最高, 避免"高危全挂但低危全过"掩盖真实风险
let _lastHealthData = null;
function _computeHealthScore(d) {
  const sev = d.by_severity || {};
  const weights = {high: 3, medium: 2, low: 1};
  let weightTotal = 0, weightPassed = 0;
  Object.keys(weights).forEach(k => {
    const t = (sev[k] && sev[k].total) || 0;
    const f = (sev[k] && sev[k].failed) || 0;
    weightTotal += t * weights[k];
    weightPassed += (t - f) * weights[k];
  });
  if (weightTotal === 0) return 100;
  return Math.round(weightPassed * 100 / weightTotal);
}

function _renderHealthScore(d) {
  const score = _computeHealthScore(d);
  _lastHealthData = d;
  const el = document.getElementById('statHealth');
  const card = document.getElementById('healthCard');
  if (!el || !card) return;
  el.textContent = score;
  // ≥90 优秀绿 / ≥70 良好蓝 / ≥50 一般黄 / <50 危险红
  let color = '#c0392b', bg = '#fdf2f0';
  if (score >= 90) { color = '#27ae60'; bg = '#f0fdf4'; }
  else if (score >= 70) { color = '#2980b9'; bg = '#eff6fd'; }
  else if (score >= 50) { color = '#e67e22'; bg = '#fdf8f0'; }
  el.style.color = color;
  card.style.background = bg;
  card.style.borderLeft = '4px solid ' + color;
  // 记录健康分历史(0.1.1-11 功能优化: 趋势图用, localStorage 存最近 50 点)
  _recordHealthHistory(score);
}

// 健康评分历史记录与趋势图(0.1.1-11 功能优化)
const _HEALTH_HISTORY_KEY = '***';
const _HEALTH_HISTORY_MAX = 50;

function _recordHealthHistory(score) {
  try {
    const raw = localStorage.getItem(_HEALTH_HISTORY_KEY);
    const history = raw ? JSON.parse(raw) : [];
    history.push({ts: Date.now(), score: score});
    // 只保留最近 N 点(防 localStorage 膨胀)
    const trimmed = history.slice(-_HEALTH_HISTORY_MAX);
    localStorage.setItem(_HEALTH_HISTORY_KEY, JSON.stringify(trimmed));
  } catch (e) {
    // localStorage 满/禁用时静默降级(趋势图仅当前会话有效)
  }
}

function _getHealthHistory() {
  try {
    const raw = localStorage.getItem(_HEALTH_HISTORY_KEY);
    return raw ? JSON.parse(raw) : [];
  } catch (e) {
    return [];
  }
}

// 健康评分趋势图(纯 SVG 折线图, 无第三方图表库)
function renderHealthTrend() {
  const history = _getHealthHistory();
  if (history.length < 2) {
    return '<div class="hint" style="color:#95a5a6;padding:1.5em;text-align:center">(趋势数据积累中, 至少 2 个采样点后显示; 当前 ' + history.length + ' 点)</div>';
  }
  const width = 760;
  const height = 160;
  const padding = {top: 15, right: 40, bottom: 25, left: 40};
  const chartW = width - padding.left - padding.right;
  const chartH = height - padding.top - padding.bottom;
  const n = history.length;
  const xStep = n > 1 ? chartW / (n - 1) : chartW;
  function toX(i) { return padding.left + i * xStep; }
  function toY(v) { return padding.top + chartH - (Math.min(Math.max(v, 0), 100) / 100) * chartH; }
  // 折线路径(健康分 0~100)
  let d = 'M ' + toX(0) + ' ' + toY(history[0].score);
  for (let i = 1; i < n; i++) {
    d += ' L ' + toX(i) + ' ' + toY(history[i].score);
  }
  // Y 轴刻度(0/25/50/75/100) + 区间背景(90+ 绿, 70+ 蓝, 50+ 黄, <50 红)
  let yAxis = '';
  const zones = [
    {v: 90, color: '#27ae60', label: '优秀'},
    {v: 70, color: '#2980b9', label: '良好'},
    {v: 50, color: '#e67e22', label: '一般'},
  ];
  for (let v = 0; v <= 100; v += 25) {
    const y = toY(v);
    yAxis += '<line x1="' + padding.left + '" y1="' + y + '" x2="' + (width - padding.right) + '" y2="' + y + '" stroke="#ecf0f1" stroke-width="1"/>' +
      '<text x="' + (padding.left - 6) + '" y="' + (y + 4) + '" font-size="10" fill="#95a5a6" text-anchor="end">' + v + '</text>';
  }
  // 区间标记线(90/70/50 阈值虚线)
  zones.forEach(z => {
    const y = toY(z.v);
    yAxis += '<line x1="' + padding.left + '" y1="' + y + '" x2="' + (width - padding.right) + '" y2="' + y + '" stroke="' + z.color + '" stroke-width="1" stroke-dasharray="4,3" opacity="0.4"/>';
  });
  // X 轴时间标签(首/尾 2 个, 显示月-日 时:分)
  let xAxis = '';
  [0, n - 1].forEach(i => {
    if (i < n && history[i]) {
      const dt = new Date(history[i].ts);
      const label = (dt.getMonth() + 1) + '-' + dt.getDate() + ' ' +
        String(dt.getHours()).padStart(2, '0') + ':' + String(dt.getMinutes()).padStart(2, '0');
      const x = toX(i);
      const anchor = i === 0 ? 'start' : 'end';
      xAxis += '<text x="' + x + '" y="' + (height - 8) + '" font-size="10" fill="#95a5a6" text-anchor="' + anchor + '">' + label + '</text>';
    }
  });
  // 最新值端点标记
  const lastScore = history[n - 1].score;
  const lastColor = lastScore >= 90 ? '#27ae60' : lastScore >= 70 ? '#2980b9' : lastScore >= 50 ? '#e67e22' : '#c0392b';
  const lastPoint = '<circle cx="' + toX(n - 1) + '" cy="' + toY(lastScore) + '" r="4" fill="' + lastColor + '"/>' +
    '<text x="' + (toX(n - 1) - 6) + '" y="' + (toY(lastScore) - 8) + '" font-size="11" fill="' + lastColor + '" font-weight="700" text-anchor="end">' + lastScore + '</text>';
  // 统计(最高/最低/平均/当前)
  const scores = history.map(h => h.score);
  const maxScore = Math.max(...scores);
  const minScore = Math.min(...scores);
  const avgScore = Math.round(scores.reduce((a, b) => a + b, 0) / scores.length);
  const trend = lastScore - history[0].score;
  const trendText = trend > 0 ? '↑ +' + trend : trend < 0 ? '↓ ' + trend : '→ 持平';
  const trendColor = trend > 0 ? '#27ae60' : trend < 0 ? '#c0392b' : '#7f8c8d';
  const svg = '<svg width="' + width + '" height="' + height + '" style="background:#fff;border-radius:6px">' +
    yAxis + xAxis +
    '<path d="' + d + '" fill="none" stroke="#3498db" stroke-width="2"/>' +
    lastPoint +
    '</svg>';
  const stats = '<div style="display:flex;gap:16px;font-size:12px;color:#7f8c8d;margin-top:6px;flex-wrap:wrap">' +
    '<span>当前: <b style="color:' + lastColor + '">' + lastScore + '</b></span>' +
    '<span>平均: ' + avgScore + '</span>' +
    '<span>最高: ' + maxScore + '</span>' +
    '<span>最低: ' + minScore + '</span>' +
    '<span>趋势: <b style="color:' + trendColor + '">' + trendText + '</b></span>' +
    '<span style="margin-left:auto">' + n + ' 个采样点</span></div>';
  return svg + stats;
}

function showHealthDetail() {
  if (!_lastHealthData) { showToast('健康评分数据尚未加载', 'error'); return; }
  const d = _lastHealthData;
  const sev = d.by_severity || {};
  const score = _computeHealthScore(d);
  const level = score >= 90 ? '优秀' : score >= 70 ? '良好' : score >= 50 ? '一般' : '危险';
  // 健康评分趋势图(0.1.1-11 功能优化): 历史趋势 + 统计
  const trendHtml = '<h4 style="margin:16px 0 8px">健康评分趋势</h4>' + renderHealthTrend();
  const rows = ['high', 'medium', 'low'].map(k => {
    const names = {high: '高危', medium: '中危', low: '低危'};
    const weights = {high: 3, medium: 2, low: 1};
    const t = (sev[k] && sev[k].total) || 0;
    const f = (sev[k] && sev[k].failed) || 0;
    return '<tr><td>' + names[k] + '</td><td>' + t + '</td><td style="color:' +
      (f > 0 ? '#c0392b' : '#27ae60') + '">' + f + '</td><td>×' + weights[k] + '</td></tr>';
  }).join('');
  let suggestion = '';
  if ((sev.high && sev.high.failed > 0)) {
    suggestion = '优先修复 <b style="color:#c0392b">' + sev.high.failed + ' 个高危未过项</b>(权重最高, 修复后评分提升最大)。';
  } else if ((sev.medium && sev.medium.failed > 0)) {
    suggestion = '高危全部通过, 可继续处理 ' + sev.medium.failed + ' 个中危项。';
  } else if ((sev.low && sev.low.failed > 0)) {
    suggestion = '仅剩 ' + sev.low.failed + ' 个低危项, 安全状态良好。';
  } else {
    suggestion = '🎉 所有加固项均已通过, 系统处于最佳安全状态。';
  }
  const html = '<div style="text-align:center;margin-bottom:16px">' +
    '<div style="font-size:56px;font-weight:700;color:' + document.getElementById('statHealth').style.color + '">' + score + '</div>' +
    '<div style="font-size:15px;color:#7f8c8d">健康评分 · ' + level + '</div></div>' +
    '<table><thead><tr><th>危害等级</th><th>总项数</th><th>未通过</th><th>权重</th></tr></thead><tbody>' + rows + '</tbody></table>' +
    '<p style="margin-top:14px;font-size:13px;color:#555">评分公式: 加权通过率 = Σ(通过项×权重) / Σ(总项×权重)，高危×3 / 中危×2 / 低危×1。</p>' +
    '<p style="margin-top:8px;font-size:13px">' + suggestion + '</p>' +
    trendHtml;  // 0.1.1-11 功能优化: 健康评分趋势图
  showModal('健康评分详情', html);
}

function loadItems() {
  api('/api/items').then(d => {
    allItems = d.items;
    renderItems(d.items);
  });
}

function renderItems(items) {
  const filtered = filteredItems();
  const total = filtered.length;
  const pageSize = itemState.pageSize;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  if (itemState.page > pages) itemState.page = pages;
  const start = (itemState.page - 1) * pageSize;
  const pageItems = filtered.slice(start, start + pageSize);
  const favs = _loadFavorites();

  let html = '<table><thead><tr><th><input type="checkbox" id="selectAll" onchange="toggleAll(this)"></th>' +
    '<th></th><th>编号</th><th>加固项</th><th>危害</th><th>类型</th><th>状态</th><th>操作</th></tr></thead><tbody>';
  if (pageItems.length === 0) {
    html += '<tr><td colspan="8" style="text-align:center;color:#95a5a6;padding:2em">无匹配项</td></tr>';
  }
  pageItems.forEach(it => {
    const statusBadge = it.satisfied === true ? '<span class="badge ok">满足</span>'
      : it.satisfied === false ? '<span class="badge fail">未通过</span>'
      : '<span style="color:#95a5a6">-</span>';
    // #12: 收藏星标(已收藏黄星/未收藏灰星, 点击切换)
    const isFav = favs.has(it.id);
    const starBtn = '<span onclick="toggleFavorite(' + it.id + ')" title="' +
      (isFav ? '取消收藏' : '收藏(置顶显示)') + '" style="cursor:pointer;font-size:16px;' +
      (isFav ? 'color:#f39c12' : 'color:#bdc3c7') + '">' + (isFav ? '★' : '☆') + '</span>';
    // 详情改内联展开(0.1.1-12 功能拓展): 点击详情在当前行下方展开折叠区,
    // 不弹窗不离开当前页; 内联行默认隐藏, 点详情切换显隐并渲染分区折叠
    html += '<tr>' +
      '<td><input type="checkbox" class="item-check" data-id="' + it.id + '"></td>' +
      '<td style="text-align:center">' + starBtn + '</td>' +
      '<td>' + it.id + '</td>' +
      '<td>' + esc(it.description) + '</td>' +
      '<td><span class="badge ' + esc(it.severity) + '">' + esc(it.severity) + '</span></td>' +
      '<td>' + (it.type === 'declarative' ? '声明式' : '内置') + '</td>' +
      '<td>' + statusBadge + '</td>' +
      '<td>' +
      '<button class="btn btn-primary btn-sm" id="itemDetailBtn-' + it.id + '" onclick="toggleItemDetail(' + it.id + ')" title="展开/收起详细描述(修改内容/文件/潜在影响)">详情 ▾</button> ' +
      '<button class="btn btn-success btn-sm" onclick="confirmFixItem(' + it.id + ')">加固</button> ' +
      '<button class="btn btn-warning btn-sm" onclick="recoverItem(' + it.id + ')">恢复</button></td>' +
      '</tr>' +
      // 内联详情行: 默认隐藏, 内容按 id 缓存避免重复拉取, 点详情时渲染
      '<tr id="itemDetail-' + it.id + '" style="display:none"><td colspan="8" style="padding:0 8px;background:#fafbfc"></td></tr>';
  });
  html += '</tbody></table>';
  document.getElementById('itemsTable').innerHTML = html;
  document.getElementById('itemCount').textContent = '共 ' + total + ' 项' +
    (favs.size > 0 ? ' (⭐ 已收藏 ' + favs.size + ' 项)' : '');
  document.getElementById('itemPageInfo').textContent = itemState.page + ' / ' + pages;
}

function toggleAll(cb) {
  document.querySelectorAll('.item-check').forEach(c => c.checked = cb.checked);
}

function getSelectedIds() {
  const ids = [];
  document.querySelectorAll('.item-check:checked').forEach(c => ids.push(parseInt(c.dataset.id)));
  return ids;
}

// ============ 报告下载与验证(防篡改签名) ============

// 下载报告(带防篡改签名, 浏览器触发附件下载)
function downloadReport(fmt) {
  showToast('正在生成报告(带防篡改签名)...', 'info');
  fetch('/api/report/download?fmt=' + fmt, {credentials: 'same-origin'}).then(r => {
    if (r.status !== 200) {
      return r.json().then(d => { showToast(d.error || '生成报告失败', 'error'); });
    }
    const signed = r.headers.get('X-Report-Signed') === 'true';
    const sigPrefix = r.headers.get('X-Report-Signature') || '';
    const sigTs = r.headers.get('X-Report-Signature-Ts') || '';
    const sigHost = r.headers.get('X-Report-Signature-Hostname') || '';
    return r.text().then(content => {
      const blob = new Blob([content], {type: fmt === 'json' ? 'application/json' : 'text/html'});
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      const ts = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
      a.download = 'security-baseline-report-' + ts + '.' + fmt;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      const badge = document.getElementById('reportSignBadge');
      if (signed && badge) {
        badge.style.display = 'inline-block';
        badge.title = '报告已嵌入 HMAC-SHA256 防篡改签名\n签名前缀: ' + sigPrefix + '\n时间: ' + sigTs + '\n主机: ' + sigHost;
      }
      showToast('报告已下载(带防篡改签名 ' + sigPrefix + ')', 'success');
    });
  }).catch(e => {
    if (e && e.need_login) return;
    showToast('下载报告失败: ' + (e.message || e), 'error');
  });
}

// 验证报告防篡改签名弹窗(粘贴报告内容验证完整性)
function showVerifyReportModal() {
  let html = '<h3>验证报告防篡改签名</h3>' +
    '<p style="color:#7f8c8d;font-size:13px">粘贴基线扫描报告内容(HTML 或 JSON), 验证 HMAC-SHA256 签名是否匹配(报告未被篡改)</p>' +
    '<div class="form-group"><label>报告格式</label><select id="vrFmt"><option value="html">HTML</option><option value="json">JSON</option></select></div>' +
    '<div class="form-group"><label>报告内容</label><textarea id="vrContent" rows="10" style="width:100%;font-family:monospace;font-size:12px" placeholder="粘贴报告内容..."></textarea></div>' +
    '<div id="vrResult" style="min-height:40px;margin:10px 0"></div>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end">' +
    '<button class="btn" onclick="hideModal()">关闭</button>' +
    '<button class="btn btn-primary" onclick="verifyReport()">验证签名</button></div>';
  showModal('验证报告防篡改签名', html);
}

function verifyReport() {
  const fmt = document.getElementById('vrFmt').value;
  const content = document.getElementById('vrContent').value;
  const resultEl = document.getElementById('vrResult');
  if (!content.trim()) { showToast('请粘贴报告内容', 'error'); return; }
  resultEl.innerHTML = '<div class="loading">验证中...</div>';
  api('/api/report/verify', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({content: content, fmt: fmt})}).then(d => {
    if (d.error) { resultEl.innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    if (d.valid) {
      resultEl.innerHTML = '<div style="background:#d4edda;color:#155724;padding:12px;border-radius:6px;border-left:4px solid #27ae60">' +
        '<b>✓ 签名验证通过</b><br>' + d.message +
        (d.signature_prefix ? '<br><small>签名前缀: ' + d.signature_prefix + '</small>' : '') +
        (d.ts ? '<br><small>时间: ' + d.ts + '</small>' : '') +
        (d.hostname ? '<br><small>主机: ' + d.hostname + '</small>' : '') + '</div>';
    } else {
      resultEl.innerHTML = '<div style="background:#f8d7da;color:#721c24;padding:12px;border-radius:6px;border-left:4px solid #c0392b">' +
        '<b>✗ 签名验证失败</b><br>' + d.message + '</div>';
    }
  }).catch(e => {
    if (e && e.need_login) return;
    resultEl.innerHTML = '<div class="error">验证请求失败</div>';
  });
}

function runCheck() {
  showToast('正在检测...', 'info');
  api('/api/check', {method: 'POST'}).then(d => {
    showToast('检测完成: ' + d.passed + ' 通过 / ' + d.failed + ' 未通过', 'success');
    // check 结果状态写回 allItems(让'只看未通过'与状态列生效, 数据源统一)
    const map = {};
    (d.results || []).forEach(r => map[r.id] = r.satisfied);
    allItems.forEach(it => { if (it.id in map) it.satisfied = map[it.id]; });
    renderItems(allItems);
  });
}

function renderCheckResults(results) {
  const map = {};
  results.forEach(r => map[r.id] = r);
  let html = '<table><thead><tr><th></th><th>编号</th><th>加固项</th><th>危害</th><th>状态</th></tr></thead><tbody>';
  results.forEach(r => {
    html += '<tr>' +
      '<td><input type="checkbox" class="item-check" data-id="' + r.id + '"></td>' +
      '<td>' + r.id + '</td>' +
      '<td>' + r.description + '</td>' +
      '<td><span class="badge ' + r.severity + '">' + r.severity + '</span></td>' +
      '<td><span class="badge ' + (r.satisfied ? 'ok' : 'fail') + '">' +
      (r.satisfied ? '满足' : '未通过') + '</span></td>' +
      '</tr>';
  });
  html += '</tbody></table>';
  document.getElementById('itemsTable').innerHTML = html;
}

// ============ 自定义加固模板(0.1.1-12 功能拓展) ============
// 勾选加固项 → 存为自定义模板; 模板管理(查看/编辑/删除/应用勾选)

// 读取当前勾选的加固项 ID 列表
function _getSelectedItemIds() {
  const ids = [];
  document.querySelectorAll('.item-check:checked').forEach(cb => {
    const id = parseInt(cb.dataset.id);
    if (id > 0) ids.push(id);
  });
  return ids;
}

// 存为模板弹窗: 列出选中项 + 输入模板名/描述
function showSaveTemplateModal() {
  const ids = _getSelectedItemIds();
  if (ids.length === 0) { showToast('请先勾选要保存的加固项', 'error'); return; }
  const idPreview = ids.slice(0, 12).join(', ') + (ids.length > 12 ? ' 等' : '');
  const html = '<h3>存为自定义模板</h3>' +
    '<p style="color:#7f8c8d;font-size:12px;margin-bottom:12px">已勾选 <b>' + ids.length + '</b> 个加固项(' + esc(idPreview) + '), 危险项 22/23 保存时自动剔除。模板可在"模板管理"中复用/编辑/删除。</p>' +
    '<div class="form-group"><label>模板名(必填, ≤64 字符, 中英文/数字/横线/下划线/空格)</label>' +
    '<input id="tplName" placeholder="例: 生产环境核心基线" style="width:100%" maxlength="64"></div>' +
    '<div class="form-group"><label>模板说明(可选, ≤200 字符)</label>' +
    '<input id="tplDesc" placeholder="例: 上线前必做的核心安全项" style="width:100%" maxlength="200"></div>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end;margin-top:10px">' +
    '<button class="btn" onclick="hideModal()">取消</button>' +
    '<button class="btn btn-primary" onclick="saveTemplate()">保存模板</button></div>';
  showModal('存为自定义模板', html);
}

function saveTemplate() {
  const ids = _getSelectedItemIds();
  const name = (document.getElementById('tplName').value || '').trim();
  const desc = (document.getElementById('tplDesc').value || '').trim();
  if (!name) { showToast('请输入模板名', 'error'); return; }
  if (ids.length === 0) { showToast('勾选项为空(可能在打开弹窗后被清除)', 'error'); return; }
  api('/api/templates/save', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({name: name, description: desc, items: ids})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) hideModal();
  });
}

// 模板管理弹窗: 列出内置+自定义模板, 自定义可编辑/删除, 点"应用"勾选对应项
function showTemplateManagerModal() {
  showModal('模板管理', '<div class="loading">加载中...</div>');
  api('/api/templates/custom').then(d => {
    if (d.error) { showModal('模板管理', '<div class="error">' + esc(d.error) + '</div>'); return; }
    const templates = d.templates || [];
    let html = '<p style="font-size:12px;color:#7f8c8d;margin-bottom:10px">内置模板(minimal/standard/strict)不可删; 自定义模板可编辑/删除。点"应用"把模板包含的项勾到加固项列表。</p>';
    if (templates.length === 0) {
      html += '<p style="color:#95a5a6;padding:2em;text-align:center">(暂无模板)</p>';
    } else {
      html += '<div style="max-height:400px;overflow-y:auto">';
      templates.forEach(t => {
        const builtinBadge = t.builtin
          ? '<span class="badge" style="background:#3498db;color:#fff;padding:2px 6px;border-radius:3px;font-size:11px">内置</span>'
          : '<span class="badge" style="background:#27ae60;color:#fff;padding:2px 6px;border-radius:3px;font-size:11px">自定义</span>';
        const editBtns = t.builtin ? '' :
          '<button class="btn btn-warning btn-sm" onclick="editCustomTemplate(\'' + esc(t.name) + '\')" title="重命名/改描述(项列表在加固项页改后另存)">✏️ 编辑</button> ' +
          '<button class="btn btn-danger btn-sm" onclick="deleteCustomTemplate(\'' + esc(t.name) + '\')" title="删除该自定义模板(不影响内置模板)">🗑️ 删除</button> ';
        html += '<div style="border:1px solid #ecf0f1;border-radius:6px;padding:10px 12px;margin-bottom:10px">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">' +
          '<span><b>' + esc(t.name) + '</b> ' + builtinBadge + ' <span style="font-size:12px;color:#7f8c8d">' + t.item_count + ' 项</span></span>' +
          '<span><button class="btn btn-primary btn-sm" onclick="applyTemplate(\'' + esc(t.name) + '\')" title="把该模板包含的加固项勾选到列表">▶️ 应用</button> ' + editBtns + '</span></div>' +
          '<div style="font-size:12px;color:#555">' + esc(t.description || '(无说明)') + '</div>' +
          '<div style="font-size:11px;color:#95a5a6;margin-top:4px">ID: ' + esc((t.items || []).slice(0, 20).join(', ') + ((t.items || []).length > 20 ? ' 等' : '')) + '</div>' +
          '</div>';
      });
      html += '</div>';
    }
    html += '<div style="display:flex;justify-content:flex-end;margin-top:10px">' +
      '<button class="btn" onclick="hideModal()">关闭</button></div>';
    showModal('模板管理(共 ' + templates.length + ' 个)', html);
  }).catch(() => {
    showModal('模板管理', '<div class="error">加载模板列表失败</div>');
  });
}

// 应用模板: 把模板包含的加固项勾选到列表(取消现有勾选, 勾选模板项)
function applyTemplate(name) {
  api('/api/templates/custom').then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    const tpl = (d.templates || []).find(t => t.name === name);
    if (!tpl) { showToast('模板不存在: ' + name, 'error'); return; }
    const tplIds = new Set(tpl.items || []);
    // 取消所有勾选, 勾选模板包含的项(只勾列表里实际存在的项)
    let applied = 0;
    document.querySelectorAll('.item-check').forEach(cb => {
      const id = parseInt(cb.dataset.id);
      const inTpl = tplIds.has(id);
      cb.checked = inTpl;
      if (inTpl) applied++;
    });
    hideModal();
    showToast('模板 "' + name + '" 已应用: 勾选 ' + applied + ' 项' +
      (tplIds.size > applied ? '(另 ' + (tplIds.size - applied) + ' 项不在当前过滤列表)' : ''), 'success');
  });
}

// 编辑自定义模板(重命名/改描述; 项列表在加固项页改后用"存为模板"另存)
function editCustomTemplate(oldName) {
  api('/api/templates/custom').then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    const tpl = (d.templates || []).find(t => t.name === oldName);
    if (!tpl) { showToast('模板不存在: ' + oldName, 'error'); return; }
    const html = '<h3>编辑自定义模板</h3>' +
      '<p style="color:#7f8c8d;font-size:12px;margin-bottom:12px">当前模板含 ' + tpl.item_count + ' 项。改名会删除旧模板并新建(项列表不变); 改项列表请在加固项页勾选后用"存为模板"另存。</p>' +
      '<div class="form-group"><label>模板名</label>' +
      '<input id="editTplName" value="' + esc(tpl.name) + '" style="width:100%" maxlength="64"></div>' +
      '<div class="form-group"><label>模板说明</label>' +
      '<input id="editTplDesc" value="' + esc(tpl.description || '') + '" style="width:100%" maxlength="200"></div>' +
      '<div style="display:flex;gap:10px;justify-content:flex-end;margin-top:10px">' +
      '<button class="btn" onclick="hideModal()">取消</button>' +
      '<button class="btn btn-primary" onclick="saveEditedTemplate(\'' + esc(oldName) + '\')">保存</button></div>';
    showModal('编辑自定义模板', html);
  });
}

function saveEditedTemplate(oldName) {
  const newName = (document.getElementById('editTplName').value || '').trim();
  const newDesc = (document.getElementById('editTplDesc').value || '').trim();
  if (!newName) { showToast('模板名不能为空', 'error'); return; }
  api('/api/templates/custom').then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    const tpl = (d.templates || []).find(t => t.name === oldName);
    if (!tpl) { showToast('模板不存在: ' + oldName, 'error'); return; }
    // 保存新模板(同名覆盖=编辑描述; 改名=新建)
    api('/api/templates/save', {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({name: newName, description: newDesc, items: tpl.items})}).then(sd => {
      if (sd.error) { showToast(sd.error, 'error'); return; }
      // 改名了才删旧模板(同名不用删)
      if (newName !== oldName) {
        api('/api/templates/delete', {method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({name: oldName})}).then(dd => {
          showToast('模板已保存' + (dd.error ? '(旧模板删除失败: ' + dd.error + ')' : ''), dd.error ? 'error' : 'success');
          if (!dd.error) { hideModal(); showTemplateManagerModal(); }
        });
      } else {
        showToast('模板已保存', 'success');
        hideModal();
        showTemplateManagerModal();
      }
    });
  });
}

// 删除自定义模板(二次确认)
function deleteCustomTemplate(name) {
  if (!confirm('确认删除自定义模板 "' + name + '"?\n(只删自定义模板, 内置模板不受影响; 此操作不可撤销)')) return;
  api('/api/templates/delete', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({name: name})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) showTemplateManagerModal();
  });
}

function runFixSelected() {
  const ids = getSelectedIds();
  if (ids.length === 0) { showToast('请先勾选加固项', 'error'); return; }
  if (!confirm('确定加固选中的 ' + ids.length + ' 项吗? 将自动创建快照。')) return;
  doFix({ids: ids, parallel: document.getElementById('parallelFix')?.checked || false});
}

// 统一 fix 调用(含风险确认流程): 遇 409 need_confirm 时展示风险项确认框,
// 用户确认后带 confirmed=true 重新提交(与 CLI 风险确认机制一致)
function doFix(body) {
  showToast('正在加固...', 'info');
  api('/api/fix', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body)}).then(d => {
    if (d.need_confirm) {
      // 有风险项: 展示确认框(风险等级/原因), 确认后带 confirmed=true 重试
      showRiskConfirm(d, body);
      return;
    }
    if (d.error) { showToast(d.error, 'error'); return; }
    // 加固结果详情(0.1.1-11 功能优化): 有失败项时展示详情弹窗(每项失败原因),
    // 全部成功时 toast 汇总即可(不打扰); 临时设置显示回滚时间
    const failedItems = d.failed_items || [];
    if (failedItems.length > 0) {
      showFixResultDetail(d);
    } else {
      let msg = '加固完成: ' + d.done + ' 成功 / ' + d.failed + ' 失败' +
        (d.snapshot_id ? ', 快照: ' + d.snapshot_id : '');
      if (d.temp_duration && d.rollback_at) {
        msg += ', ⏱️ 临时设置, ' + d.rollback_at + ' 自动回滚';
      }
      showToast(msg, 'success');
    }
    runCheck();
  });
}

// 加固结果详情弹窗(0.1.1-11 功能优化): 成功/失败项统计 + 失败原因列表
function showFixResultDetail(d) {
  const failedItems = d.failed_items || [];
  const done = d.done || 0;
  const failed = d.failed || failedItems.length;
  let html = '<div style="display:flex;gap:16px;margin-bottom:14px">' +
    '<div style="flex:1;background:#f0fdf4;border-left:4px solid #27ae60;padding:10px 14px;border-radius:4px">' +
    '<div style="font-size:24px;font-weight:700;color:#27ae60">' + done + '</div>' +
    '<div style="font-size:12px;color:#7f8c8d">成功项</div></div>' +
    '<div style="flex:1;background:#fdf2f0;border-left:4px solid #c0392b;padding:10px 14px;border-radius:4px">' +
    '<div style="font-size:24px;font-weight:700;color:#c0392b">' + failed + '</div>' +
    '<div style="font-size:12px;color:#7f8c8d">失败项</div></div></div>';
  if (d.snapshot_id) {
    html += '<p style="font-size:13px;color:#555;margin-bottom:10px">快照: <code>' + esc(d.snapshot_id) + '</code>' +
      ' <button class="btn btn-warning btn-sm" onclick="restoreSnap(\'' + esc(d.snapshot_id) + '\')">一键还原</button></p>';
  }
  // 临时设置回滚信息
  if (d.temp_duration && d.rollback_at) {
    html += '<div style="background:#eff6fd;border-left:4px solid #3498db;padding:10px 14px;border-radius:4px;font-size:13px;margin-bottom:10px">' +
      '⏱️ 临时设置: ' + d.rollback_at + ' 自动回滚(任务 ' + esc(d.rollback_job_id || '-') + ')</div>';
  } else if (d.warning) {
    html += '<div style="background:#fdf8e1;border-left:4px solid #e67e22;padding:10px 14px;border-radius:4px;font-size:13px;margin-bottom:10px;color:#c0392b">' +
      '⚠️ ' + esc(d.warning) + '</div>';
  }
  // 失败项详情列表
  if (failedItems.length > 0) {
    html += '<h4 style="margin:10px 0 6px;color:#c0392b">失败项详情(' + failedItems.length + ')</h4>' +
      '<table style="font-size:12px"><thead><tr><th>加固项</th><th>失败原因</th></tr></thead><tbody>';
    failedItems.forEach(f => {
      html += '<tr><td style="white-space:nowrap">#' + (f.id || '?') + '</td>' +
        '<td style="word-break:break-all;color:#c0392b">' + esc(f.error || '未知错误') + '</td></tr>';
    });
    html += '</tbody></table>';
  }
  html += '<div style="display:flex;gap:10px;justify-content:flex-end;margin-top:14px">' +
    '<button class="btn" onclick="hideModal()">关闭</button></div>';
  showModal('加固结果详情', html);
}

// 风险项确认框: 展示有风险项(等级/原因), 用户确认后带 confirmed=true 重试
function showRiskConfirm(data, body) {
  const levelColors = {critical: '#c0392b', high: '#e67e22', medium: '#3498db'};
  const levelNames = {critical: '严重', high: '高', medium: '中'};
  let html = '<h3 style="color:#c0392b">⚠️ 本次加固含 ' + data.risky_count +
    ' 个有风险项(共 ' + data.total_count + ' 项)</h3>' +
    '<p style="color:#7f8c8d;font-size:13px">以下加固项可能导致服务中断/管理通道断开, 请确认后再执行(确认一次覆盖全部):</p>' +
    '<div style="max-height:320px;overflow:auto;margin:12px 0">';
  data.risky_items.forEach(rec => {
    const color = levelColors[rec.level] || '#e67e22';
    html += '<div style="border-left:3px solid ' + esc(color) + ';padding:8px 12px;margin-bottom:8px;background:#fdf6f5;border-radius:4px">' +
      '<div style="font-weight:600">[' + rec.id + '] ' + rec.description +
      ' <span style="background:' + color + ';color:#fff;padding:2px 8px;border-radius:3px;font-size:12px;margin-left:6px">' +
      (levelNames[rec.level] || rec.level) + '</span></div>' +
      '<div style="color:#7f8c8d;font-size:13px;margin-top:4px">风险: ' + rec.reason + '</div></div>';
  });
  html += '</div>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end">' +
    '<button class="btn" onclick="hideModal()">取消</button>' +
    '<button class="btn btn-danger" id="riskConfirmBtn">已知晓风险, 确认执行</button></div>';
  showModal('风险确认', html);
  document.getElementById('riskConfirmBtn').onclick = () => {
    hideModal();
    doFix(Object.assign({}, body, {confirmed: true}));
  };
}


// 并行执行进度轮询
let progressTimer = null;

// 单项加固/恢复操作
function fixItem(id) {
  if (!confirm('确定加固编号 ' + id + ' 吗? 将自动创建快照。')) return;
  doFix({ids: [parseInt(id)]});
}

// 查看加固项修改计划(会修改哪些配置、具体怎么改)
// 加固项详情弹窗(0.1.1-12 功能拓展): 分区折叠展示(默认折叠)
// 加固内容/修改的文件/具体改动/潜在影响/当前配置/参数来源, 点击标题展开
// ============ 加固项详情(0.1.1-12 功能拓展: 内联展开, 当前页展示) ============
// 详情改内联折叠(原 viewItemPlan 弹窗): 点击"详情"在当前行下方展开折叠区,
// 不弹窗不离开当前页; 内容按 id 缓存(同一项多次点开不再重复拉取),
// 再次点击收起; 详情数据含分区折叠(加固内容/修改文件/潜在影响/当前配置/参数来源)。

// 详情数据缓存: {id: detail_json} 避免重复拉取(列表里点开多个项各取一次即可)
const _itemDetailCache = {};

// 内联详情展开/收起(点击详情按钮调用)
function toggleItemDetail(id) {
  const row = document.getElementById('itemDetail-' + id);
  const btn = document.getElementById('itemDetailBtn-' + id);
  if (!row) return;
  const isShown = row.style.display !== 'none';
  if (isShown) {
    // 已展开: 收起(保留缓存内容, 下次展开不重复拉取)
    row.style.display = 'none';
    if (btn) btn.innerHTML = '详情 ▾';
    return;
  }
  // 待展开: 首次拉取并渲染, 后续直接用缓存
  if (btn) btn.innerHTML = '详情 ▴';
  if (_itemDetailCache[id]) {
    row.style.display = '';
    _renderInlineDetail(id, _itemDetailCache[id]);
    return;
  }
  if (btn) btn.innerHTML = '详情…';
  api('/api/items/' + id).then(d => {
    if (d.error) {
      showToast(d.error, 'error');
      if (btn) btn.innerHTML = '详情 ▾';
      return;
    }
    _itemDetailCache[id] = d;  // 缓存(同项多次点开不重复拉取)
    row.style.display = '';
    _renderInlineDetail(id, d);
  }).catch(() => {
    if (btn) btn.innerHTML = '详情 ▾';
  });
}

// 渲染内联详情到指定行的 td 里(分区折叠, 与弹窗同款布局)
function _renderInlineDetail(id, d) {
  const row = document.getElementById('itemDetail-' + id);
  if (!row) return;
  const cell = row.querySelector('td');
  if (!cell) return;
  // 分区折叠辅助(默认折叠, 点击标题展开; <details> 原生支持, 无需 JS)
  const section = (title, content, openByDefault) => {
    const open = openByDefault ? ' open' : '';
    return '<details' + open + ' style="border:1px solid #ecf0f1;border-radius:6px;margin-bottom:8px;overflow:hidden;background:#fff">' +
      '<summary style="padding:8px 12px;background:#f8f9fa;cursor:pointer;font-size:13px;font-weight:600;color:#2c3e50;user-select:none">' + title + '</summary>' +
      '<div style="padding:10px 12px;font-size:13px;border-top:1px solid #ecf0f1">' + content + '</div></details>';
  };
  // 头部: 编号/描述/危害/状态(始终可见, 不折叠)
  let html = '<div style="padding:8px 12px;background:#f8f9fa;border-bottom:1px solid #ecf0f1;margin-bottom:8px">' +
    '<b>[' + d.id + ']</b> ' + esc(d.description) + ' ' +
    '<span class="badge ' + d.severity + '">' + d.severity + '</span> ' +
    '<span class="badge ' + (d.satisfied ? 'ok' : 'fail') + '">' + (d.satisfied ? '满足' : '未通过') + '</span></div>';
  // 加固内容(改了什么/用途): 描述 + 建议(默认展开, 核心信息)
  html += section('🛠️ 加固内容与用途',
    '<p style="margin:0 0 6px 0"><b>加固项:</b> ' + esc(d.description || '-') + '</p>' +
    '<p style="margin:0"><b>加固建议:</b> ' + esc(d.suggestion || '-') + '</p>',
    true);
  // 修改的文件与具体改动(默认折叠, 技术细节)
  let planHtml = '';
  if (!d.change_plan || d.change_plan.length === 0) {
    planHtml = '<p style="color:#95a5a6;margin:0">(无配置文件修改, 仅命令操作)</p>';
  } else {
    planHtml = '<ul style="margin:0;padding-left:20px">';
    d.change_plan.forEach(p => {
      planHtml += '<li style="margin-bottom:8px"><code style="background:#f0f0f0;padding:2px 6px;border-radius:3px;font-size:12px">' + esc(p.file) + '</code> ' +
        '<span class="badge medium">' + esc(p.action) + '</span><br>' +
        '<small style="color:#555;display:inline-block;margin-top:3px">' + esc(p.detail || '') + '</small></li>';
    });
    planHtml += '</ul>';
  }
  html += section('📄 修改的文件与具体改动(' + (d.change_plan || []).length + ' 项)', planHtml, false);
  // 潜在影响(0.1.1-12 新增): 修改可能造成的负面影响, 默认折叠但用醒目色提示
  if (d.impact) {
    const impactHtml = '<div style="background:#fff3cd;border-left:4px solid #f39c12;padding:10px 14px;border-radius:4px">' +
      '<pre style="margin:0;font-family:inherit;font-size:13px;white-space:pre-wrap;word-break:break-word;color:#856404">' + esc(d.impact) + '</pre></div>';
    html += section('⚠️ 潜在影响(修改可能造成的负面影响)', impactHtml, false);
  }
  // 当前配置(默认折叠, 参考信息)
  if (d.current_config && d.current_config !== '-') {
    html += section('⚙️ 当前配置',
      '<pre style="margin:0;background:#f8f9fa;padding:10px;border-radius:4px;font-size:12px;max-height:200px;overflow-y:auto;white-space:pre-wrap;word-break:break-all">' + esc(d.current_config) + '</pre>',
      false);
  }
  // 参数来源(默认折叠): 参数化项显示 policy 键
  const policyKeys = d.policy_keys || [];
  if (policyKeys.length > 0) {
    let pkHtml = '<ul style="margin:0;padding-left:20px">';
    policyKeys.forEach(pk => {
      const rangeText = (pk.min !== null && pk.max !== null) ? '(范围 ' + pk.min + '~' + pk.max + (pk.unit ? ' ' + pk.unit : '') + ')' : '';
      pkHtml += '<li style="margin:3px 0"><code>' + esc(pk.key) + '</code> = <b>' + esc(String(pk.value)) + '</b>' +
        (pk.unit ? ' ' + esc(pk.unit) : '') + ' <span style="color:#7f8c8d;font-size:12px">' + esc(pk.desc || '') + ' ' + rangeText + '</span></li>';
    });
    pkHtml += '</ul><div style="font-size:12px;color:#7f8c8d;margin-top:8px">修改路径: 策略配置 tab → 搜索对应键 → 编辑</div>';
    html += section('🔧 参数来源(policy 可调, ' + policyKeys.length + ' 个)', pkHtml, false);
  }
  cell.innerHTML = html;
}

// viewItemPlan 保留(兼容旧调用, 改为复用内联展开逻辑)
function viewItemPlan(id) {
  // 0.1.1-12 功能优化: 详情从弹窗改为当前页内联展开(不离开列表页);
  // 保留函数名兼容旧 onclick, 内部调 toggleItemDetail
  toggleItemDetail(id);
}
function confirmFixItem(id) {
  api('/api/items/' + id).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    let html = '<h3>确认加固 [' + d.id + '] ' + esc(d.description) + '?</h3>' +
      '<p><b>危害等级:</b> <span class="badge ' + esc(d.severity) + '">' + esc(d.severity) + '</span></p>' +
      '<h4>将修改的配置(' + d.change_plan.length + ' 项):</h4><ul style="max-height:300px;overflow:auto">';
    if (d.change_plan.length === 0) html += '<li style="color:#95a5a6">(无配置文件修改, 仅命令操作)</li>';
    d.change_plan.forEach(p => {
      html += '<li><code>' + esc(p.file) + '</code> <span class="badge medium">' + esc(p.action) + '</span><br>' +
        '<small style="color:#7f8c8d">' + esc(p.detail) + '</small></li>';
    });
    html += '</ul>' +
      '<div style="margin-top:12px;padding:10px;background:#eff6fd;border-left:4px solid #3498db;border-radius:4px;font-size:13px">' +
      '<label style="font-weight:normal"><input type="checkbox" id="tempFix" onchange="document.getElementById(\'tempDuration\').disabled=!this.checked"> [临时] 临时加固(到期自动回滚)</label> ' +
      '<select id="tempDuration" disabled style="padding:4px;margin-left:6px">' +
      '<option value="600">10 分钟</option>' +
      '<option value="1800" selected>30 分钟</option>' +
      '<option value="3600">1 小时</option>' +
      '<option value="7200">2 小时</option>' +
      '<option value="86400">24 小时</option>' +
      '</select></div>' +
      '<div style="display:flex;gap:10px;justify-content:flex-end;margin-top:15px">' +
      '<button class="btn" onclick="hideModal()">取消</button>' +
      '<button class="btn btn-success" onclick="doFixItem(\'' + id + '\')">确认加固</button></div>';
    showModal('加固确认', html);
  });
}

// 直接加固(不预览, 用于批量或已确认场景)
function fixItem(id) {
  doFixItem(id);
}

// 实际执行加固并展示还原命令
function doFixItem(id) {
  // 读取临时加固选项(0.1.1-11 功能扩充 A 前端): 勾选临时加固时带 temp_duration
  const tempCb = document.getElementById('tempFix');
  const tempDuration = (tempCb && tempCb.checked)
    ? parseInt((document.getElementById('tempDuration') || {}).value || 0)
    : 0;
  hideModal();
  showToast('正在加固编号 ' + id + (tempDuration > 0 ? '(临时 ' + Math.round(tempDuration / 60) + ' 分钟)' : '') + '...', 'info');
  const body = {ids: [parseInt(id)]};
  if (tempDuration > 0) body.temp_duration = tempDuration;
  api('/api/fix', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body)}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    let msg = '加固完成: ' + d.done + ' 成功';
    // 临时设置反馈(0.1.1-11): 显示回滚时间或无回滚警告
    if (d.temp_duration && d.rollback_at) {
      msg += ', ⏱️ 临时设置, ' + d.rollback_at + ' 自动回滚';
      showToast(msg, 'success');
    } else if (d.warning) {
      showToast(d.warning, 'error');
    } else if (d.snapshot_id) {
      msg += ', 快照: ' + d.snapshot_id;
      // 展示还原命令弹窗
      showRestoreCommand(d.snapshot_id, id);
    } else {
      showToast(msg, 'success');
    }
    runCheck();
  });
}

// 展示还原命令(加固完成后提供一键还原到上一次加固状态的命令)

function restoreFixItem(id) {
  hideModal();
  showToast('正在执行还原命令...', 'info');
  api('/api/restore-fix', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ids: [parseInt(id)]})}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    showToast('还原完成: ' + (d.done || 0) + ' 项已恢复到加固前状态', 'success');
    runCheck();
  });
}
function showRestoreCommand(snapshotId, itemId) {
  let html = '<h3>加固完成, 还原命令</h3>' +
    '<p>本次加固已创建快照 <b>' + esc(snapshotId) + '</b>, 可用以下命令还原到加固前状态:</p>' +
    '<div style="background:#2c3e50;color:#ecf0f1;padding:15px;border-radius:5px;font-family:monospace;margin:10px 0">' +
    'security-baseline --mode restore --snapshot ' + esc(snapshotId) + '</div>' +
    '<p style="color:#7f8c8d;font-size:13px">或仅还原本项:</p>' +
    '<div style="background:#2c3e50;color:#ecf0f1;padding:15px;border-radius:5px;font-family:monospace;margin:10px 0">' +
    'security-baseline --mode restore-fix --opt ' + itemId + '</div>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end">' +
    '<button class="btn" onclick="hideModal()">关闭</button>' +
    '<button class="btn btn-warning" onclick="restoreSnapshot(\'' + snapshotId + '\')">立即还原</button><button class="btn btn-primary" onclick="restoreFixItem(\'' + itemId + '\')">执行还原命令</button></div>';
  showModal('加固完成', html);
}
function recoverItem(id) {
  if (!confirm('确定恢复编号 ' + id + ' 吗? 将还原到加固前状态。')) return;
  showToast('正在恢复编号 ' + id + '...', 'info');
  api('/api/restore-fix', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ids: [parseInt(id)]})}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    showToast(d.message || '恢复完成', 'success');
    runCheck();
  });
}
function startProgressWatch() {
  if (progressTimer) clearInterval(progressTimer);
  progressTimer = setInterval(() => {
    api('/api/fix-progress').then(d => {
      if (!d.running) {
        clearInterval(progressTimer);
        progressTimer = null;
        if (d.percent === 100) showToast('并行执行完成', 'success');
        return;
      }
      // 显示进度(如果有进度条容器)
      const container = document.getElementById('fixProgress');
      if (container) {
        container.style.display = 'block';
        container.innerHTML = '<div style="background:#ecf0f1;border-radius:4px;height:20px;overflow:hidden">' +
          '<div style="background:#3498db;height:100%;width:' + d.percent + '%;transition:width 0.3s"></div></div>' +
          '<div style="font-size:12px;color:#7f8c8d;margin-top:5px">并行执行中: ' + d.completed + '/' + d.total + ' (' + d.percent + '%), 第 ' + d.current_layer + '/' + d.total_layers + ' 层</div>';
      }
    });
  }, 1000);
}

// 在 runFixSelected 中启用进度监控
const originalRunFix = runFixSelected;
function loadSnapshots() {
  api('/api/snapshots').then(d => {
    window._snapshotsCache = d.snapshots || [];  // 缓存供备注编辑预填当前值(0.1.1-12)
    let html = '<div class="actions" style="margin-bottom:10px">' +
      '<button class="btn btn-warning btn-sm" onclick="loadSnapshots()">🔄 刷新</button>' +
      '<button class="btn btn-primary btn-sm" onclick="showDiffModal()">🔍 对比快照</button>' +
      '<select id="snapshotTagFilter" onchange="loadSnapshots()" style="padding:5px;margin-left:8px">' +
      '<option value="">全部标签</option>' +
      '<option value="baseline">仅基线(baseline)</option>' +
      '<option value="pre-fix">仅加固前(pre-fix)</option>' +
      '<option value="manual">仅手动(manual)</option>' +
      '<option value="web">仅 Web 创建(web)</option>' +
      '</select></div>';
    html += '<table><thead><tr><th>快照ID</th><th>创建时间</th><th>加固项</th><th>文件数</th><th>标签</th><th>操作</th></tr></thead><tbody>';
    if (d.snapshots.length === 0) html += '<tr><td colspan="6" style="text-align:center;color:#95a5a6">暂无快照</td></tr>';
    // 标签过滤(0.1.1-11 功能优化): 按选定标签筛选快照
    const tagFilter = (document.getElementById('snapshotTagFilter') || {}).value || '';
    const filteredSnapshots = tagFilter
      ? d.snapshots.filter(s => (s.tags || []).indexOf(tagFilter) >= 0)
      : d.snapshots;
    if (tagFilter && filteredSnapshots.length === 0) {
      html += '<tr><td colspan="6" style="text-align:center;color:#95a5a6;padding:2em">(无标签为 ' + esc(tagFilter) + ' 的快照)</td></tr>';
    }
    filteredSnapshots.forEach(s => {
      // 基线标签状态(0.1.1-11 功能优化): 决定按钮文案与样式
      const isBaseline = (s.tags || []).indexOf('baseline') >= 0;
      const tagsDisplay = s.tags.length > 0
        ? s.tags.map(t => t === 'baseline'
          ? '<span class="badge" style="background:#e67e22;color:#fff;padding:2px 6px;border-radius:3px;font-size:11px">baseline</span>'
          : '<span style="font-size:11px;color:#7f8c8d">' + esc(t) + '</span>').join(' ')
        : '-';
      const baselineBtn = isBaseline
        ? '<button class="btn btn-sm" onclick="toggleBaseline(\'' + s.snapshot_id + '\', true)" title="取消基线标签(恢复参与轮转)">🔓 取消基线</button> '
        : '<button class="btn btn-success btn-sm" onclick="toggleBaseline(\'' + s.snapshot_id + '\', false)" title="标记为基线快照(轮转时保留不删, 供历史对比)">🔒 打基线</button> ';
      // 备注显示(0.1.1-12 功能拓展): 有备注的快照在标签列下方显示备注文本
      const noteDisplay = s.note
        ? '<div style="font-size:11px;color:#555;margin-top:4px;max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' + esc(s.note) + '">📝 ' + esc(s.note.substring(0, 40)) + '</div>'
        : '';
      html += '<tr><td>' + esc(s.snapshot_id) + '</td><td>' + esc(s.created_at) + '</td>' +
        '<td>' + s.fix_ids.join(',') + '</td><td>' + s.file_count + '</td>' +
        '<td>' + tagsDisplay + noteDisplay + '</td>' +
        '<td>' +
        '<button class="btn btn-primary btn-sm" onclick="viewSnapshot(\'' + s.snapshot_id + '\')">详情</button> ' +
        '<button class="btn btn-sm" onclick="showSnapshotNoteModal(\'' + s.snapshot_id + '\')" title="编辑快照标签与备注(标注用途, 如: 加固前/上线前回滚点)">✏️ 备注</button> ' +
        '<button class="btn btn-warning btn-sm" onclick="restoreSnap(\'' + s.snapshot_id + '\')">还原</button> ' +
        '<button class="btn btn-sm" onclick="exportSnapshot(\'' + s.snapshot_id + '\')" title="导出为 tar.gz(跨机迁移/离线归档)">📤 导出</button> ' +
        baselineBtn +
        '<button class="btn btn-danger btn-sm" onclick="deleteSnap(\'' + s.snapshot_id + '\')">删除</button>' +
        '</td></tr>';
    });
    html += '</tbody></table>';
    document.getElementById('snapshotsTable').innerHTML = html;
  });
}

// 标记/取消基线快照(0.1.1-11 功能优化): 调用 /api/mark-baseline
function toggleBaseline(sid, unmark) {
  const action = unmark ? '取消基线标签(恢复参与轮转)' : '标记为基线快照(轮转时保留不删)';
  if (!confirm('确定' + action + '吗?\n快照: ' + sid)) return;
  api('/api/mark-baseline', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({snapshot: sid, unmark: unmark})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) loadSnapshots();
  });
}

function viewSnapshot(sid) {
  api('/api/snapshots/' + encodeURIComponent(sid)).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    let html = '<h3>快照详情: ' + esc(d.snapshot_id) + '</h3>' +
      '<p><b>创建时间:</b> ' + esc(d.created_at) + ' <b>主机:</b> ' + esc(d.hostname) + '</p>' +
      '<p><b>加固项:</b> ' + esc(d.fix_ids.join(',')) + ' <b>标签:</b> ' + esc(d.tags.join(',') || '-') + '</p>' +
      '<p><b>环境指纹:</b> ' + esc(d.env_fingerprint || '-') + '</p>' +
      '<h4>备份文件 (' + d.files.length + ' 个):</h4><ul>';
    d.files.forEach(f => {
      // 查看内容按钮(0.1.1-11 功能优化): 读取快照中该文件的备份内容
      html += '<li><code>' + esc(f.path) + '</code> ' +
        (f.dedup ? '<span class="badge low">去重</span>' : '<span class="badge medium">新备份</span>') +
        ' <button class="btn btn-primary btn-sm" onclick="viewSnapshotFile(\'' + esc(d.snapshot_id) + '\',\'' + esc(f.path) + '\')" style="margin-left:8px" title="查看快照中该文件的备份内容">查看内容</button></li>';
    });
    html += '</ul>';
    showModal('快照详情', html);
  });
}

// 查看快照中单个文件的备份内容(0.1.1-11 功能优化)
function viewSnapshotFile(sid, path) {
  api('/api/snapshots/file-content?snapshot=' + encodeURIComponent(sid) + '&path=' + encodeURIComponent(path)).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    let html = '<h3 style="font-size:15px">' + esc(path) + '</h3>' +
      '<p style="font-size:12px;color:#7f8c8d">快照: ' + esc(d.snapshot) + ' | 大小: ' + d.size + ' 字节' +
      (d.truncated ? ' <span style="color:#e67e22">(已截断, 仅显示前 ' + d.returned_bytes + ' 字节)</span>' : '') + '</p>' +
      '<pre style="background:#2c3e50;color:#ecf0f1;padding:14px;border-radius:5px;font-size:12px;max-height:420px;overflow:auto;white-space:pre-wrap;word-break:break-all">' +
      esc(d.content) + '</pre>' +
      '<div style="display:flex;gap:10px;justify-content:flex-end">' +
      '<button class="btn" onclick="hideModal()">关闭</button></div>';
    showModal('快照文件内容', html);
  });
}

// 快照备注编辑弹窗(0.1.1-12 功能拓展): 标注快照用途(哪个是加固前/上线前)
function showSnapshotNoteModal(sid) {
  const snap = (window._snapshotsCache || []).find(s => s.snapshot_id === sid) || {};
  const curTags = (snap.tags || []).join(', ');
  const curNote = snap.note || '';
  const html = '<h3>编辑快照标签与备注</h3>' +
    '<p style="margin-bottom:4px"><code style="font-size:12px;background:#f0f0f0;padding:2px 8px;border-radius:3px">' + esc(sid) + '</code></p>' +
    '<p style="color:#7f8c8d;font-size:12px;margin-bottom:12px">快照多了分不清用途时标注(如: 加固前/上线前回滚点/实验)。标签影响轮转保留(baseline 标签快照不被自动删除)。只改元数据, 不动备份文件。</p>' +
    '<div class="form-group"><label>标签(逗号分隔, 每个 ≤64 字符, 最多 20 个)</label>' +
    '<input id="snapNoteTags" value="' + esc(curTags) + '" placeholder="pre-fix, baseline, 上线前" style="width:100%"></div>' +
    '<div class="form-group"><label>备注(最多 500 字符, 空为清除)</label>' +
    '<textarea id="snapNoteText" rows="3" style="width:100%;font-size:12px" placeholder="例: v1.0 上线前回滚点, 含 SSH/PAM 配置">' + esc(curNote) + '</textarea></div>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end;margin-top:10px">' +
    '<button class="btn" onclick="hideModal()">取消</button>' +
    '<button class="btn btn-primary" onclick="saveSnapshotNote(\'' + sid + '\')">保存</button></div>';
  showModal('编辑快照备注', html);
}

function saveSnapshotNote(sid) {
  const tagsText = document.getElementById('snapNoteTags').value.trim();
  const note = document.getElementById('snapNoteText').value;
  // 标签解析(逗号分隔, 去空白/空项, 后端再校验)
  const tags = tagsText ? tagsText.split(',').map(t => t.trim()).filter(t => t) : [];
  api('/api/snapshots/meta', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({snapshot_id: sid, tags: tags, note: note})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) {
      hideModal();
      loadSnapshots();  // 刷新列表显示新备注/标签
    }
  });
}

function deleteSnap(sid) {
  if (!confirm('确定删除快照 ' + sid + ' 吗? 将同时清理不再被引用的共享文件。')) return;
  api('/api/snapshots/' + encodeURIComponent(sid), {method: 'DELETE'}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    showToast(d.message, 'success');
    loadSnapshots();
  });
}

function showDiffModal() {
  api('/api/snapshots').then(d => {
    if (d.snapshots.length < 2) { showToast('至少需要 2 个快照才能对比', 'error'); return; }
    let options = d.snapshots.map(s => '<option value="' + s.snapshot_id + '">' + s.snapshot_id + '</option>').join('');
    let html = '<div class="form-group"><label>快照 A</label><select id="diffA">' + options + '</select></div>' +
      '<div class="form-group"><label>快照 B</label><select id="diffB">' + options + '</select></div>' +
      '<div style="display:flex;gap:10px;justify-content:flex-end">' +
      '<button class="btn" onclick="hideModal()">取消</button>' +
      '<button class="btn btn-primary" onclick="runDiff()">对比</button></div>';
    showModal('对比两个快照', html);
  });
}

function runDiff() {
  const a = document.getElementById('diffA').value;
  const b = document.getElementById('diffB').value;
  if (a === b) { showToast('请选择两个不同的快照', 'error'); return; }
  hideModal();
  showToast('正在对比...', 'info');
  api('/api/snapshots-diff?a=' + a + '&b=' + b).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    // #4 可用性增强: 快照对比可视化(统计汇总 + diff 行着色 + 差异行数)
    let diffCount = 0, sameCount = 0, totalAdd = 0, totalDel = 0;
    const diffEntries = [];
    d.entries.forEach(e => {
      if (e.status === '有差异') {
        diffCount++;
        let add = 0, del = 0;
        (e.diff || []).forEach(line => {
          if (line.startsWith('+') && !line.startsWith('+++')) add++;
          if (line.startsWith('-') && !line.startsWith('---')) del++;
        });
        totalAdd += add;
        totalDel += del;
        diffEntries.push({path: e.path, diff: e.diff, add, del});
      } else if (e.status === '一致') {
        sameCount++;
      }
    });
    // 统计汇总卡片(差异文件数/一致文件数/总差异行数)
    let html = '<h3>快照对比: ' + esc(d.a) + ' vs ' + esc(d.b) + '</h3>' +
      '<div style="display:flex;gap:16px;margin-bottom:16px;flex-wrap:wrap">' +
      '<div style="background:#fdf2f0;border-left:4px solid #e74c3c;padding:10px 16px;border-radius:4px;flex:1;min-width:140px">' +
        '<div style="font-size:24px;font-weight:700;color:#e74c3c">' + diffCount + '</div>' +
        '<div style="font-size:12px;color:#7f8c8d">差异文件</div></div>' +
      '<div style="background:#f0fdf4;border-left:4px solid #27ae60;padding:10px 16px;border-radius:4px;flex:1;min-width:140px">' +
        '<div style="font-size:24px;font-weight:700;color:#27ae60">' + sameCount + '</div>' +
        '<div style="font-size:12px;color:#7f8c8d">一致文件</div></div>' +
      '<div style="background:#eff6fd;border-left:4px solid #3498db;padding:10px 16px;border-radius:4px;flex:1;min-width:140px">' +
        '<div style="font-size:24px;font-weight:700;color:#3498db">+' + totalAdd + ' / -' + totalDel + '</div>' +
        '<div style="font-size:12px;color:#7f8c8d">新增/删除行</div></div>' +
      '</div>';
    if (diffCount === 0) {
      html += '<p style="color:#27ae60;padding:2em;text-align:center">✅ 所有文件一致, 无差异。</p>';
    } else {
      diffEntries.forEach(e => {
        html += '<div style="margin-bottom:18px;border:1px solid #e0e0e0;border-radius:6px;overflow:hidden">' +
          '<div style="background:#f8f9fa;padding:8px 12px;border-bottom:1px solid #e0e0e0;display:flex;justify-content:space-between;align-items:center">' +
            '<b style="font-family:monospace">' + esc(e.path) + '</b>' +
            '<span style="font-size:12px;color:#7f8c8d">+' + e.add + ' / -' + e.del + '</span>' +
          '</div>' +
          '<pre style="margin:0;padding:10px;font-size:12px;max-height:300px;overflow:auto;background:#fff">' +
          _renderDiffLines(e.diff) +
          '</pre></div>';
      });
    }
    showModal('快照对比结果', html);
  });
}

// #4: diff 行着色(unified diff 格式: +绿/-红/@@蓝/上下文灰)
function _renderDiffLines(lines) {
  return (lines || []).map(line => {
    const escaped = esc(line);
    if (line.startsWith('+++') || line.startsWith('---')) {
      return '<span style="color:#7f8c8d">' + escaped + '</span>';
    }
    if (line.startsWith('+')) {
      return '<span style="color:#27ae60;background:#eafaf1;display:block">' + escaped + '</span>';
    }
    if (line.startsWith('-')) {
      return '<span style="color:#c0392b;background:#fdf2f0;display:block">' + escaped + '</span>';
    }
    if (line.startsWith('@@')) {
      return '<span style="color:#8e44ad;background:#f4ecf7;display:block">' + escaped + '</span>';
    }
    return '<span style="color:#555">' + escaped + '</span>';
  }).join('');
}

function showModal(title, html) {
  document.getElementById('modalTitle').textContent = title;
  document.getElementById('modalBody').innerHTML = html;
  document.getElementById('genericModal').classList.add('show');
}
function hideModal() { document.getElementById('genericModal').classList.remove('show'); }

function restoreSnap(sid) {
  if (!confirm('确定还原快照 ' + sid + ' 吗?')) return;
  api('/api/restore', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({snapshot_id: sid})}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    showToast('还原完成: ' + d.restored + ' 个文件', 'success');
  });
}

// schedule 数据缓存(0.1.1-11 功能优化: 日历视图用)
let scheduleJobsCache = [];
let scheduleViewMode = 'list';  // list / calendar
let scheduleCalMonth = null;    // 日历当前显示月份(Date 对象)

function loadSchedule() {
  api('/api/schedule').then(d => {
    scheduleJobsCache = d.jobs || [];
    let html = '<table><thead><tr><th>任务ID</th><th>动作</th><th>执行时间</th><th>加固项</th><th>状态</th><th>操作</th></tr></thead><tbody>';
    if (scheduleJobsCache.length === 0) html += '<tr><td colspan="6" style="text-align:center;color:#95a5a6">暂无任务</td></tr>';
    scheduleJobsCache.forEach(j => {
      const dt = new Date(j.run_at * 1000).toLocaleString();
      html += '<tr><td>' + esc(j.job_id.substring(0, 18)) + '...</td><td>' + esc(j.action) + '</td>' +
        '<td>' + dt + '</td><td>' + (j.item_ids.join(',') || '全部') + '</td>' +
        '<td>' + j.status + '</td>' +
        '<td>' + (j.status === 'pending' ?
          '<button class="btn btn-danger btn-sm" onclick="cancelJob(' + j.job_id + ')">取消</button>' : '-') +
        '</td></tr>';
    });
    html += '</tbody></table>';
    document.getElementById('scheduleTable').innerHTML = html;
    // 日历模式下同步刷新日历(0.1.1-11 功能优化)
    if (scheduleViewMode === 'calendar') renderScheduleCalendar();
  });
}

// 切换列表/日历视图(0.1.1-11 功能优化)
function setScheduleView(mode) {
  scheduleViewMode = mode;
  const listEl = document.getElementById('scheduleTable');
  const calEl = document.getElementById('scheduleCalendar');
  const listBtn = document.getElementById('scheduleViewList');
  const calBtn = document.getElementById('scheduleViewCal');
  if (mode === 'calendar') {
    listEl.style.display = 'none';
    calEl.style.display = 'block';
    calBtn.style.background = '#3498db'; calBtn.style.color = '#fff';
    listBtn.style.background = ''; listBtn.style.color = '';
    renderScheduleCalendar();
  } else {
    listEl.style.display = 'block';
    calEl.style.display = 'none';
    listBtn.style.background = '#3498db'; listBtn.style.color = '#fff';
    calBtn.style.background = ''; calBtn.style.color = '';
  }
}

// 日历月份导航(0.1.1-11 功能优化)
function scheduleCalNav(delta) {
  if (!scheduleCalMonth) scheduleCalMonth = new Date();
  scheduleCalMonth = new Date(scheduleCalMonth.getFullYear(), scheduleCalMonth.getMonth() + delta, 1);
  renderScheduleCalendar();
}

// 渲染定时任务日历(0.1.1-11 功能优化): 月历格子 + 每日任务点标记
function renderScheduleCalendar() {
  const el = document.getElementById('scheduleCalendar');
  if (!scheduleCalMonth) scheduleCalMonth = new Date();
  const year = scheduleCalMonth.getFullYear();
  const month = scheduleCalMonth.getMonth();
  const firstDay = new Date(year, month, 1);
  const daysInMonth = new Date(year, month + 1, 0).getDate();
  const startWeekday = firstDay.getDay();
  // 按日分组任务(仅 pending 任务显示, 历史任务不进日历)
  const jobsByDay = {};
  const now = Date.now() / 1000;
  scheduleJobsCache.forEach(j => {
    if (j.status !== 'pending') return;
    const d = new Date(j.run_at * 1000);
    if (d.getFullYear() === year && d.getMonth() === month) {
      const day = d.getDate();
      if (!jobsByDay[day]) jobsByDay[day] = [];
      jobsByDay[day].push(j);
    }
  });
  const monthNames = ['1月', '2月', '3月', '4月', '5月', '6月', '7月', '8月', '9月', '10月', '11月', '12月'];
  let html = '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">' +
    '<button class="btn btn-sm" onclick="scheduleCalNav(-1)">‹ 上月</button>' +
    '<h3 style="margin:0">' + year + ' 年 ' + monthNames[month] + '</h3>' +
    '<button class="btn btn-sm" onclick="scheduleCalNav(1)">下月 ›</button></div>';
  html += '<table style="width:100%;border-collapse:collapse;background:#fff">' +
    '<thead><tr>' + ['日', '一', '二', '三', '四', '五', '六'].map(dd =>
      '<th style="padding:8px;background:#f8f9fa;border:1px solid #ecf0f1;font-size:12px">' + dd + '</th>').join('') + '</tr></thead><tbody>';
  const today = new Date();
  const isToday = (day) => day === today.getDate() && month === today.getMonth() && year === today.getFullYear();
  let day = 1;
  for (let row = 0; row < 6; row++) {
    html += '<tr>';
    for (let col = 0; col < 7; col++) {
      if ((row === 0 && col < startWeekday) || day > daysInMonth) {
        html += '<td style="padding:6px;border:1px solid #ecf0f1;background:#fafafa;height:70px;vertical-align:top"></td>';
      } else {
        const isTd = isToday(day);
        const dayJobs = jobsByDay[day] || [];
        const cellStyle = isTd ? 'background:#eff6fd;border:2px solid #3498db;' : 'border:1px solid #ecf0f1;';
        html += '<td style="padding:4px;' + cellStyle + 'height:70px;vertical-align:top;font-size:12px">' +
          '<div style="font-weight:' + (isTd ? '700' : '400') + ';color:' + (isTd ? '#3498db' : '#555') + '">' + day + '</div>';
        dayJobs.slice(0, 3).forEach(j => {
          const isPast = j.run_at < now;
          const dotColor = isPast ? '#e74c3c' : '#27ae60';
          const actionName = j.action === 'cancel' ? '取消加固' : '恢复加固';
          const items = j.item_ids.join(',') || '全部';
          const time = new Date(j.run_at * 1000).toLocaleTimeString('zh-CN', {hour: '2-digit', minute: '2-digit'});
          html += '<div style="font-size:10px;color:' + dotColor + ';margin-top:2px;cursor:help;white-space:nowrap;overflow:hidden;text-overflow:ellipsis" ' +
            'title="' + esc(actionName + ' | ' + time + ' | 项: ' + items) + '">' +
            '● ' + time + ' ' + esc(actionName) + '</div>';
        });
        if (dayJobs.length > 3) {
          html += '<div style="font-size:10px;color:#7f8c8d;margin-top:1px">+' + (dayJobs.length - 3) + ' 更多</div>';
        }
        html += '</td>';
        day++;
      }
    }
    html += '</tr>';
    if (day > daysInMonth) break;
  }
  html += '</tbody></table>';
  const pendingCount = scheduleJobsCache.filter(j => j.status === 'pending').length;
  html += '<div style="font-size:12px;color:#7f8c8d;margin-top:8px">' +
    '<span style="color:#27ae60">● 待执行</span> / <span style="color:#e74c3c">● 已过期</span>' +
    ' | 共 ' + pendingCount + ' 个待执行任务(悬停查看详情, 历史任务见列表视图)</div>';
  el.innerHTML = html;
}


function loadLogs() {
  const type = document.getElementById('logType').value;
  const itemId = document.getElementById('logItemId').value.trim();
  let url = '/api/logs?type=' + type + '&limit=100';
  if (itemId) url += '&item_id=' + itemId;
  api(url).then(d => {
    let html = '<table><thead><tr>';
    if (type === 'daemon') html += '<th>时间</th><th>类型</th><th>编号</th><th>内容</th><th>结果</th><th>详情</th></tr></thead><tbody>';
    else if (type === 'audit') html += '<th>时间</th><th>动作</th><th>项</th><th>操作者</th><th>结果</th><th>快照</th></tr></thead><tbody>';
    else html += '<th>时间</th><th>编号</th><th>命令</th><th>逆命令</th><th>结果</th></tr></thead><tbody>';
    if (d.entries.length === 0) html += '<tr><td colspan="6" style="text-align:center;color:#95a5a6">暂无日志</td></tr>';
    d.entries.forEach(e => {
      if (type === 'daemon') {
        html += '<tr><td>' + esc(e.ts) + '</td><td>' + (e.type === 'auto_fix' ? '自动加固' : '巡检摘要') + '</td>' +
          '<td>' + esc(e.item_id || '-') + '</td><td>' + esc(e.description || '-') + '</td>' +
          '<td><span class="badge ' + (e.result === 'success' ? 'ok' : 'fail') + '">' + esc(e.result || '-') + '</span></td>' +
          '<td>' + esc(e.detail || '') + '</td></tr>';
      } else if (type === 'audit') {
        html += '<tr><td>' + esc(e.ts) + '</td><td>' + esc(e.action) + '</td>' +
          '<td>' + esc(e.item_id || '全部') + '</td><td>' + esc(e.operator) + '</td>' +
          '<td><span class="badge ' + (e.result === 'success' ? 'ok' : 'fail') + '">' + esc(e.result) + '</span></td>' +
          '<td>' + esc(e.snapshot || '-') + '</td></tr>';
      } else {
        html += '<tr><td>' + esc(e.ts) + '</td><td>' + esc(e.item_id) + '</td>' +
          '<td><code>' + esc(e.command) + '</code></td><td><code>' + esc(e.rollback || '-') + '</code></td>' +
          '<td><span class="badge ' + (e.result === 'success' ? 'ok' : 'fail') + '">' + esc(e.result) + '</span></td></tr>';
      }
    });
    html += '</tbody></table>';
    document.getElementById('logsTable').innerHTML = html;
  });
}

function loadSandboxes() {
  api('/api/sandbox').then(d => {
    let html = '<table><thead><tr><th>隔离环境ID</th><th>创建时间</th><th>TTL</th><th>剩余</th><th>镜像目录</th><th>操作</th></tr></thead><tbody>';
    if (d.sandboxes.length === 0) html += '<tr><td colspan="6" style="text-align:center;color:#95a5a6">暂无隔离环境, 点击上方创建</td></tr>';
    d.sandboxes.forEach(s => {
      html += '<tr><td>' + esc(s.sandbox_id) + '</td><td>' + esc(s.created_at) + '</td>' +
        '<td>' + (s.ttl / 60) + '分钟</td><td>' + esc(s.remaining) + '秒</td>' +
        '<td>' + esc(s.mirrored.join(',')) + '</td>' +
        '<td><button class="btn btn-primary btn-sm" onclick="selectSandbox(\'' + escJs(s.sandbox_id) + '\')">操作</button> ' +
        '<button class="btn btn-danger btn-sm" onclick="destroySandbox(\'' + escJs(s.sandbox_id) + '\')">销毁</button></td></tr>';
    });
    html += '</tbody></table>';
    document.getElementById('sandboxesTable').innerHTML = html;
  });
}


let allItemsForGroup = [];
let editingGroup = null;

function loadGroups() {
  Promise.all([api('/api/groups'), api('/api/items')]).then(([g, i]) => {
    allItemsForGroup = i.items;
    renderGroups(g.groups);
  });
}

function renderGroups(groups) {
  let html = '<table><thead><tr><th>分组名</th><th>描述</th><th>项数</th><th>父分组</th><th>类型</th><th>操作</th></tr></thead><tbody>';
  if (groups.length === 0) html += '<tr><td colspan="6" style="text-align:center;color:#95a5a6">暂无分组</td></tr>';
  groups.forEach(g => {
    html += '<tr><td>' + esc(g.name) + '</td><td>' + esc(g.description) + '</td>' +
      '<td>' + g.item_count + '</td><td>' + esc(g.parent || '-') + '</td>' +
      '<td>' + (g.builtin ? '<span class="badge medium">内置</span>' : '<span class="badge low">自定义</span>') + '</td>' +
      '<td>' +
      (g.builtin
        ? '<button class="btn btn-primary btn-sm" onclick="viewGroup(\'' + escJs(g.name) + '\')" title="查看内置分组成员(内置分组成员由代码定义, 只能看不能改)">查看</button> '
        : '<button class="btn btn-primary btn-sm" onclick="editGroup(\'' + escJs(g.name) + '\')" title="编辑自定义分组(可改成员与描述)">编辑</button> ') +
      (g.builtin ? '' : '<button class="btn btn-danger btn-sm" onclick="deleteGroup(\'' + escJs(g.name) + '\')">删除</button>') +
      '</td></tr>';
  });
  html += '</tbody></table>';
  document.getElementById('groupsTable').innerHTML = html;
}

function showGroupModal() {
  editingGroup = null;
  document.getElementById('editGroupName').textContent = '新分组(输入名称)';
  document.getElementById('editGroupDesc').value = '';
  renderGroupItems([]);
  document.getElementById('groupEdit').style.display = 'block';
  // 显示名称输入框(创建模式)
  const nameSpan = document.getElementById('editGroupName');
  nameSpan.innerHTML = '<input id="newGroupName" placeholder="分组名" style="width:200px">';
}

// 查看内置分组(0.1.1-12 功能拓展): 内置分组成员由代码定义, 只读展示不可修改
function viewGroup(name) {
  api('/api/groups/' + encodeURIComponent(name)).then(g => {
    if (g.error) { showToast(g.error, 'error'); return; }
    const items = g.items || [];
    let html = '<h3>内置分组: ' + esc(name) + '</h3>' +
      '<p style="color:#7f8c8d;font-size:13px;margin-bottom:10px">' + esc(g.description || '') +
      ' <span class="badge medium">内置</span> <span style="color:#95a5a6">(' + items.length + ' 项)</span></p>' +
      '<div style="background:#fff3cd;border-left:4px solid #f39c12;padding:10px 14px;border-radius:4px;font-size:13px;color:#856404;margin-bottom:12px">' +
      '内置分组的成员由代码定义, <b>只能查看不能修改</b>。如需自定义成员组合, 请点"➕ 创建分组"新建自定义分组。</div>';
    if (items.length === 0) {
      html += '<p style="color:#95a5a6">(空分组)</p>';
    } else {
      html += '<div style="max-height:380px;overflow-y:auto;border:1px solid #ecf0f1;border-radius:6px;padding:8px">';
      // 成员列表(只读展示, 复选框禁用; 带描述供参考)
      const itemMap = {};
      (allItemsForGroup || []).forEach(it => { itemMap[it.id] = it; });
      items.forEach(id => {
        const it = itemMap[id];
        const desc = it ? it.description : '(未知项)';
        html += '<div style="padding:4px 6px;border-bottom:1px solid #f8f9fa;font-size:13px">' +
          '<code style="color:#8e44ad">[' + id + ']</code> ' + esc(desc) + '</div>';
      });
      html += '</div>';
    }
    html += '<div style="display:flex;justify-content:flex-end;margin-top:10px">' +
      '<button class="btn" onclick="hideModal()">关闭</button></div>';
    showModal('查看内置分组: ' + name, html);
  });
}

function editGroup(name) {
  api('/api/groups/' + encodeURIComponent(name)).then(g => {
    if (g.error) { showToast(g.error, 'error'); return; }
    // 内置分组拦截(0.1.1-12 功能拓展): 内置分组成员由代码定义, 后端也拒绝改成员,
    // 前端直接转只读查看(防用户以为能改成员, 保存时被拒才困惑)
    if (g.builtin) {
      viewGroup(name);
      return;
    }
    editingGroup = name;
    document.getElementById('editGroupName').textContent = name;
    document.getElementById('editGroupDesc').value = g.description;
    renderGroupItems(g.items);
    document.getElementById('groupEdit').style.display = 'block';
  });
}

function renderGroupItems(selectedIds) {
  let html = '';
  allItemsForGroup.forEach(it => {
    const checked = selectedIds.includes(it.id) ? 'checked' : '';
    html += '<label style="display:block;padding:4px 0"><input type="checkbox" class="group-item-check" value="' + it.id + '" ' + checked + '> ' +
      '[' + it.id + '] ' + esc(it.description) + '</label>';
  });
  document.getElementById('editGroupItems').innerHTML = html;
}

function hideGroupEdit() {
  document.getElementById('groupEdit').style.display = 'none';
  editingGroup = null;
}

function saveGroup() {
  const selectedIds = [];
  document.querySelectorAll('.group-item-check:checked').forEach(c => selectedIds.push(parseInt(c.value)));
  const desc = document.getElementById('editGroupDesc').value.trim();

  if (editingGroup) {
    // 修改模式
    api('/api/groups/' + editingGroup, {method: 'PUT', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({description: desc, items: selectedIds})}).then(d => {
      if (d.error) { showToast(d.error, 'error'); return; }
      showToast(d.message, 'success');
      hideGroupEdit();
      loadGroups();
    });
  } else {
    // 创建模式
    const nameInput = document.getElementById('newGroupName');
    const name = nameInput ? nameInput.value.trim() : '';
    if (!name) { showToast('请输入分组名', 'error'); return; }
    api('/api/groups', {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({name: name, description: desc, items: selectedIds})}).then(d => {
      if (d.error) { showToast(d.error, 'error'); return; }
      showToast(d.message, 'success');
      hideGroupEdit();
      loadGroups();
    });
  }
}

function deleteGroup(name) {
  if (!confirm('确定删除分组 ' + name + ' 吗?')) return;
  api('/api/groups/' + name, {method: 'DELETE'}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    showToast(d.message, 'success');
    loadGroups();
  });
}

function runServiceFix() {
  const svc = document.getElementById('serviceGroup').value;
  if (!svc) return;
  if (!confirm('确定按服务加固 ' + svc + ' 组吗? 将自动创建快照。')) {
    document.getElementById('serviceGroup').value = '';
    return;
  }
  showToast('正在按服务加固 ' + svc + '...', 'info');
  api('/api/fix', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({group: svc})}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    showToast('按服务加固完成: ' + d.done + ' 成功' + (d.snapshot_id ? ', 快照: ' + d.snapshot_id : ''), 'success');
    document.getElementById('serviceGroup').value = '';
    runCheck();
  });
}
function createSandbox() {
  showToast('正在创建隔离环境...', 'info');
  api('/api/sandbox', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ttl: 1800})}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    showToast('隔离环境已创建: ' + d.sandbox_id, 'success');
    loadSandboxes();
    selectSandbox(d.sandbox_id);
  });
}

// ============ 隔离环境模拟终端(0.1.1-12 功能拓展) ============
// 真终端体验: 累积历史输出 / 提示符 / 回车执行 / clear/help/exit / 上下键翻历史
let _sandboxTerm = { sid: null, history: [], histIdx: -1, lines: [] };
const _TERM_MAX_LINES = 300;  // 终端缓冲区上限(防长会话 DOM 臃肿)

function _termPrompt() {
  return 'root@' + (_sandboxTerm.sid || 'sandbox') + ':~# ';
}

function _termRender() {
  const el = document.getElementById('execResult');
  if (!el) return;
  el.style.display = 'block';
  // 渲染全部历史行(含命令行与输出行), 滚动到底部
  el.innerHTML = _sandboxTerm.lines.map(l => {
    if (l.t === 'cmd') {
      return '<div style="color:#7dcea0">' + esc(l.s) + '</div>';
    }
    if (l.t === 'err') {
      return '<div style="color:#f1948a">' + esc(l.s) + '</div>';
    }
    if (l.t === 'sys') {
      return '<div style="color:#85c1e9">' + esc(l.s) + '</div>';
    }
    return '<div style="white-space:pre-wrap;word-break:break-all">' + esc(l.s) + '</div>';
  }).join('');
  el.scrollTop = el.scrollHeight;
}

function _termPush(type, text) {
  (text || '').split('\n').forEach(line => {
    _sandboxTerm.lines.push({ t: type, s: line });
  });
  // 缓冲区上限: 超出丢弃最老行
  if (_sandboxTerm.lines.length > _TERM_MAX_LINES) {
    _sandboxTerm.lines = _sandboxTerm.lines.slice(-_TERM_MAX_LINES);
  }
}

function selectSandbox(sid) {
  document.getElementById('currentSandbox').textContent = sid;
  document.getElementById('sandboxExec').style.display = 'block';
  // 初始化终端状态并打印欢迎行(0.1.1-12 模拟终端)
  _sandboxTerm = { sid: sid, history: [], histIdx: -1, lines: [] };
  _termPush('sys', 'security-baseline 隔离环境模拟终端(沙箱: ' + sid + ')');
  _termPush('sys', '命令在隔离环境中执行, 不影响宿主机。输入 help 查看可用命令, exit 关闭终端。');
  _termPush('sys', '');
  _termRender();
  const input = document.getElementById('execCommand');
  if (input) {
    input.value = '';
    input.placeholder = '输入命令, 回车执行(help 查看终端命令)';
    setTimeout(() => input.focus(), 100);
  }
}

// 终端本地命令(clear/help/exit)与远程命令(发 /api/sandbox/exec)
function execInSandbox() {
  const input = document.getElementById('execCommand');
  const cmd = (input.value || '').trim();
  if (!cmd) return;
  const sid = _sandboxTerm.sid || document.getElementById('currentSandbox').textContent;
  // 记录到历史(上下键翻阅用)
  _sandboxTerm.history.push(cmd);
  _sandboxTerm.histIdx = _sandboxTerm.history.length;
  input.value = '';
  // 打印命令行(带提示符)
  _termPush('cmd', _termPrompt() + cmd);
  const lower = cmd.toLowerCase();
  // 本地终端命令(不发后端)
  if (lower === 'clear') {
    _sandboxTerm.lines = [];
    _termRender();
    return;
  }
  if (lower === 'help') {
    _termPush('sys', '终端内置命令:');
    _termPush('sys', '  clear   清空终端输出');
    _termPush('sys', '  help    显示本帮助');
    _termPush('sys', '  exit    关闭终端(回到沙箱列表)');
    _termPush('sys', '  history 显示本次会话已执行的命令');
    _termPush('sys', '其他命令将在隔离环境执行(上下方向键翻阅历史命令)');
    _termRender();
    return;
  }
  if (lower === 'history') {
    _sandboxTerm.history.forEach((h, i) => _termPush('out', '  ' + (i + 1) + '  ' + h));
    _termRender();
    return;
  }
  if (lower === 'exit') {
    document.getElementById('sandboxExec').style.display = 'none';
    document.getElementById('currentSandbox').textContent = '';
    showToast('已关闭沙箱 ' + sid + ' 的终端', 'success');
    return;
  }
  // 远程命令: 发隔离环境执行(输出追加不覆盖)
  _termPush('sys', '(执行中...)');
  _termRender();
  api('/api/sandbox/exec', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({sandbox_id: sid, command: cmd})}).then(d => {
    // 移除"执行中"占位行
    if (_sandboxTerm.lines.length && _sandboxTerm.lines[_sandboxTerm.lines.length - 1].s === '(执行中...)') {
      _sandboxTerm.lines.pop();
    }
    if (d.error) {
      _termPush('err', '[执行失败] ' + d.error);
    } else {
      if (d.stdout) _termPush('out', d.stdout.replace(/\n$/, ''));
      if (d.stderr) _termPush('err', d.stderr.replace(/\n$/, ''));
      if (d.exit_code !== 0) _termPush('err', '[exit: ' + d.exit_code + ']');
    }
    _termRender();
  }).catch(() => {
    if (_sandboxTerm.lines.length && _sandboxTerm.lines[_sandboxTerm.lines.length - 1].s === '(执行中...)') {
      _sandboxTerm.lines.pop();
    }
    _termPush('err', '[请求失败] 无法连接沙箱服务');
    _termRender();
  });
}

// 终端键盘事件: 回车执行, 上下键翻阅历史(0.1.1-12 模拟终端)
document.addEventListener('keydown', function(e) {
  const input = document.getElementById('execCommand');
  if (!input || document.activeElement !== input) return;
  if (e.key === 'Enter') {
    e.preventDefault();
    execInSandbox();
  } else if (e.key === 'ArrowUp') {
    e.preventDefault();
    if (_sandboxTerm.histIdx > 0) {
      _sandboxTerm.histIdx--;
      input.value = _sandboxTerm.history[_sandboxTerm.histIdx] || '';
    }
  } else if (e.key === 'ArrowDown') {
    e.preventDefault();
    if (_sandboxTerm.histIdx < _sandboxTerm.history.length - 1) {
      _sandboxTerm.histIdx++;
      input.value = _sandboxTerm.history[_sandboxTerm.histIdx] || '';
    } else {
      _sandboxTerm.histIdx = _sandboxTerm.history.length;
      input.value = '';
    }
  }
});

function destroySandbox(sid) {
  if (!confirm('确定销毁隔离环境 ' + sid + ' 吗?')) return;
  api('/api/sandbox?sandbox_id=' + sid, {method: 'DELETE'}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    showToast(d.message, 'success');
    loadSandboxes();
    if (document.getElementById('currentSandbox').textContent === sid) {
      document.getElementById('sandboxExec').style.display = 'none';
    }
  });
}

function execInSandbox() {
  const sid = document.getElementById('currentSandbox').textContent;
  const cmd = document.getElementById('execCommand').value.trim();
  if (!cmd) { showToast('请输入命令', 'error'); return; }
  showToast('正在执行...', 'info');
  api('/api/sandbox/exec', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({sandbox_id: sid, command: cmd})}).then(d => {
    const result = document.getElementById('execResult');
    result.style.display = 'block';
    result.textContent = '$ ' + cmd + '\n' +
      (d.stdout || '') + (d.stderr ? '\n[stderr] ' + d.stderr : '') +
      '\n[exit: ' + d.exit_code + ']';
    showToast('执行完成(exit: ' + d.exit_code + ')', d.exit_code === 0 ? 'success' : 'error');
  });
}

function readSandboxFile() {
  const sid = document.getElementById('currentSandbox').textContent;
  const path = document.getElementById('readFilePath').value.trim();
  if (!path) { showToast('请输入文件路径', 'error'); return; }
  api('/api/sandbox/file?sandbox_id=' + sid + '&path=' + encodeURIComponent(path)).then(d => {
    const content = document.getElementById('fileContent');
    content.style.display = 'block';
    content.textContent = d.content || d.error || '(空)';
    showToast(d.error ? d.error : '文件读取成功', d.error ? 'error' : 'success');
  });
}
function showScheduleModal() { document.getElementById('scheduleModal').classList.add('show'); _updateSchedulePreview(); }
function hideScheduleModal() { document.getElementById('scheduleModal').classList.remove('show'); }

// 定时任务快捷模板(0.1.1-11 功能优化): 一键填充常用场景的 action/delay/repeat
function applyScheduleTemplate(tpl) {
  const templates = {
    // 1 小时后取消全部加固(临时试用回滚, 一次性)
    'cancel-1h': {action: 'cancel', ids: '', delay: 3600, repeat: 0},
    // 30 分钟后取消全部加固(快速临时试用, 一次性)
    'cancel-30m': {action: 'cancel', ids: '', delay: 1800, repeat: 0},
    // 每天 2 点全量恢复加固(每日自动巡检, 86400 秒重复)
    'restore-daily': {action: 'restore', ids: '', delay: _secondsUntilHour(2), repeat: 86400},
    // 每周日 3 点全量恢复加固(每周自动巡检, 604800 秒重复)
    'restore-weekly': {action: 'restore', ids: '', delay: _secondsUntilWeekday(0, 3), repeat: 604800},
    // 每 6 小时全量恢复加固(高频巡检, 21600 秒重复, 首次立即执行)
    'restore-6h': {action: 'restore', ids: '', delay: 0, repeat: 21600},
    // 每周六 3 点全量恢复加固(周末巡检, 工作日不打扰)
    'restore-weekend': {action: 'restore', ids: '', delay: _secondsUntilWeekday(6, 3), repeat: 604800},
    // 4 小时后取消全部加固(较长时间临时试用回滚, 一次性)
    'cancel-4h': {action: 'cancel', ids: '', delay: 14400, repeat: 0},
  };
  const t = templates[tpl];
  if (!t) return;
  document.getElementById('schedAction').value = t.action;
  document.getElementById('schedIds').value = t.ids;
  document.getElementById('schedDelay').value = t.delay;
  document.getElementById('schedRepeat').value = t.repeat;
  _updateSchedulePreview();  // 模板填充后同步预览
  showToast('已填充模板: ' + t.action + '(延迟 ' + Math.round(t.delay / 60) + ' 分钟' + (t.repeat > 0 ? ', 每 ' + Math.round(t.repeat / 3600) + ' 小时重复' : ', 一次性') + ')', 'success');
}

// 计算到指定小时(0~23)的秒数(今天或明天最近的该时刻)
function _secondsUntilHour(hour) {
  const now = new Date();
  const target = new Date(now.getFullYear(), now.getMonth(), now.getDate(), hour, 0, 0);
  if (target <= now) target.setDate(target.getDate() + 1);  // 该时刻已过, 取明天
  return Math.round((target - now) / 1000);
}

// 计算到指定星期几(0=周日)指定小时的秒数(本周或下周最近)
function _secondsUntilWeekday(weekday, hour) {
  const now = new Date();
  const target = new Date(now.getFullYear(), now.getMonth(), now.getDate(), hour, 0, 0);
  let daysAhead = (weekday - now.getDay() + 7) % 7;
  if (daysAhead === 0 && target <= now) daysAhead = 7;  // 今天但该时刻已过, 取下周
  target.setDate(target.getDate() + daysAhead);
  return Math.round((target - now) / 1000);
}

// 下次执行时间实时预览(0.1.1-12 功能拓展): 填延迟/重复时即时显示何时执行, 防填错数量级
function _updateSchedulePreview() {
  const el = document.getElementById('schedPreview');
  if (!el) return;
  const delay = parseInt(document.getElementById('schedDelay').value) || 0;
  const repeat = parseInt(document.getElementById('schedRepeat').value) || 0;
  const first = new Date(Date.now() + delay * 1000);
  const pad = n => (n < 10 ? '0' : '') + n;
  const fmt = d => d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
  let text = '🕐 首次执行: ' + fmt(first);
  if (repeat > 0) {
    const rh = repeat >= 86400 ? (repeat / 86400) + ' 天' : repeat >= 3600 ? (repeat / 3600) + ' 小时' : (repeat / 60) + ' 分钟';
    text += ' · 之后每 ' + rh + ' 重复';
  } else {
    text += ' · 一次性任务';
  }
  el.textContent = text;
}

function createSchedule() {
  const ids = document.getElementById('schedIds').value.split(',').map(s => parseInt(s.trim())).filter(n => !isNaN(n));
  const body = {
    action: document.getElementById('schedAction').value,
    item_ids: ids,
    delay_seconds: parseInt(document.getElementById('schedDelay').value) || 0,
    repeat: parseInt(document.getElementById('schedRepeat').value) || 0,
  };
  api('/api/schedule', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body)}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    showToast('任务已创建', 'success');
    hideScheduleModal();
    loadSchedule();
  });
}

function cancelJob(jid) {
  api('/api/schedule/' + jid, {method: 'DELETE'}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    loadSchedule();
  });
}

// ============ 系统管理(tab-sysadmin) ============
let sysServicesData = [];
let sysPackagesData = [];

// 系统状态卡片(内存/CPU/负载/磁盘/uptime)
function loadSysInfo() {
  api('/api/system/info').then(d => {
    if (d.error) { document.getElementById('sysInfoCards').innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    const mem = d.memory || {};
    const cpu = d.cpu || {};
    const memPercent = mem.usage_percent || 0;
    const cpuPercent = cpu.usage_percent || 0;
    let html = '<div class="sys-card"><div class="sys-card-label">主机名</div><div class="sys-card-value">' + (d.hostname || '-') + '</div></div>' +
      '<div class="sys-card"><div class="sys-card-label">操作系统</div><div class="sys-card-value" style="font-size:13px">' + (d.os || '-') + '</div></div>' +
      '<div class="sys-card"><div class="sys-card-label">内核</div><div class="sys-card-value">' + (d.kernel || '-') + '</div></div>' +
      '<div class="sys-card"><div class="sys-card-label">运行时长</div><div class="sys-card-value" style="font-size:13px">' + (d.uptime || '-') + '</div></div>' +
      '<div class="sys-card"><div class="sys-card-label">负载</div><div class="sys-card-value" style="font-size:13px">' + (d.load || '-').split(' ').slice(0, 3).join(' ') + '</div></div>';
    html += '<div class="sys-card sys-card-meter"><div class="sys-card-label">CPU 使用率 (' + (cpu.cores || 0) + ' 核)</div>' +
      '<div class="sys-card-value">' + cpuPercent + '%</div>' +
      '<div class="meter"><div class="meter-fill" style="width:' + cpuPercent + '%;background:' + (cpuPercent > 80 ? '#c0392b' : cpuPercent > 50 ? '#e67e22' : '#27ae60') + '"></div></div>' +
      '<div class="sys-card-sub">' + (cpu.model || '-').substring(0, 30) + '</div></div>';
    html += '<div class="sys-card sys-card-meter"><div class="sys-card-label">内存使用率</div>' +
      '<div class="sys-card-value">' + memPercent + '%</div>' +
      '<div class="meter"><div class="meter-fill" style="width:' + memPercent + '%;background:' + (memPercent > 85 ? '#c0392b' : memPercent > 60 ? '#e67e22' : '#27ae60') + '"></div></div>' +
      '<div class="sys-card-sub">' + (mem.used_mb || 0) + ' / ' + (mem.total_mb || 0) + ' MB</div></div>';
    const rootDisk = (d.disk || []).find(x => x.mount === '/') || (d.disk || [])[0];
    if (rootDisk) {
      // inode 使用率(0.1.1-12 功能拓展): 海量小文件场景 inode 先尽于空间, 附加在磁盘卡片副标题
      const inodeSub = (rootDisk.inode_percent !== undefined && rootDisk.inode_percent !== null)
        ? ' · inode ' + rootDisk.inode_percent + '%' : '';
      html += '<div class="sys-card sys-card-meter"><div class="sys-card-label">磁盘使用率 (' + esc(rootDisk.mount) + ')</div>' +
        '<div class="sys-card-value">' + (rootDisk.usage_percent || 0) + '%</div>' +
        '<div class="meter"><div class="meter-fill" style="width:' + (rootDisk.usage_percent || 0) + '%;background:' + ((rootDisk.usage_percent || 0) > 90 ? '#c0392b' : (rootDisk.usage_percent || 0) > 70 ? '#e67e22' : '#27ae60') + '"></div></div>' +
        '<div class="sys-card-sub">' + (rootDisk.used_mb || 0) + ' / ' + (rootDisk.total_mb || 0) + ' MB' + inodeSub + '</div></div>';
    }
    document.getElementById('sysInfoCards').innerHTML = html;
  }).catch(() => {
    document.getElementById('sysInfoCards').innerHTML = '<div class="error">加载系统信息失败</div>';
  });
}

// 服务健康(服务列表 + 状态过滤 + 搜索 + 操作)
function loadSysServices() {
  const status = document.getElementById('svcStatusFilter').value;
  let url = '/api/system/services?limit=500';
  if (status) url += '&status=' + status;
  api(url).then(d => {
    if (d.error) { document.getElementById('sysServicesTable').innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    sysServicesData = d.services || [];
    renderSysServices(sysServicesData);
  });
}

let _svcSearchTimer = null;
function onSvcSearchChange() {
  clearTimeout(_svcSearchTimer);
  _svcSearchTimer = setTimeout(() => {
    const q = document.getElementById('svcSearch').value.toLowerCase();
    const filtered = sysServicesData.filter(s => s.name.toLowerCase().includes(q) || (s.description || '').toLowerCase().includes(q));
    renderSysServices(filtered);
  }, 300);
}

function renderSysServices(services) {
  // 批量操作(0.1.1-12 功能拓展): 表头加全选框, 每行加复选框(危险服务禁选);
  // 危险服务(sshd/dbus 等)不允许批量 stop/restart(防锁死管理通道), 禁选保护
  const protectedServices = ['sshd.service', 'dbus.service', 'systemd-logind.service',
    'systemd-journald.service', 'systemd-udevd.service'];
  let html = '<div class="actions" style="margin-bottom:10px;display:flex;gap:8px;align-items:center;flex-wrap:wrap">' +
    '<span style="font-size:13px;color:#555">批量操作(勾选服务后):</span>' +
    '<select id="batchServiceAction" style="padding:5px">' +
    '<option value="restart">重启</option>' +
    '<option value="start">启动</option>' +
    '<option value="stop">停止</option>' +
    '<option value="reload">重载</option></select>' +
    '<button class="btn btn-warning btn-sm" onclick="execBatchServiceAction()" title="对勾选的服务批量执行操作(上限 20 个, 危险服务已禁选)">▶️ 执行批量操作</button>' +
    '<button class="btn btn-sm" onclick="clearBatchServiceSelection()" title="清除所有勾选">✕ 清除勾选</button>' +
    '<span id="batchServiceCount" style="color:#7f8c8d;font-size:12px;margin-left:auto"></span></div>' +
    '<div id="batchServiceResult" style="display:none;margin-bottom:10px"></div>';
  html += '<table><thead><tr><th style="width:30px"><input type="checkbox" id="batchServiceSelectAll" onchange="toggleBatchServiceSelectAll()" title="全选/全不选(危险服务除外)"></th><th>服务名</th><th>状态</th><th>开机自启</th><th>描述</th><th>操作</th></tr></thead><tbody>';
  if (services.length === 0) html += '<tr><td colspan="6" style="text-align:center;color:#95a5a6;padding:2em">无匹配服务</td></tr>';
  services.slice(0, 100).forEach(s => {
    const statusBadge = s.status === 'active' ? '<span class="badge ok">运行中</span>'
      : s.status === 'failed' ? '<span class="badge fail">失败</span>'
      : '<span class="badge medium">' + esc(s.status || 'inactive') + '</span>';
    const enabledBadge = s.enabled === 'enabled' ? '<span class="badge low">自启</span>'
      : s.enabled === 'disabled' ? '<span style="color:#95a5a6">禁用</span>' : '<span style="color:#95a5a6">-</span>';
    const fullName = s.name.endsWith('.service') ? s.name : s.name + '.service';
    const isProtected = protectedServices.indexOf(fullName) >= 0;
    const checkbox = isProtected
      ? '<input type="checkbox" disabled title="关键服务(批量操作禁选, 防锁死管理通道)">'
      : '<input type="checkbox" class="batch-svc-cb" value="' + esc(s.name) + '" onchange="updateBatchServiceCount()">';
    html += '<tr><td style="text-align:center">' + checkbox + '</td>' +
      '<td><code>' + esc(s.name) + '</code>' + (isProtected ? ' <span style="font-size:11px;color:#c0392b" title="关键服务, 批量操作禁选">🔒</span>' : '') + '</td><td>' + statusBadge + '</td><td>' + enabledBadge + '</td>' +
      '<td style="font-size:12px;color:#7f8c8d">' + esc((s.description || '').substring(0, 40)) + '</td>' +
      '<td><button class="btn btn-primary btn-sm" onclick="viewServiceDetail(\'' + escJs(s.name) + '\')">详情</button> ' +
      (s.status === 'active'
        ? '<button class="btn btn-warning btn-sm" onclick="serviceAction(\'' + escJs(s.name) + '\',\'restart\')">重启</button>'
        : '<button class="btn btn-success btn-sm" onclick="serviceAction(\'' + escJs(s.name) + '\',\'start\')">启动</button>') + '</td></tr>';
  });
  html += '</tbody></table>';
  if (services.length > 100) html += '<div class="hint" style="color:#7f8c8d;font-size:12px;padding:8px">仅显示前 100 个, 共 ' + services.length + ' 个(用搜索过滤)</div>';
  document.getElementById('sysServicesTable').innerHTML = html;
  updateBatchServiceCount();  // 渲染后同步勾选计数(0.1.1-12)
}

// 批量服务操作(0.1.1-12 功能拓展): 勾选计数/全选/清除/执行
function updateBatchServiceCount() {
  const countEl = document.getElementById('batchServiceCount');
  if (!countEl) return;
  const checked = document.querySelectorAll('.batch-svc-cb:checked').length;
  const total = document.querySelectorAll('.batch-svc-cb').length;
  countEl.textContent = checked > 0 ? ('已勾选 ' + checked + '/' + total + ' 个服务') : '';
  // 全选框状态同步(部分勾选时 indeterminate)
  const allCb = document.getElementById('batchServiceSelectAll');
  if (allCb) {
    allCb.checked = total > 0 && checked === total;
    allCb.indeterminate = checked > 0 && checked < total;
  }
}

function toggleBatchServiceSelectAll() {
  const allCb = document.getElementById('batchServiceSelectAll');
  const target = allCb ? allCb.checked : false;
  // 只作用于可勾选的(危险服务 disabled 不动)
  document.querySelectorAll('.batch-svc-cb').forEach(cb => { cb.checked = target; });
  updateBatchServiceCount();
}

function clearBatchServiceSelection() {
  document.querySelectorAll('.batch-svc-cb').forEach(cb => { cb.checked = false; });
  const allCb = document.getElementById('batchServiceSelectAll');
  if (allCb) { allCb.checked = false; allCb.indeterminate = false; }
  updateBatchServiceCount();
}

function execBatchServiceAction() {
  const names = [];
  document.querySelectorAll('.batch-svc-cb:checked').forEach(cb => names.push(cb.value));
  if (names.length === 0) { showToast('请先勾选要操作的服务', 'error'); return; }
  if (names.length > 20) { showToast('批量上限 20 个服务(当前勾选 ' + names.length + ' 个), 请减少勾选', 'error'); return; }
  const action = (document.getElementById('batchServiceAction') || {}).value || 'restart';
  const actionNames = {restart: '重启', start: '启动', stop: '停止', reload: '重载'};
  const actionName = actionNames[action] || action;
  // 停止是高危操作(可能中断服务), 二次确认; 其他操作也确认(批量动作)
  const warnExtra = action === 'stop' ? '\n⚠️ 停止服务可能导致依赖它的功能不可用!' : '';
  if (!confirm('确认批量' + actionName + ' ' + names.length + ' 个服务?\n\n' + names.slice(0, 8).join(', ') + (names.length > 8 ? ' 等' : '') + warnExtra)) return;
  const resultEl = document.getElementById('batchServiceResult');
  resultEl.style.display = 'block';
  resultEl.innerHTML = '<div class="loading">正在批量' + actionName + ' ' + names.length + ' 个服务…</div>';
  api('/api/system/services/batch-action', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({names: names, action: action})}).then(d => {
    if (d.error) { resultEl.innerHTML = '<div class="error">批量操作失败: ' + esc(d.error) + '</div>'; return; }
    // 结果展示: 总数徽章 + 逐个服务结果(失败的高亮)
    const summaryBadge = d.failed > 0
      ? '<span class="badge fail">' + d.done + ' 成功 ' + d.failed + ' 失败</span>'
      : '<span class="badge ok">全部 ' + d.done + ' 个成功</span>';
    let rowsHtml = '';
    (d.results || []).forEach(r => {
      const badge = r.success ? '<span class="badge ok">成功</span>' : '<span class="badge fail">失败</span>';
      rowsHtml += '<tr' + (r.success ? '' : ' class="row-fail"') + '><td><code style="font-size:12px">' + esc(r.name) + '</code></td>' +
        '<td>' + badge + '</td><td style="font-size:12px;color:#7f8c8d">' + esc(r.message || '-') + '</td></tr>';
    });
    resultEl.innerHTML = '<div style="background:#f8f9fa;border-radius:6px;padding:12px">' +
      '<div style="margin-bottom:8px"><b>批量' + actionName + '结果</b> ' + summaryBadge + '</div>' +
      '<table style="margin:0"><thead><tr><th>服务</th><th>结果</th><th>详情</th></tr></thead><tbody>' + rowsHtml + '</tbody></table></div>';
    showToast(d.message || '批量操作完成', d.failed > 0 ? 'error' : 'success');
    // 刷新服务列表(状态已变化)并清除勾选
    clearBatchServiceSelection();
    setTimeout(() => { if (typeof loadSysServices === 'function') loadSysServices(); }, 1000);
  }).catch(() => {
    resultEl.innerHTML = '<div class="error">批量操作请求失败</div>';
  });
}

function viewServiceDetail(name) {
  api('/api/system/services/' + encodeURIComponent(name)).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    let html = '<h3>' + esc(d.name) + '</h3>' +
      '<p><b>状态:</b> <span class="badge ' + (d.status === 'active' ? 'ok' : 'fail') + '">' + esc(d.status) + '</span> ' +
      '<b>开机自启:</b> ' + esc(d.enabled || '-') + ' <b>PID:</b> ' + esc(d.pid || '-') + ' <b>内存:</b> ' + esc(d.memory_mb || 0) + ' MB</p>' +
      '<p><b>描述:</b> ' + esc(d.description || '-') + '</p>' +
      '<p><b>启动时间:</b> ' + esc(d.started_at || '-') + '</p>' +
      '<h4>最近日志(最近10行):</h4><pre class="log-view">' + esc((d.logs || []).join('\n')) + '</pre>';
    showModal('服务详情: ' + esc(d.name), html);
  });
}

function serviceAction(name, action) {
  const actionNames = {start: '启动', stop: '停止', restart: '重启', reload: '重载', enable: '启用自启', disable: '禁用自启'};
  if (!confirm('确定' + (actionNames[action] || action) + '服务 ' + name + ' 吗?')) return;
  api('/api/system/services/action', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({name: name, action: action})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    loadSysServices();
  });
}

// 网络状况(接口/IP/路由/连接)
function loadSysNetwork() {
  Promise.all([
    api('/api/system/network'),
    api('/api/system/network/connections'),
  ]).then(([net, conn]) => {
    let html = '<h4>网络接口(' + (net.interfaces || []).length + ' 个)</h4><table><thead><tr><th>接口</th><th>状态</th><th>MAC</th><th>IP 地址</th></tr></thead><tbody>';
    (net.interfaces || []).forEach(iface => {
      const stateBadge = iface.state === 'UP' ? '<span class="badge ok">UP</span>' : '<span class="badge medium">DOWN</span>';
      html += '<tr><td><code>' + esc(iface.name) + '</code></td><td>' + stateBadge + '</td><td style="font-size:12px">' + esc(iface.mac || '-') + '</td><td style="font-size:12px">' + esc((iface.ips || []).join(', ')) + '</td></tr>';
    });
    html += '</tbody></table>';
    if ((net.dns || []).length > 0) {
      html += '<h4 style="margin-top:16px">DNS 服务器</h4><p><code>' + (net.dns || []).map(esc).join('</code>, <code>') + '</code></p>';
    }
    if ((net.routes || []).length > 0) {
      html += '<h4 style="margin-top:16px">路由表(前10条)</h4><pre class="log-view">' + net.routes.slice(0, 10).join('\n') + '</pre>';
    }
    if ((conn.listening || []).length > 0) {
      html += '<h4 style="margin-top:16px">监听端口(' + conn.listening.length + ' 个)</h4><table><thead><tr><th>协议</th><th>地址</th><th>进程</th></tr></thead><tbody>';
      conn.listening.slice(0, 20).forEach(l => {
        html += '<tr><td>' + esc(l.proto) + '</td><td><code>' + esc(l.local) + '</code></td><td style="font-size:12px">' + esc(l.process || '-') + '</td></tr>';
      });
      html += '</tbody></table>';
    }
    html += '<p style="margin-top:12px;color:#7f8c8d;font-size:13px">活动连接(ESTABLISHED): ' + (conn.established_count || 0) + ' 个</p>';
    document.getElementById('sysNetworkInfo').innerHTML = html;
  }).catch(() => {
    document.getElementById('sysNetworkInfo').innerHTML = '<div class="error">加载网络信息失败</div>';
  });
}

// 软件包列表(搜索过滤)
function loadSysPackages() {
  api('/api/system/packages?limit=500').then(d => {
    if (d.error) { document.getElementById('sysPackagesTable').innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    sysPackagesData = d.packages || [];
    renderSysPackages(sysPackagesData, d.package_manager);
  });
}

let _pkgSearchTimer = null;
function onPkgSearchChange() {
  clearTimeout(_pkgSearchTimer);
  _pkgSearchTimer = setTimeout(() => {
    const q = document.getElementById('pkgSearch').value.toLowerCase();
    const filtered = sysPackagesData.filter(p => p.name.toLowerCase().includes(q));
    renderSysPackages(filtered);
  }, 300);
}

function renderSysPackages(packages, pm) {
  document.getElementById('pkgCount').textContent = '共 ' + packages.length + ' 个包' + (pm ? ' (' + pm + ')' : '');
  let html = '<table><thead><tr><th>包名</th><th>版本</th><th>架构</th><th>操作</th></tr></thead><tbody>';
  if (packages.length === 0) html += '<tr><td colspan="4" style="text-align:center;color:#95a5a6;padding:2em">无匹配包</td></tr>';
  packages.slice(0, 100).forEach(p => {
    html += '<tr><td><code>' + esc(p.name) + '</code></td><td style="font-size:12px">' + esc(p.version || '-') + '</td>' +
      '<td style="font-size:12px">' + (p.arch || '-') + '</td>' +
      '<td><button class="btn btn-primary btn-sm" onclick="viewPackageDetail(\'' + p.name + '\')">详情</button></td></tr>';
  });
  html += '</tbody></table>';
  if (packages.length > 100) html += '<div class="hint" style="color:#7f8c8d;font-size:12px;padding:8px">仅显示前 100 个, 共 ' + packages.length + ' 个(用搜索过滤)</div>';
  document.getElementById('sysPackagesTable').innerHTML = html;
}

function viewPackageDetail(name) {
  api('/api/system/packages/' + name).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    let html = '<h3>' + d.name + '</h3>' +
      '<p><b>版本:</b> ' + (d.version || '-') + (d.release ? '-' + d.release : '') + '</p>' +
      '<p><b>安装时间:</b> ' + (d.install_date || '-') + ' <b>大小:</b> ' + (d.size_mb || 0) + ' MB <b>文件数:</b> ' + (d.files_count || '-') + '</p>' +
      '<p><b>描述:</b> ' + (d.description || '-') + '</p>';
    showModal('软件包详情: ' + d.name, html);
  });
}

// 系统日志查看(源/行数/服务过滤)
// 计划任务管理(crontab 列表/添加/删除/下次执行时间预览)
let cronJobsData = null;

// 性能监控历史(趋势卡片/趋势图 SVG/采集/清空)
// 导出性能历史为 CSV(0.1.1-12 功能拓展): 按当前时间范围导出, 容量规划/复盘留存
function exportPerfHistory() {
  const hours = (document.getElementById('perfHours') || {}).value || 24;
  const url = '/api/system/perf/history/export?hours=' + encodeURIComponent(hours) + '&limit=5000';
  const a = document.createElement('a');
  a.href = url;
  a.download = '';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  showToast('正在导出性能历史(最近 ' + hours + ' 小时)…', 'success');
}

function loadPerfHistory() {
  const hours = document.getElementById('perfHours').value;
  Promise.all([
    api('/api/system/perf/summary?hours=' + hours),
    api('/api/system/perf/history?hours=' + hours + '&limit=200'),
  ]).then(([summary, history]) => {
    renderPerfSummary(summary);
    renderPerfChart(history);
  }).catch(() => {
    document.getElementById('perfSummaryCards').innerHTML = '<div class="error">加载性能趋势失败</div>';
    document.getElementById('perfChart').innerHTML = '';
  });
}

// 性能趋势统计卡片(平均/峰值对比)
function renderPerfSummary(summary) {
  if (summary.error || !summary.samples_count) {
    document.getElementById('perfSummaryCards').innerHTML =
      '<div class="error" style="padding:2em;text-align:center">' +
      (summary.error || '无性能历史数据') +
      '<br><button class="btn btn-primary" onclick="collectPerfSample()" style="margin-top:10px">📸 立即采集采样点</button></div>';
    return;
  }
  const cpu = summary.cpu || {};
  const mem = summary.memory || {};
  const load = summary.load || {};
  const diskR = summary.disk_read || {};
  const diskW = summary.disk_write || {};
  let html = '<div style="display:flex;gap:14px;flex-wrap:wrap">' +
    '<div class="sys-card" style="min-width:130px;flex:0 1 auto"><div class="sys-card-label">CPU 使用率</div><div class="sys-card-value" style="color:#3498db">' + (cpu.avg || 0) + '%</div><div class="sys-card-sub">峰值 ' + (cpu.max || 0) + '% / 最低 ' + (cpu.min || 0) + '%</div></div>' +
    '<div class="sys-card" style="min-width:130px;flex:0 1 auto"><div class="sys-card-label">内存使用率</div><div class="sys-card-value" style="color:#e67e22">' + (mem.avg || 0) + '%</div><div class="sys-card-sub">峰值 ' + (mem.max || 0) + '% / 最低 ' + (mem.min || 0) + '%</div></div>' +
    '<div class="sys-card" style="min-width:130px;flex:0 1 auto"><div class="sys-card-label">负载(1分钟)</div><div class="sys-card-value">' + (load.avg || 0) + '</div><div class="sys-card-sub">峰值 ' + (load.max || 0) + '</div></div>' +
    '<div class="sys-card" style="min-width:130px;flex:0 1 auto"><div class="sys-card-label">磁盘读</div><div class="sys-card-value" style="color:#27ae60">' + (diskR.avg || 0) + '</div><div class="sys-card-sub">MB/s 峰值 ' + (diskR.max || 0) + '</div></div>' +
    '<div class="sys-card" style="min-width:130px;flex:0 1 auto"><div class="sys-card-label">磁盘写</div><div class="sys-card-value" style="color:#c0392b">' + (diskW.avg || 0) + '</div><div class="sys-card-sub">MB/s 峰值 ' + (diskW.max || 0) + '</div></div>' +
    '</div>' +
    '<p style="font-size:12px;color:#7f8c8d;margin-top:8px">' + (summary.samples_count || 0) + ' 个采样点' +
    (summary.oldest_ts ? ', 时间: ' + summary.oldest_ts + ' ~ ' + summary.newest_ts : '') + '</p>';
  document.getElementById('perfSummaryCards').innerHTML = html;
}

// 性能趋势图(零依赖 SVG 折线图, CPU/内存/负载三条线)
function renderPerfChart(history) {
  const samples = history.samples || [];
  if (samples.length === 0) {
    document.getElementById('perfChart').innerHTML = '';
    return;
  }
  const width = 800;
  const height = 200;
  const padding = {top: 20, right: 60, bottom: 30, left: 50};
  const chartW = width - padding.left - padding.right;
  const chartH = height - padding.top - padding.bottom;
  // 数据范围(Y 轴 0~100%, X 轴按时间均匀分布)
  const maxY = 100;
  const n = samples.length;
  const xStep = n > 1 ? chartW / (n - 1) : chartW;
  function toX(i) { return padding.left + i * xStep; }
  function toY(v) { return padding.top + chartH - (Math.min(v, maxY) / maxY) * chartH; }
  // 生成折线路径(CPU 蓝/内存橙/负载绿)
  function makePath(values) {
    if (values.length === 0) return '';
    let d = 'M ' + toX(0) + ' ' + toY(values[0]);
    for (let i = 1; i < values.length; i++) {
      d += ' L ' + toX(i) + ' ' + toY(values[i]);
    }
    return d;
  }
  const cpuValues = samples.map(s => s.cpu_percent || 0);
  const memValues = samples.map(s => s.mem_percent || 0);
  const loadValues = samples.map(s => Math.min((s.load_1m || 0) * 10, 100));  // 负载放大 10 倍便于同图展示
  // Y 轴刻度线(0/25/50/75/100%)
  let yAxis = '';
  for (let v = 0; v <= 100; v += 25) {
    const y = toY(v);
    yAxis += '<line x1="' + padding.left + '" y1="' + y + '" x2="' + (width - padding.right) + '" y2="' + y + '" stroke="#ecf0f1" stroke-width="1"/>' +
      '<text x="' + (padding.left - 8) + '" y="' + (y + 4) + '" font-size="11" fill="#95a5a6" text-anchor="end">' + v + '%</text>';
  }
  // X 轴时间标签(首/中/尾 3 个)
  let xAxis = '';
  const labelIdx = [0, Math.floor(n / 2), n - 1];
  labelIdx.forEach(i => {
    if (i < n && samples[i]) {
      const ts = (samples[i].ts || '').split(' ')[1] || samples[i].ts || '';
      xAxis += '<text x="' + toX(i) + '" y="' + (height - 8) + '" font-size="10" fill="#95a5a6" text-anchor="middle">' + ts.substring(0, 5) + '</text>';
    }
  });
  // 面积填充(CPU 与内存的渐变底色, 增强可读性)
  function makeArea(values, color) {
    if (values.length === 0) return '';
    let d = 'M ' + toX(0) + ' ' + toY(0);
    for (let i = 0; i < values.length; i++) {
      d += ' L ' + toX(i) + ' ' + toY(values[i]);
    }
    d += ' L ' + toX(values.length - 1) + ' ' + toY(0) + ' Z';
    return '<path d="' + d + '" fill="' + color + '" fill-opacity="0.1" stroke="none"/>';
  }
  const svg = '<svg width="100%" height="' + height + '" viewBox="0 0 ' + width + ' ' + height + '" style="max-width:100%;background:#fafbfc;border-radius:6px">' +
    yAxis + xAxis +
    makeArea(cpuValues, '#3498db') + makeArea(memValues, '#e67e22') +
    '<path d="' + makePath(cpuValues) + '" fill="none" stroke="#3498db" stroke-width="2" stroke-linejoin="round"/>' +
    '<path d="' + makePath(memValues) + '" fill="none" stroke="#e67e22" stroke-width="2" stroke-linejoin="round"/>' +
    '<path d="' + makePath(loadValues) + '" fill="none" stroke="#27ae60" stroke-width="2" stroke-linejoin="round" stroke-dasharray="4,2"/>' +
    '</svg>';
  // 图例
  const legend = '<div style="display:flex;gap:16px;font-size:12px;margin-top:8px;flex-wrap:wrap">' +
    '<span><span style="display:inline-block;width:14px;height:3px;background:#3498db;vertical-align:middle"></span> CPU 使用率</span>' +
    '<span><span style="display:inline-block;width:14px;height:3px;background:#e67e22;vertical-align:middle"></span> 内存使用率</span>' +
    '<span><span style="display:inline-block;width:14px;height:3px;background:#27ae60;vertical-align:middle;border-top:1px dashed #27ae60"></span> 负载(x10)</span>' +
    '<span style="color:#95a5a6;margin-left:auto">' + samples.length + ' 个采样点, ' + (history.hours || 1) + ' 小时</span></div>';
  document.getElementById('perfChart').innerHTML = svg + legend;
}

// 采集性能采样点(手动触发, 运维即时记录性能基线)
function collectPerfSample() {
  showToast('正在采集性能采样点...', 'info');
  api('/api/system/perf/collect', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({})}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    const s = d.sample || {};
    showToast('采样点已记录: CPU ' + (s.cpu_percent || 0) + '%, 内存 ' + (s.mem_percent || 0) + '%, 负载 ' + (s.load_1m || 0), 'success');
    loadPerfHistory();
  });
}

// 清空性能历史(重置采集, 高危操作确认)
function clearPerfHistory() {
  if (!confirm('确定清空性能监控历史吗? 将删除所有已采集的采样点(不可恢复), 操作记录审计日志。')) return;
  api('/api/system/perf/clear', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) loadPerfHistory();
  });
}

// 磁盘 IO 监控(实时速率自动刷新/累计统计)
let diskIORefreshTimer = null;

function loadDiskIO() {
  Promise.all([
    api('/api/system/disk-io/rates?interval=500'),
    api('/api/system/disk-io'),
  ]).then(([rates, stats]) => {
    if (rates.error) { document.getElementById('diskIOTable').innerHTML = '<div class="error">' + esc(rates.error) + '</div>'; return; }
    renderDiskIO(rates, stats);
    // 显示采样间隔
    const intervalEl = document.getElementById('diskIOInterval');
    if (intervalEl) intervalEl.textContent = '采样间隔: ' + (rates.interval_ms || 500) + 'ms';
  }).catch(() => {
    document.getElementById('diskIOTable').innerHTML = '<div class="error">加载磁盘 IO 失败</div>';
  });
}

function renderDiskIO(rates, stats) {
  const disks = rates.disks || [];
  // 总速率卡片
  let html = '<div style="display:flex;gap:14px;flex-wrap:wrap;margin-bottom:14px">' +
    '<div class="sys-card" style="min-width:140px;flex:0 1 auto"><div class="sys-card-label">读速率</div><div class="sys-card-value" style="color:#27ae60">' + (rates.total_read_mb_s || 0) + ' MB/s</div><div class="sys-card-sub">' + (rates.total_read_iops || 0) + ' IO/s</div></div>' +
    '<div class="sys-card" style="min-width:140px;flex:0 1 auto"><div class="sys-card-label">写速率</div><div class="sys-card-value" style="color:#e67e22">' + (rates.total_write_mb_s || 0) + ' MB/s</div><div class="sys-card-sub">' + (rates.total_write_iops || 0) + ' IO/s</div></div>' +
    '<div class="sys-card" style="min-width:140px;flex:0 1 auto"><div class="sys-card-label">累计读</div><div class="sys-card-value" style="font-size:16px">' + (stats.total_read_mb || 0) + ' MB</div><div class="sys-card-sub">' + (stats.total_reads || 0) + ' 次</div></div>' +
    '<div class="sys-card" style="min-width:140px;flex:0 1 auto"><div class="sys-card-label">累计写</div><div class="sys-card-value" style="font-size:16px">' + (stats.total_write_mb || 0) + ' MB</div><div class="sys-card-sub">' + (stats.total_writes || 0) + ' 次</div></div>' +
    '</div>';
  // 各磁盘速率表
  html += '<table><thead><tr><th>磁盘</th><th>读速率(MB/s)</th><th>写速率(MB/s)</th><th>读 IO/s</th><th>写 IO/s</th><th>累计读(MB)</th><th>累计写(MB)</th></tr></thead><tbody>';
  if (disks.length === 0) html += '<tr><td colspan="7" style="text-align:center;color:#95a5a6;padding:2em">(无磁盘 IO 数据)</td></tr>';
  const statsMap = {};
  (stats.disks || []).forEach(d => { statsMap[d.name] = d; });
  disks.forEach(d => {
    const readColor = d.read_mb_s > 50 ? '#c0392b' : d.read_mb_s > 10 ? '#e67e22' : '#27ae60';
    const writeColor = d.write_mb_s > 50 ? '#c0392b' : d.write_mb_s > 10 ? '#e67e22' : '#2c3e50';
    const stat = statsMap[d.name] || {};
    html += '<tr><td><code>' + esc(d.name) + '</code></td>' +
      '<td style="color:' + readColor + ';font-weight:' + (d.read_mb_s > 50 ? '700' : '400') + '">' + d.read_mb_s + '</td>' +
      '<td style="color:' + writeColor + '">' + d.write_mb_s + '</td>' +
      '<td>' + d.read_iops + '</td><td>' + d.write_iops + '</td>' +
      '<td style="font-size:12px">' + (stat.read_mb || 0) + '</td><td style="font-size:12px">' + (stat.write_mb || 0) + '</td></tr>';
  });
  html += '</tbody></table>';
  document.getElementById('diskIOTable').innerHTML = html;
}

// 磁盘 IO 自动刷新开关(每 2 秒刷新实时速率)
// P0-2 优化: 磁盘 IO 自动刷新降频 2s→5s + 页面隐藏时暂停(不浪费后端采样)
function toggleDiskIORefresh() {
  const enabled = document.getElementById('diskIOAutoRefresh').checked;
  if (diskIORefreshTimer) {
    clearInterval(diskIORefreshTimer);
    diskIORefreshTimer = null;
  }
  if (enabled) {
    loadDiskIO();
    diskIORefreshTimer = setInterval(_diskIOTick, 5000);
    showToast('磁盘 IO 实时速率自动刷新已开启(每 5 秒, 页面隐藏时暂停)', 'success');
  } else {
    showToast('磁盘 IO 自动刷新已关闭', 'info');
  }
}

function _diskIOTick() {
  // 页面隐藏时不请求(document.hidden: 切 tab/最小化), 恢复可见时立即刷一次
  if (document.hidden) return;
  loadDiskIO();
}

// 页面从隐藏恢复可见时, 若自动刷新开启则立即补一次(避免看到过期数据)
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && diskIORefreshTimer && document.getElementById('diskIOAutoRefresh')?.checked) {
    loadDiskIO();
  }
});

// 内核参数查看(全部/前缀过滤/搜索)
let sysctlData = [];

function loadSysctl() {
  const prefix = document.getElementById('sysctlPrefix').value;
  let url = '/api/system/sysctl?limit=200';
  if (prefix) url += '&prefix=' + encodeURIComponent(prefix);
  api(url).then(d => {
    if (d.error) { document.getElementById('sysctlTable').innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    sysctlData = d.params || [];
    renderSysctl(sysctlData, d.source);
  });
}

let _sysctlSearchTimer = null;
function onSysctlSearchChange() {
  clearTimeout(_sysctlSearchTimer);
  _sysctlSearchTimer = setTimeout(() => {
    const q = document.getElementById('sysctlSearch').value.toLowerCase();
    const filtered = sysctlData.filter(p => p.name.toLowerCase().includes(q));
    renderSysctl(filtered);
  }, 300);
}

function renderSysctl(params, source) {
  let html = '<p style="font-size:13px;color:#7f8c8d;margin-bottom:10px">共 ' + params.length + ' 个参数' + (source ? '(来源: ' + source + ')' : '') + '</p>';
  html += '<table><thead><tr><th>参数名</th><th>当前值</th></tr></thead><tbody>';
  if (params.length === 0) html += '<tr><td colspan="2" style="text-align:center;color:#95a5a6;padding:2em">(无匹配参数)</td></tr>';
  params.slice(0, 100).forEach(p => {
    html += '<tr><td style="font-size:12px;word-break:break-all;max-width:280px"><code>' + esc(p.name) + '</code></td>' +
      '<td style="font-size:12px;word-break:break-all;max-width:280px">' + (p.value || '-').substring(0, 80) + '</td></tr>';
  });
  html += '</tbody></table>';
  if (params.length > 100) html += '<div class="hint" style="color:#7f8c8d;font-size:12px;padding:8px">仅显示前 100 个, 共 ' + params.length + ' 个(用搜索过滤)</div>';
  document.getElementById('sysctlTable').innerHTML = html;
}

// 安全内核参数合规检查(等保2.0/安全基线对照)
function loadSysctlSecurity() {
  api('/api/system/sysctl/security').then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    const params = d.params || [];
    const compliant = d.compliant_count || 0;
    const nonCompliant = d.non_compliant_count || 0;
    let html = '<h3>安全内核参数合规检查(等保2.0/安全基线)</h3>' +
      '<p>共 ' + (d.total || 0) + ' 个安全参数: <span style="color:#27ae60;font-weight:600">' + compliant + ' 个合规</span>' +
      (nonCompliant > 0 ? ', <span style="color:#c0392b;font-weight:600">' + nonCompliant + ' 个不合规</span>' : '') + '</p>';
    html += '<table><thead><tr><th>参数名</th><th>当前值</th><th>预期值</th><th>合规</th><th>说明</th></tr></thead><tbody>';
    params.forEach(p => {
      const compliantBadge = p.compliant ? '<span class="badge ok">合规</span>' : '<span class="badge fail">不合规</span>';
      const rowClass = p.compliant ? '' : 'row-fail';
      html += '<tr class="' + rowClass + '"><td style="font-size:12px;word-break:break-all;max-width:240px"><code>' + esc(p.name) + '</code></td>' +
        '<td style="font-size:12px">' + (p.value || '-') + '</td>' +
        '<td style="font-size:12px">' + (p.expected || '-') + '</td>' +
        '<td>' + compliantBadge + '</td>' +
        '<td style="font-size:12px;word-break:break-all;max-width:240px">' + (p.description || '-') + '</td></tr>';
    });
    html += '</tbody></table>';
    showModal('安全内核参数合规检查', html);
  });
}

// ============ 0.1.1-11 功能扩充 B: auditd 审计策略配置 ============
let auditdConfigData = null;

function loadAuditdConfig() {
  api('/api/system/auditd/config').then(d => {
    if (d.error) { document.getElementById('auditdConfigTable').innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    auditdConfigData = d;
    renderAuditdConfig(d);
  });
}

function renderAuditdConfig(d) {
  const el = document.getElementById('auditdConfigTable');
  const badge = document.getElementById('auditdStatusBadge');
  if (!d.file_exists) {
    el.innerHTML = '<div class="hint" style="color:#95a5a6;padding:2em;text-align:center">(auditd 未安装或配置文件不存在: ' + esc(d.conf_path || '') + ')</div>';
    if (badge) badge.textContent = '';
    return;
  }
  if (badge) {
    badge.innerHTML = d.service_active
      ? '<span class="badge ok">auditd 运行中</span>'
      : '<span class="badge medium">auditd 未运行</span>';
  }
  const editable = d.editable || {};
  const keys = Object.keys(editable).sort();
  if (keys.length === 0) {
    el.innerHTML = '<div class="hint" style="color:#95a5a6;padding:2em;text-align:center">(无可编辑配置项)</div>';
    return;
  }
  let html = '<table><thead><tr><th>配置键</th><th>当前值</th><th>说明</th><th>范围/选项</th><th>操作</th></tr></thead><tbody>';
  keys.forEach(key => {
    const meta = editable[key];
    const cur = meta.current !== '' && meta.current !== undefined ? '<code>' + esc(String(meta.current)) + '</code>' : '<i style="color:#95a5a6">(未设置)</i>';
    let rangeText = '';
    if (meta.type === 'int' && meta.range) {
      rangeText = meta.range[0] + ' ~ ' + meta.range[1];
    } else if (meta.type === 'enum' && meta.range) {
      rangeText = meta.range.join('/');
    } else if (meta.type === 'bool') {
      rangeText = 'yes/no';
    }
    html += '<tr><td><code style="font-size:12px">' + esc(key) + '</code></td>' +
      '<td id="auditdv-' + esc(key) + '">' + cur + '</td>' +
      '<td style="font-size:12px;color:#555">' + esc(meta.desc || '') + '</td>' +
      '<td style="font-size:11px;color:#7f8c8d">' + esc(rangeText) + '</td>' +
      '<td><button class="btn btn-primary btn-sm" onclick="editAuditdValue(\'' + esc(key) + '\')">编辑</button></td></tr>';
  });
  html += '</tbody></table>';
  el.innerHTML = html;
}

function editAuditdValue(key) {
  const meta = (auditdConfigData.editable || {})[key] || {};
  const cur = meta.current !== undefined ? String(meta.current) : '';
  let inputHtml;
  if (meta.type === 'enum' && meta.range) {
    inputHtml = '<select id="auditd-input">';
    meta.range.forEach(opt => {
      inputHtml += '<option value="' + esc(opt) + '"' + (opt === cur ? ' selected' : '') + '>' + esc(opt) + '</option>';
    });
    inputHtml += '</select>';
  } else if (meta.type === 'bool') {
    inputHtml = '<select id="auditd-input">' +
      '<option value="yes"' + (cur === 'yes' ? ' selected' : '') + '>yes</option>' +
      '<option value="no"' + (cur === 'no' ? ' selected' : '') + '>no</option></select>';
  } else {
    inputHtml = '<input id="auditd-input" type="number" value="' + cur.replace(/"/g, '&quot;') + '" style="width:110px">';
  }
  const html = '<h3>编辑 auditd 配置</h3>' +
    '<p><code style="font-size:13px;background:#f0f0f0;padding:2px 8px;border-radius:3px">' + esc(key) + '</code></p>' +
    '<p style="color:#7f8c8d;font-size:13px">' + esc(meta.desc || '') + '</p>' +
    '<div class="form-group"><label>新值</label>' + inputHtml + '</div>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end">' +
    '<button class="btn" onclick="hideModal()">取消</button>' +
    '<button class="btn btn-primary" onclick="saveAuditdValue(\'' + esc(key) + '\')">保存</button></div>';
  showModal('编辑 auditd 配置', html);
}

function saveAuditdValue(key) {
  const input = document.getElementById('auditd-input');
  const value = input ? input.value : '';
  api('/api/system/auditd/config', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({key: key, value: value})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) {
      hideModal();
      loadAuditdConfig();
    }
  });
}

// 恢复 auditd.conf 到上次备份(0.1.1-11 功能优化)
function restoreAuditdBackup() {
  if (!confirm('确定恢复 auditd 配置到上次备份吗?\n将覆盖当前配置(改错配置导致审计丢失时使用)。')) return;
  api('/api/system/auditd/restore-backup', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) loadAuditdConfig();
  });
}

// 导出系统安全报告(0.1.1-11 功能优化): 聚合系统状态/安全合规/健康评分为 HTML
function exportSystemReport() {
  showToast('正在生成系统报告...', 'info');
  // 并行拉取多个只读端点聚合数据
  Promise.all([
    api('/api/status'),
    api('/api/system/info'),
    api('/api/system/sysctl/security'),
    api('/api/system/alerts/history?limit=500').catch(() => null),  // 告警摘要(0.1.1-12, 失败不阻断报告)
  ]).then(([status, sysinfo, sysctlSec, alertHist]) => {
    const now = new Date().toLocaleString('zh-CN');
    const healthScore = _computeHealthScore(status);
    const sev = status.by_severity || {};
    const params = (sysctlSec && sysctlSec.params) || [];
    const compliantCount = (sysctlSec && sysctlSec.compliant_count) || 0;
    const nonCompliantCount = (sysctlSec && sysctlSec.non_compliant_count) || 0;
    const total = (sysctlSec && sysctlSec.total) || 0;
    // 告警摘要数据(0.1.1-12 功能拓展): 级别统计 + 最近 10 条明细
    const alertHistory = (alertHist && alertHist.history) || [];
    const alertLevelCount = (alertHist && alertHist.level_count) || {};
    const levelNames = {critical: '严重', high: '高', medium: '中', low: '低'};
    // 生成自包含 HTML 报告(无外部依赖, 离线可开)
    let html = '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">' +
      '<title>系统安全报告 - ' + now + '</title><style>' +
      'body{font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;margin:2em;color:#2c3e50;line-height:1.6}' +
      'h1{border-bottom:3px solid #3498db;padding-bottom:8px}h2{color:#2980b9;margin-top:1.5em;border-left:4px solid #3498db;padding-left:10px}' +
      'table{border-collapse:collapse;width:100%;margin:1em 0}th,td{border:1px solid #ddd;padding:8px;text-align:left;font-size:14px}' +
      'th{background:#f8f9fa}.ok{color:#27ae60;font-weight:600}.fail{color:#c0392b;font-weight:600}' +
      '.meta{color:#7f8c8d;font-size:13px;margin-bottom:1em}.score{font-size:48px;font-weight:700;text-align:center;margin:20px 0}' +
      '</style></head><body>' +
      '<h1>系统安全报告</h1>' +
      '<div class="meta">生成时间: ' + now + ' | 工具: security-baseline v0.1.1-11</div>' +
      '<h2>健康评分</h2>' +
      '<div class="score" style="color:' + (healthScore >= 90 ? '#27ae60' : healthScore >= 70 ? '#2980b9' : healthScore >= 50 ? '#e67e22' : '#c0392b') + '">' + healthScore + ' 分</div>' +
      '<table><tr><th>等级</th><th>总项数</th><th>未通过</th><th>权重</th></tr>' +
      ['high', 'medium', 'low'].map(k => {
        const names = {high: '高危', medium: '中危', low: '低危'};
        const weights = {high: 3, medium: 2, low: 1};
        const t = (sev[k] && sev[k].total) || 0;
        const f = (sev[k] && sev[k].failed) || 0;
        return '<tr><td>' + names[k] + '</td><td>' + t + '</td><td class="' + (f > 0 ? 'fail' : 'ok') + '">' + f + '</td><td>×' + weights[k] + '</td></tr>';
      }).join('') + '</table>' +
      '<h2>内核参数安全合规(等保 2.0)</h2>' +
      '<p>共 ' + total + ' 个安全参数: <span class="ok">' + compliantCount + ' 个合规</span>' +
      (nonCompliantCount > 0 ? ', <span class="fail">' + nonCompliantCount + ' 个不合规</span>' : '') + '</p>' +
      '<table><tr><th>参数名</th><th>当前值</th><th>预期值</th><th>合规</th></tr>' +
      params.map(p => '<tr><td><code>' + String(p.name).replace(/</g, '&lt;') + '</code></td>' +
        '<td>' + String(p.value).replace(/</g, '&lt;') + '</td>' +
        '<td>' + String(p.expected || '-').replace(/</g, '&lt;') + '</td>' +
        '<td class="' + (p.compliant ? 'ok' : 'fail') + '">' + (p.compliant ? '合规' : '不合规') + '</td></tr>').join('') +
      '</table>' +
      // 告警摘要章节(0.1.1-12 功能拓展): 级别统计 + 最近 10 条告警明细
      '<h2>近期告警摘要</h2>' +
      (alertHistory.length === 0
        ? '<p class="ok">✓ 近期无告警记录</p>'
        : '<p>级别统计: ' + ['critical', 'high', 'medium', 'low'].map(k => {
            const colors = {critical: '#c0392b', high: '#e67e22', medium: '#3498db', low: '#95a5a6'};
            return '<span style="color:' + colors[k] + '">' + levelNames[k] + ' ' + (alertLevelCount[k] || 0) + '</span>';
          }).join(' / ') + '(共 ' + alertHistory.length + ' 条, 显示最近 10 条)</p>' +
          '<table><tr><th>时间</th><th>级别</th><th>标题</th><th>来源</th><th>发送</th></tr>' +
          alertHistory.slice(0, 10).map(h => {
            const lc = {critical: '#c0392b', high: '#e67e22', medium: '#3498db', low: '#95a5a6'};
            return '<tr><td style="font-size:13px">' + String(h.ts || '-').replace(/</g, '&lt;') + '</td>' +
              '<td style="color:' + (lc[h.level] || '#333') + '">' + (levelNames[h.level] || h.level || '-') + '</td>' +
              '<td style="font-size:13px">' + String(h.title || '-').replace(/</g, '&lt;') + '</td>' +
              '<td>' + String(h.source || '-').replace(/</g, '&lt;') + '</td>' +
              '<td class="' + (h.sent ? 'ok' : '') + '">' + (h.sent ? '已发送' : '未发送') + '</td></tr>';
          }).join('') + '</table>') +
      '<div class="meta" style="margin-top:2em;border-top:1px solid #ddd;padding-top:1em">' +
      '本报告由 security-baseline Web 面板生成, 供安全合规存档与工单使用。</div>' +
      '</body></html>';
    // 下载 HTML 报告
    const blob = new Blob([html], {type: 'text/html;charset=utf-8'});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'system-security-report-' + new Date().toISOString().slice(0, 10) + '.html';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(a.href);
    showToast('系统安全报告已导出(健康分 ' + healthScore + ')', 'success');
  }).catch(e => {
    if (e && e.need_login) return;
    showToast('报告生成失败: ' + (e.message || '网络错误'), 'error');
  });
}

// ============ 0.1.1-11 功能扩充 D: 审计日志统计图表 ============
function loadAuditLogStats() {
  const hours = document.getElementById('auditLogHours').value;
  api('/api/system/auditd/log?hours=' + hours + '&limit=200').then(d => {
    if (d.error) {
      document.getElementById('auditLogChart').innerHTML = '<div class="error">' + esc(d.error) + '</div>';
      document.getElementById('auditLogTable').innerHTML = '';
      return;
    }
    renderAuditLogChart(d);
    renderAuditLogTable(d);
  });
}

// 审计事件类型统计柱状图(纯 SVG, 无第三方图表库)
function renderAuditLogChart(d) {
  const el = document.getElementById('auditLogChart');
  window._auditLogLastData = d;  // 缓存供类型下钻时重绘(0.1.1-11 功能优化)
  if (!d.file_exists) {
    el.innerHTML = '<div class="hint" style="color:#95a5a6;padding:2em;text-align:center">(' + esc(d.note || 'auditd 未启用') + ')</div>';
    return;
  }
  const stats = d.type_stats || [];
  if (stats.length === 0) {
    el.innerHTML = '<div class="hint" style="color:#95a5a6;padding:2em;text-align:center">(最近 ' + (d.hours || 24) + ' 小时无审计事件)</div>';
    return;
  }
  const maxCount = Math.max(...stats.map(s => s.count), 1);
  // 取前 10 类展示(其余归为其他)
  const top = stats.slice(0, 10);
  const barH = 26;
  const gap = 8;
  const labelW = 160;
  const chartW = 800;
  const valueW = 60;
  const barMaxW = chartW - labelW - valueW - 20;
  const height = top.length * (barH + gap) + 30;
  // 颜色按数量梯度(多=红, 中=蓝, 少=灰)
  function barColor(count) {
    const ratio = count / maxCount;
    if (ratio > 0.6) return '#e74c3c';
    if (ratio > 0.3) return '#3498db';
    return '#95a5a6';
  }
  let svg = '<svg width="' + chartW + '" height="' + height + '" style="background:#fff;border-radius:6px">';
  top.forEach((s, i) => {
    const y = 10 + i * (barH + gap);
    const w = Math.max(2, (s.count / maxCount) * barMaxW);
    const color = barColor(s.count);
    // 点击柱状图下钻过滤该类型(0.1.1-11 功能优化): 表格只显示该类型事件
    svg += '<g onclick="filterAuditLogByType(\'' + esc(s.type) + '\')" style="cursor:pointer">' +
      '<text x="' + (labelW - 8) + '" y="' + (y + barH / 2 + 4) + '" font-size="12" fill="#555" text-anchor="end" style="text-decoration:underline">' +
      esc(s.name) + '</text>' +
      '<rect x="' + labelW + '" y="' + y + '" width="' + w + '" height="' + barH + '" fill="' + color + '" rx="3">' +
      '<title>' + esc(s.type) + ': ' + s.count + ' 条(点击只看该类型)</title></rect>' +
      '<text x="' + (labelW + w + 6) + '" y="' + (y + barH / 2 + 4) + '" font-size="12" fill="#2c3e50" font-weight="600">' + s.count + '</text>' +
      '</g>';
  });
  svg += '</svg>';
  // 类型过滤状态提示(0.1.1-11 功能优化): 下钻后显示清除入口
  const typeFilterHint = window._auditLogTypeFilter
    ? ' | <span style="color:#3498db">已过滤: ' + esc(window._auditLogTypeFilter) + '</span> <span onclick="filterAuditLogByType(\'\')" style="cursor:pointer;color:#e67e22;text-decoration:underline">[清除]</span>'
    : '';
  const summary = '<div style="font-size:12px;color:#7f8c8d;margin-top:6px">最近 ' + (d.hours || 24) +
    ' 小时共 ' + (d.total_parsed || 0) + ' 条审计事件, ' + stats.length + ' 种类型(取前 ' + top.length + ' 类展示, 点击柱条下钻)' +
    typeFilterHint + '</div>';
  el.innerHTML = svg + summary;
}

// 按类型下钻过滤审计日志(0.1.1-11 功能优化): 点击柱状图某类, 表格只显示该类型
function filterAuditLogByType(type) {
  window._auditLogTypeFilter = type || '';
  // 用缓存的 recent 重新渲染表格(纯前端过滤, 不重新请求)
  if (window._auditLogRecentCache !== undefined) {
    renderAuditLogTable({file_exists: true, recent: window._auditLogRecentCache});
  }
  // 刷新图表的过滤状态提示
  const chartEl = document.getElementById('auditLogChart');
  if (chartEl && chartEl.innerHTML) {
    // 重新拉一次数据渲染图表(带过滤提示); 避免重新请求时用缓存数据
    if (window._auditLogLastData) {
      renderAuditLogChart(window._auditLogLastData);
    }
  }
}

// 最近审计事件明细表
// 审计日志过滤状态(0.1.1-11 功能优化): 搜索关键词过滤
let auditLogFilterState = { search: '' };
let _auditLogFilterTimer = null;

function onAuditLogFilterChange() {
  clearTimeout(_auditLogFilterTimer);
  _auditLogFilterTimer = setTimeout(() => {
    auditLogFilterState.search = (document.getElementById('auditLogSearch').value || '').toLowerCase();
    // 用缓存的 recent 重新渲染(不重新请求后端, 过滤是纯前端操作)
    if (window._auditLogRecentCache !== undefined) {
      renderAuditLogTable({file_exists: true, recent: window._auditLogRecentCache});
    }
  }, 250);
}

function renderAuditLogTable(d) {
  const el = document.getElementById('auditLogTable');
  if (!d.file_exists) { el.innerHTML = ''; return; }
  const recent = d.recent || [];
  // 缓存供详情弹窗与过滤用(0.1.1-11 功能优化)
  if (window._auditLogRecentCache === undefined || (d.recent && d.recent.length >= 0)) {
    window._auditLogRecentCache = recent;
  }
  // 搜索过滤(0.1.1-11 功能优化): 匹配类型/命令/路径/摘要/时间
  let filtered = recent;
  if (auditLogFilterState.search) {
    const q = auditLogFilterState.search;
    filtered = recent.filter(r => {
      const haystack = ((r.type || '') + ' ' + (r.name || '') + ' ' + (r.summary || '') + ' ' + (r.ts || '')).toLowerCase();
      return haystack.indexOf(q) >= 0;
    });
  }
  // 类型下钻过滤(0.1.1-11 功能优化): 点击柱状图某类后只显示该类型
  if (window._auditLogTypeFilter) {
    filtered = filtered.filter(r => r.type === window._auditLogTypeFilter);
  }
  // 过滤计数显示
  const countEl = document.getElementById('auditLogCount');
  if (countEl) {
    const isFiltered = auditLogFilterState.search || window._auditLogTypeFilter;
    countEl.textContent = isFiltered
      ? '显示 ' + filtered.length + '/' + recent.length + ' 条'
      : '共 ' + recent.length + ' 条';
  }
  if (filtered.length === 0) {
    el.innerHTML = '<div class="hint" style="color:#95a5a6;padding:1.5em;text-align:center">' +
      (recent.length === 0 ? '(无最近事件)' : '(无匹配事件, 试试调整搜索词)') + '</div>';
    return;
  }
  let html = '<table><thead><tr><th>时间</th><th>类型</th><th>摘要</th><th>操作</th></tr></thead><tbody>';
  filtered.slice(0, 50).forEach((r, idx) => {
    html += '<tr><td style="font-size:12px;white-space:nowrap">' + esc(r.ts) + '</td>' +
      '<td><span class="badge" style="background:#3498db;color:#fff;padding:2px 6px;border-radius:3px;font-size:11px">' + esc(r.name) + '</span></td>' +
      '<td style="font-size:12px;word-break:break-all;max-width:420px">' + esc(r.summary) + '</td>' +
      '<td><button class="btn btn-primary btn-sm" onclick="showAuditLogDetail(' + idx + ')" title="查看完整字段">详情</button></td></tr>';
  });
  html += '</tbody></table>';
  if (filtered.length > 50) html += '<div class="hint" style="color:#7f8c8d;font-size:12px;padding:6px">仅显示前 50 条, 共 ' + filtered.length + ' 条</div>';
  el.innerHTML = html;
}

// 审计日志单条事件详情弹窗(0.1.1-11 功能优化): 展示完整字段
function showAuditLogDetail(idx) {
  const r = (window._auditLogRecentCache || [])[idx];
  if (!r) { showToast('事件不存在', 'error'); return; }
  const fields = r.fields || {};
  // 字段中文映射(常见审计字段)
  const fieldNames = {
    exe: '执行路径', comm: '命令名', uid: '用户 ID', auid: '审计用户',
    ses: '会话 ID', res: '结果', result: '结果', success: '是否成功',
    terminal: '终端', hostname: '主机名', addr: 'IP 地址',
    name: '对象名', path: '文件路径',
  };
  let fieldRows = '';
  const keys = Object.keys(fields);
  if (keys.length === 0) {
    fieldRows = '<tr><td colspan="2" style="color:#95a5a6;text-align:center;padding:1em">(无字段数据)</td></tr>';
  } else {
    keys.sort().forEach(k => {
      const label = fieldNames[k] || k;
      fieldRows += '<tr><td style="font-size:12px;color:#7f8c8d;white-space:nowrap">' + esc(label) + '</td>' +
        '<td style="font-size:12px;word-break:break-all"><code>' + esc(String(fields[k])) + '</code></td></tr>';
    });
  }
  const html = '<div style="margin-bottom:12px">' +
    '<div style="font-size:13px;margin-bottom:4px"><b>时间:</b> ' + esc(r.ts) + '</div>' +
    '<div style="font-size:13px;margin-bottom:4px"><b>类型:</b> ' + esc(r.name) + ' (<code>' + esc(r.type) + '</code>)</div>' +
    '<div style="font-size:13px"><b>摘要:</b> ' + esc(r.summary) + '</div></div>' +
    '<h4 style="margin:10px 0 6px">完整字段</h4>' +
    '<table style="font-size:12px">' + fieldRows + '</table>';
  showModal('审计事件详情', html);
}

// ============ 0.1.1-11 功能扩充 C: 内核参数可编辑表格 ============
function loadSysctlEditable() {
  const el = document.getElementById('sysctlEditableTable');
  if (el.style.display === 'block') {
    el.style.display = 'none';
    return;
  }
  el.style.display = 'block';
  el.innerHTML = '<div class="loading">加载中...</div>';
  // 用安全合规端点取白名单参数当前值(与后端 _SYSCTL_EDITABLE_KEYS 对齐)
  api('/api/system/sysctl/security').then(d => {
    if (d.error) { el.innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    renderSysctlEditable(d.params || []);
  });
}

function renderSysctlEditable(params) {
  const el = document.getElementById('sysctlEditableTable');
  if (params.length === 0) {
    el.innerHTML = '<div class="hint" style="color:#95a5a6;padding:2em;text-align:center">(无可编辑参数)</div>';
    return;
  }
  let html = '<table><thead><tr><th>参数名</th><th>当前值</th><th>合规</th><th>说明</th><th>操作</th></tr></thead><tbody>';
  params.forEach(p => {
    const compliantBadge = p.compliant ? '<span class="badge ok">合规</span>' : '<span class="badge medium">可调整</span>';
    html += '<tr><td style="font-size:12px;word-break:break-all;max-width:260px"><code>' + esc(p.name) + '</code></td>' +
      '<td id="sysctlv-' + esc(p.name).replace(/[.]/g, '_') + '"><code>' + esc(String(p.value)) + '</code></td>' +
      '<td>' + compliantBadge + '</td>' +
      '<td style="font-size:12px;color:#555">' + esc(p.description || '') + '</td>' +
      '<td><button class="btn btn-primary btn-sm" onclick="editSysctlValue(\'' + esc(p.name) + '\',\'' + esc(String(p.value)) + '\')">编辑</button></td></tr>';
  });
  html += '</tbody></table>';
  el.innerHTML = html;
}

function editSysctlValue(name, cur) {
  const html = '<h3>编辑内核参数</h3>' +
    '<p><code style="font-size:12px;background:#f0f0f0;padding:2px 8px;border-radius:3px;word-break:break-all">' + esc(name) + '</code></p>' +
    '<div class="form-group"><label>当前值</label><div><code>' + esc(cur) + '</code></div></div>' +
    '<div class="form-group"><label>新值</label><input id="sysctl-input" type="number" value="' + String(cur).replace(/"/g, '&quot;') + '" style="width:120px"></div>' +
    '<div class="form-group"><label style="font-weight:normal"><input type="checkbox" id="sysctl-persist" checked> 持久化到 /etc/sysctl.d(重启保留; 不勾=仅运行时生效, 适合临时试用)</label></div>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end">' +
    '<button class="btn" onclick="hideModal()">取消</button>' +
    '<button class="btn btn-primary" onclick="saveSysctlValue(\'' + esc(name) + '\')">保存</button></div>';
  showModal('编辑内核参数', html);
}

function saveSysctlValue(name) {
  const input = document.getElementById('sysctl-input');
  const persist = document.getElementById('sysctl-persist').checked;
  const value = input ? input.value : '';
  api('/api/system/sysctl/param', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({key: name, value: value, persist: persist})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) {
      hideModal();
      loadSysctlEditable();
      loadSysctl();  // 同步刷新只读列表
    }
  });
}

// 一键恢复内核参数到安全基线目标值(0.1.1-11 功能优化)
function restoreSysctlBaseline() {
  if (!confirm('确定恢复全部内核参数到安全基线目标值吗?\n将覆盖当前自定义值并持久化到 /etc/sysctl.d/。')) return;
  showToast('正在恢复内核参数基线...', 'info');
  api('/api/system/sysctl/restore-baseline', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({persist: true})}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    const okCount = d.restored_count || 0;
    const total = d.total || 0;
    if (d.success) {
      showToast('基线恢复完成: ' + okCount + '/' + total + ' 个内核参数已恢复', 'success');
    } else {
      // 部分失败: 显示失败项详情
      const failed = (d.restored || []).filter(r => !r.ok);
      let failMsg = '基线恢复部分失败: ' + okCount + '/' + total + ' 成功, ' + failed.length + ' 失败';
      if (failed.length > 0) {
        failMsg += '(' + failed.slice(0, 3).map(f => f.key.split('.').pop()).join(',') + (failed.length > 3 ? '...' : '') + ')';
      }
      showToast(failMsg, 'error');
    }
    // 刷新可编辑表格与只读列表(0.1.1-11 功能优化)
    loadSysctlEditable();
    loadSysctl();
  });
}

// 文件完整性监控(变更检测/基线建立/监控文件管理)
function loadIntegrity() {
  Promise.all([
    api('/api/system/integrity'),
    api('/api/system/integrity/watch-files'),
  ]).then(([integrity, watchFiles]) => {
    if (integrity.error) {
      document.getElementById('integrityTable').innerHTML = '<div class="error">' + esc(integrity.error) +
        '<br><button class="btn btn-primary" onclick="buildIntegrityBaseline()" style="margin-top:10px">📸 建立基线</button></div>';
      document.getElementById('integrityBadge').style.display = 'none';
      return;
    }
    renderIntegrity(integrity, watchFiles);
  }).catch(() => {
    document.getElementById('integrityTable').innerHTML = '<div class="error">加载完整性检测失败</div>';
  });
}

function renderIntegrity(integrity, watchFiles) {
  const changes = integrity.changes || [];
  const total = integrity.total_changes || 0;
  const hasCritical = integrity.has_critical;
  // 完整性徽章(有变更时高亮提示)
  const badge = document.getElementById('integrityBadge');
  if (badge) {
    if (hasCritical) {
      badge.style.display = 'inline-block';
      badge.textContent = '🚨 ' + total + ' 个变更(含严重)';
      badge.className = 'sec-badge sec-badge-warning';
    } else if (total > 0) {
      badge.style.display = 'inline-block';
      badge.textContent = '⚠️ ' + total + ' 个变更';
      badge.className = 'sec-badge sec-badge-warning';
    } else {
      badge.style.display = 'inline-block';
      badge.textContent = '✓ 完整性正常';
      badge.className = 'sec-badge sec-badge-ok';
    }
  }
  // 基线时间显示
  const tsEl = document.getElementById('baselineTs');
  if (tsEl && integrity.baseline_ts) {
    tsEl.textContent = '基线时间: ' + integrity.baseline_ts + ' | 检测 ' + (integrity.checked_files || 0) + ' 个文件';
  }
  // 变更列表
  let html = '';
  if (changes.length === 0) {
    html = '<p style="color:#27ae60;padding:2em;text-align:center">✓ 未发现文件完整性变更, 关键文件与基线一致</p>';
  } else {
    html = '<table><thead><tr><th>文件路径</th><th>变更类型</th><th>严重度</th><th>变更详情</th></tr></thead><tbody>';
    changes.forEach(c => {
      const typeBadge = c.change_type === 'modified' ? '<span class="badge fail">内容变更</span>'
        : c.change_type === 'deleted' ? '<span class="badge fail">被删除</span>'
        : c.change_type === 'created' ? '<span class="badge medium">被创建</span>'
        : c.change_type === 'mode_changed' ? '<span class="badge medium">权限变更</span>'
        : '<span class="badge low">' + (c.change_type || 'unknown') + '</span>';
      const sevBadge = c.severity === 'critical' ? '<span class="badge fail">严重</span>'
        : c.severity === 'high' ? '<span class="badge medium">高</span>'
        : '<span class="badge low">中</span>';
      const rowClass = c.severity === 'critical' ? 'row-fail' : '';
      html += '<tr class="' + rowClass + '"><td style="font-size:12px;word-break:break-all;max-width:220px"><code>' + esc(c.path) + '</code></td>' +
        '<td>' + typeBadge + '</td><td>' + sevBadge + '</td>' +
        '<td style="font-size:12px;word-break:break-all;max-width:320px">' + (c.detail || '-') + '</td></tr>';
    });
    html += '</tbody></table>';
  }
  // 监控文件摘要
  const watched = (watchFiles && watchFiles.total) || 0;
  if (watched > 0) {
    html += '<p style="font-size:12px;color:#7f8c8d;margin-top:12px">当前监控 ' + watched + ' 个文件' +
      (watchFiles.baseline_ts ? ', 基线时间: ' + watchFiles.baseline_ts : '') + '</p>';
  }
  document.getElementById('integrityTable').innerHTML = html;
}

// 建立完整性基线(记录关键文件当前状态)
function buildIntegrityBaseline() {
  if (!confirm('确定建立文件完整性基线吗? 将记录默认 12 个关键文件(passwd/shadow/sudoers/sshd_config 等)的当前状态(md5/权限/大小), 供后续变更检测比对。')) return;
  api('/api/system/integrity/baseline', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({})}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    showToast('基线已建立: ' + (d.total || 0) + ' 个文件, ' + (d.updated || 0) + ' 个更新', 'success');
    loadIntegrity();
  });
}

// 监控文件列表弹窗(当前监控的文件及其状态)
function loadWatchFiles() {
  api('/api/system/integrity/watch-files').then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    const files = d.files || [];
    let html = '<h3>监控文件列表(' + d.total + ' 个)</h3>' +
      '<p style="color:#7f8c8d;font-size:13px">基线文件: ' + (d.baseline_file || '-') +
      (d.baseline_ts ? ', 基线时间: ' + d.baseline_ts : '') + '</p>';
    html += '<div class="actions" style="margin-bottom:12px">' +
      '<input id="newWatchPath" placeholder="添加监控文件(绝对路径, 如 /etc/custom.conf)" style="flex:1">' +
      '<button class="btn btn-primary" onclick="addWatchFile()">➕ 添加</button></div>';
    html += '<table><thead><tr><th>文件路径</th><th>存在</th><th>MD5 前缀</th><th>大小</th><th>权限</th><th>类型</th><th>操作</th></tr></thead><tbody>';
    if (files.length === 0) html += '<tr><td colspan="7" style="text-align:center;color:#95a5a6;padding:2em">(无监控文件, 先建立基线)</td></tr>';
    files.forEach(f => {
      const existsBadge = f.exists ? '<span class="badge ok">存在</span>' : '<span class="badge medium">不存在</span>';
      const customBadge = f.custom ? '<span class="badge medium">自定义</span>' : '<span class="badge low">默认</span>';
      html += '<tr><td style="font-size:12px;word-break:break-all;max-width:240px"><code>' + esc(f.path) + '</code></td>' +
        '<td>' + existsBadge + '</td><td style="font-size:12px">' + (f.md5_prefix || '-') + '</td>' +
        '<td style="font-size:12px">' + (f.size !== null && f.size !== undefined ? f.size : '-') + '</td>' +
        '<td style="font-size:12px">' + (f.mode || '-') + '</td><td>' + customBadge + '</td>' +
        '<td>' + (f.custom ? '<button class="btn btn-danger btn-sm" onclick="removeWatchFile(\'' + f.path.replace(/'/g, "\\'") + '\')">移除</button>' : '<span style="color:#95a5a6;font-size:12px">内置</span>') + '</td></tr>';
    });
    html += '</tbody></table>';
    showModal('监控文件列表', html);
  });
}

// 添加监控文件(自定义监控文件)
function addWatchFile() {
  const path = document.getElementById('newWatchPath').value.trim();
  if (!path) { showToast('请输入监控文件路径(绝对路径)', 'error'); return; }
  api('/api/system/integrity/watch-files', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({path: path})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) loadWatchFiles();
  });
}

// 移除监控文件(停止监控)
function removeWatchFile(path) {
  if (!confirm('确定移除监控文件 ' + path + ' 吗? 将停止检测此文件的完整性变更。')) return;
  api('/api/system/integrity/watch-files?path=' + encodeURIComponent(path), {method: 'DELETE'}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) loadWatchFiles();
  });
}

// 证书管理(证书列表/到期提醒/详情)
let certificatesData = [];

function loadCertificates() {
  const warnDays = document.getElementById('certWarnDays').value;
  Promise.all([
    api('/api/system/certificates?warn_days=' + warnDays),
    api('/api/system/certificates/expiry?warn_days=' + warnDays),
  ]).then(([certs, expiry]) => {
    if (certs.error) { document.getElementById('certificatesTable').innerHTML = '<div class="error">' + esc(certs.error) + '</div>'; return; }
    certificatesData = certs.certificates || [];
    renderCertificates(certificatesData, certs.total, certs.expiring_soon, certs.expired);
    // 到期提醒徽章(有即将到期或已过期证书时高亮提示)
    const badge = document.getElementById('certExpiryBadge');
    if (expiry.has_critical && badge) {
      const total = (expiry.expiring_count || 0) + (expiry.expired_count || 0);
      badge.style.display = 'inline-block';
      badge.textContent = '⚠️ ' + total + ' 个证书需处理';
      badge.className = 'sec-badge sec-badge-warning';
    } else if (badge) {
      badge.style.display = 'inline-block';
      badge.textContent = '✓ 证书有效';
      badge.className = 'sec-badge sec-badge-ok';
    }
  }).catch(() => {
    document.getElementById('certificatesTable').innerHTML = '<div class="error">加载证书列表失败</div>';
  });
}

function renderCertificates(certs, total, expiringSoon, expired) {
  let html = '<p style="font-size:13px;color:#7f8c8d;margin-bottom:10px">共 ' + (total || 0) + ' 个证书' +
    (expiringSoon > 0 ? ', <span style="color:#e67e22;font-weight:600">' + expiringSoon + ' 个即将到期</span>' : '') +
    (expired > 0 ? ', <span style="color:#c0392b;font-weight:600">' + expired + ' 个已过期</span>' : '') + '</p>';
  html += '<table><thead><tr><th>路径</th><th>主体(Subject)</th><th>颁发者(Issuer)</th><th>到期时间</th><th>剩余天数</th><th>状态</th><th>操作</th></tr></thead><tbody>';
  if (certs.length === 0) {
    html += '<tr><td colspan="7" style="text-align:center;color:#95a5a6;padding:2em">(未找到证书, 常见目录: /etc/pki/tls/certs /etc/ssl/certs)</td></tr>';
  }
  certs.forEach(c => {
    const statusBadge = c.status === 'valid' ? '<span class="badge ok">有效</span>'
      : c.status === 'expiring' ? '<span class="badge medium">即将到期</span>'
      : c.status === 'expired' ? '<span class="badge fail">已过期</span>'
      : '<span class="badge low">' + (c.status || 'unknown') + '</span>';
    const daysColor = c.days_left !== null && c.days_left !== undefined
      ? (c.days_left < 0 ? '#c0392b' : c.days_left <= 30 ? '#e67e22' : '#2c3e50') : '#95a5a6';
    const daysText = c.days_left !== null && c.days_left !== undefined
      ? (c.days_left < 0 ? '已过期 ' + Math.abs(c.days_left) + ' 天' : '剩 ' + c.days_left + ' 天') : '-';
    const rowClass = c.status === 'expired' ? 'row-fail' : c.status === 'expiring' ? 'row-fail' : '';
    html += '<tr class="' + rowClass + '"><td style="font-size:12px;word-break:break-all;max-width:200px"><code>' + esc(c.path) + '</code></td>' +
      '<td style="font-size:12px;word-break:break-all;max-width:180px">' + (c.subject || '-').substring(0, 40) + '</td>' +
      '<td style="font-size:12px;word-break:break-all;max-width:150px">' + (c.issuer || '-').substring(0, 30) + '</td>' +
      '<td style="font-size:12px">' + (c.not_after || '-') + '</td>' +
      '<td style="color:' + daysColor + ';font-weight:' + (c.days_left !== null && c.days_left <= 30 ? '700' : '400') + '">' + daysText + '</td>' +
      '<td>' + statusBadge + '</td>' +
      '<td><button class="btn btn-primary btn-sm" onclick="viewCertDetail(\'' + c.path.replace(/'/g, "\\'") + '\')">详情</button></td></tr>';
  });
  html += '</tbody></table>';
  document.getElementById('certificatesTable').innerHTML = html;
}

// 到期检查弹窗(即将到期/已过期证书列表)
function loadCertExpiry() {
  const warnDays = document.getElementById('certWarnDays').value;
  api('/api/system/certificates/expiry?warn_days=' + warnDays).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    let html = '<h3>证书到期检查(' + warnDays + ' 天内)</h3>';
    // 已过期证书(最高优先级)
    if ((d.expired || []).length > 0) {
      html += '<h4 style="color:#c0392b">已过期证书(' + d.expired.length + ' 个, 需立即处理)</h4><table><thead><tr><th>路径</th><th>主体</th><th>过期时间</th></tr></thead><tbody>';
      d.expired.forEach(c => {
        html += '<tr class="row-fail"><td style="font-size:12px"><code>' + esc(c.path) + '</code></td>' +
          '<td style="font-size:12px">' + (c.subject || '-').substring(0, 40) + '</td>' +
          '<td style="font-size:12px;color:#c0392b">' + (c.not_after || '-') + '</td></tr>';
      });
      html += '</tbody></table>';
    }
    // 即将到期证书(次优先级)
    if ((d.expiring || []).length > 0) {
      html += '<h4 style="color:#e67e22;margin-top:16px">即将到期证书(' + d.expiring.length + ' 个, 需优先处理)</h4><table><thead><tr><th>路径</th><th>主体</th><th>剩余天数</th></tr></thead><tbody>';
      d.expiring.forEach(c => {
        html += '<tr class="row-fail"><td style="font-size:12px"><code>' + esc(c.path) + '</code></td>' +
          '<td style="font-size:12px">' + (c.subject || '-').substring(0, 40) + '</td>' +
          '<td style="font-size:12px;color:#e67e22;font-weight:700">剩 ' + c.days_left + ' 天</td></tr>';
      });
      html += '</tbody></table>';
    }
    if ((d.expired || []).length === 0 && (d.expiring || []).length === 0) {
      html += '<p style="color:#27ae60;padding:2em;text-align:center">✓ 无即将到期或已过期证书, 证书状态良好</p>';
    }
    showModal('证书到期检查', html);
  });
}

// 证书详情弹窗(完整 subject/issuer/有效期/指纹/签名算法)
function viewCertDetail(path) {
  api('/api/system/certificates/detail?path=' + encodeURIComponent(path)).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    const statusBadge = d.status === 'valid' ? '<span class="badge ok">有效</span>'
      : d.status === 'expiring' ? '<span class="badge medium">即将到期</span>'
      : d.status === 'expired' ? '<span class="badge fail">已过期</span>'
      : '<span class="badge low">' + (d.status || 'unknown') + '</span>';
    let html = '<h3>证书详情</h3>' +
      '<p><b>路径:</b> <code style="font-size:12px">' + d.path + '</code></p>' +
      '<p><b>状态:</b> ' + statusBadge + ' <b>剩余天数:</b> ' + (d.days_left !== null && d.days_left !== undefined ? (d.days_left < 0 ? '已过期 ' + Math.abs(d.days_left) + ' 天' : '剩 ' + d.days_left + ' 天') : '-') + '</p>' +
      '<p><b>主体(Subject):</b> ' + (d.subject || '-') + '</p>' +
      '<p><b>颁发者(Issuer):</b> ' + (d.issuer || '-') + '</p>' +
      '<p><b>有效期:</b> ' + (d.not_before || '-') + ' 至 ' + (d.not_after || '-') + '</p>' +
      (d.signature_algorithm ? '<p><b>签名算法:</b> ' + d.signature_algorithm + '</p>' : '') +
      (d.public_key_type ? '<p><b>公钥类型:</b> ' + d.public_key_type + '</p>' : '') +
      (d.fingerprint ? '<p><b>SHA256 指纹:</b> <code style="font-size:12px;word-break:break-all">' + d.fingerprint + '</code></p>' : '');
    showModal('证书详情', html);
  });
}

// 系统更新检查(可更新包/安全更新/更新历史)
let sysUpdatesData = [];

function loadSysUpdates() {
  const filter = document.getElementById('updateFilter').value;
  let url = '/api/system/updates?limit=200';
  if (filter === 'security') url += '&security_only=true';
  Promise.all([
    api(url),
    api('/api/system/updates/security'),
  ]).then(([updates, security]) => {
    if (updates.error) { document.getElementById('sysUpdatesTable').innerHTML = '<div class="error">' + esc(updates.error) + '</div>'; return; }
    sysUpdatesData = updates.updates || [];
    renderSysUpdates(sysUpdatesData, updates.package_manager, updates.security_count);
    // 安全更新徽章(有安全更新时高亮提示)
    const badge = document.getElementById('securityUpdateBadge');
    if (security.count > 0 && badge) {
      badge.style.display = 'inline-block';
      badge.textContent = '⚠️ ' + security.count + ' 个安全更新';
      badge.className = 'sec-badge sec-badge-warning';
    } else if (badge) {
      badge.style.display = 'inline-block';
      badge.textContent = '✓ 无安全更新';
      badge.className = 'sec-badge sec-badge-ok';
    }
  }).catch(() => {
    document.getElementById('sysUpdatesTable').innerHTML = '<div class="error">加载更新检查失败</div>';
  });
}

function renderSysUpdates(updates, pm, secCount) {
  let html = '<p style="font-size:13px;color:#7f8c8d;margin-bottom:10px">共 ' + updates.length + ' 个可更新包(' + (pm || '-') + ')' +
    (secCount > 0 ? ', 其中 <span style="color:#c0392b;font-weight:600">' + secCount + ' 个安全更新</span>' : '') + '</p>';
  html += '<table><thead><tr><th>包名</th><th>新版本</th><th>仓库</th><th>类型</th></tr></thead><tbody>';
  if (updates.length === 0) {
    html += '<tr><td colspan="4" style="text-align:center;color:#27ae60;padding:2em">✓ 系统已最新, 无可更新包</td></tr>';
  }
  updates.slice(0, 100).forEach(u => {
    const typeBadge = u.security ? '<span class="badge fail">安全更新</span>' : '<span class="badge low">常规更新</span>';
    html += '<tr' + (u.security ? ' class="row-fail"' : '') + '><td><code>' + esc(u.name) + '</code></td>' +
      '<td style="font-size:12px">' + (u.version || '-') + '</td>' +
      '<td style="font-size:12px">' + (u.repo || '-') + '</td><td>' + typeBadge + '</td></tr>';
  });
  html += '</tbody></table>';
  if (updates.length > 100) html += '<div class="hint" style="color:#7f8c8d;font-size:12px;padding:8px">仅显示前 100 个, 共 ' + updates.length + ' 个</div>';
  document.getElementById('sysUpdatesTable').innerHTML = html;
}

// 更新历史(更新记录/操作类型/包数/用户)
function loadUpdateHistory() {
  api('/api/system/updates/history?limit=30').then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    const history = d.history || [];
    let html = '<h3>更新历史(' + d.total + ' 条, 来源: ' + (d.source || '-') + ')</h3>';
    if (history.length === 0) {
      html += '<p style="color:#95a5a6">(无更新历史记录)</p>';
    } else {
      html += '<table><thead><tr><th>时间</th><th>操作</th><th>包数/详情</th><th>用户</th></tr></thead><tbody>';
      history.slice(0, 30).forEach(h => {
        html += '<tr><td style="font-size:12px">' + (h.date || '-') + '</td>' +
          '<td style="font-size:12px;word-break:break-all;max-width:240px">' + (h.action || '-').substring(0, 50) + '</td>' +
          '<td style="font-size:12px">' + (h.packages || '-').substring(0, 40) + '</td>' +
          '<td style="font-size:12px">' + (h.user || '-') + '</td></tr>';
      });
      html += '</tbody></table>';
    }
    showModal('系统更新历史', html);
  });
}

// 防火墙状态(firewalld/iptables/nftables 状态与规则摘要)
function loadFirewall() {
  Promise.all([
    api('/api/system/firewall'),
    api('/api/system/firewall/summary'),
  ]).then(([fw, summary]) => {
    let html = '';
    // firewalld 状态
    const fwActive = fw.firewalld && fw.firewalld.active;
    const fwBadge = fwActive ? '<span class="badge ok">运行中</span>' : '<span class="badge medium">未运行</span>';
    html += '<p><b>firewalld:</b> ' + fwBadge +
      (fw.firewalld.default_zone ? ' 默认 zone: <code>' + esc(fw.firewalld.default_zone) + '</code>' : '') +
      (fw.firewalld.enabled ? ' (自启: ' + esc(fw.firewalld.enabled) + ')' : '') + '</p>';
    // firewalld 放行策略
    if (fwActive) {
      const services = fw.firewalld.services || [];
      const ports = fw.firewalld.ports || [];
      if (services.length > 0) html += '<p><b>放行服务:</b> <code>' + services.slice(0, 10).join('</code>, <code>') + '</code></p>';
      if (ports.length > 0) html += '<p><b>放行端口:</b> <code>' + ports.slice(0, 10).join('</code>, <code>') + '</code></p>';
      if (services.length === 0 && ports.length === 0) html += '<p style="color:#e67e22">未放行任何服务/端口(默认拒绝)</p>';
      // zones
      const zones = fw.firewalld.zones || {};
      if (Object.keys(zones).length > 0) {
        html += '<h4 style="margin-top:12px">活动 zone(' + Object.keys(zones).length + ' 个)</h4><table><thead><tr><th>zone</th><th>接口</th><th>源地址</th></tr></thead><tbody>';
        for (const [zone, data] of Object.entries(zones)) {
          html += '<tr><td><code>' + esc(zone) + '</code></td><td style="font-size:12px">' + esc((data.interfaces || []).join(', ')) + '</td><td style="font-size:12px">' + esc((data.sources || []).join(', ')) + '</td></tr>';
        }
        html += '</tbody></table>';
      }
    }
    // iptables 规则摘要
    const chains = (fw.iptables && fw.iptables.chains) || [];
    if (chains.length > 0) {
      html += '<h4 style="margin-top:12px">iptables 规则(' + (fw.iptables.rules_count || 0) + ' 条)</h4><table><thead><tr><th>chain</th><th>默认策略</th><th>规则数</th></tr></thead><tbody>';
      chains.forEach(chain => {
        const policyBadge = chain.policy === 'DROP' || chain.policy === 'REJECT' ? '<span class="badge fail">' + chain.policy + '</span>' : '<span class="badge ok">' + chain.policy + '</span>';
        html += '<tr><td><code>' + esc(chain.chain) + '</code></td><td>' + policyBadge + '</td><td>' + chain.rules_count + '</td></tr>';
      });
      html += '</tbody></table>';
    }
    // nftables 状态
    if (fw.nftables && fw.nftables.active) {
      html += '<p style="margin-top:12px"><b>nftables:</b> <span class="badge ok">活动</span> ' + (fw.nftables.tables_count || 0) + ' 个表</p>';
    }
    // 规则摘要(人类可读)
    if (summary.summary && summary.summary.length > 0) {
      html += '<h4 style="margin-top:12px">放行策略摘要</h4><ul style="font-size:13px;margin-left:18px">';
      summary.summary.forEach(line => {
        html += '<li>' + esc(line) + '</li>';
      });
      html += '</ul>';
    }
    document.getElementById('firewallInfo').innerHTML = html;
  }).catch(() => {
    document.getElementById('firewallInfo').innerHTML = '<div class="error">加载防火墙状态失败</div>';
  });
}

// SELinux 状态(getenforce/sestatus/布尔值摘要)
function loadSelinux() {
  api('/api/system/selinux').then(d => {
    if (d.error) { document.getElementById('selinuxInfo').innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    const mode = d.mode || 'unknown';
    const modeBadge = mode === 'enforcing' ? '<span class="badge ok">enforcing(强制)</span>'
      : mode === 'permissive' ? '<span class="badge medium">permissive(宽容)</span>'
      : '<span class="badge low">disabled(禁用)</span>';
    let html = '<p><b>SELinux 状态:</b> ' + modeBadge +
      ' <b>启用:</b> ' + (d.enabled ? '<span class="badge ok">是</span>' : '<span class="badge medium">否</span>') +
      (d.policy ? ' <b>策略:</b> <code>' + d.policy + '</code>' : '') + '</p>';
    // 模式切换按钮(仅启用时显示, 高危操作)
    if (d.enabled && mode !== 'disabled') {
      html += '<div class="actions" style="margin:12px 0">' +
        '<span style="font-size:13px;color:#7f8c8d">模式切换(临时生效, 重启恢复):</span> ';
      if (mode === 'enforcing') {
        html += '<button class="btn btn-warning" onclick="setSelinuxMode(\'permissive\')">切换为 permissive(宽容)</button>';
      } else {
        html += '<button class="btn btn-success" onclick="setSelinuxMode(\'enforcing\')">切换为 enforcing(强制)</button>';
      }
      html += '</div>';
    }
    // 关键布尔值摘要
    const booleans = d.booleans || [];
    if (booleans.length > 0) {
      html += '<h4 style="margin-top:12px">关键布尔值(前 ' + booleans.length + ' 个)</h4><table><thead><tr><th>名称</th><th>值</th></tr></thead><tbody>';
      booleans.forEach(b => {
        const valueBadge = b.value === 'on' ? '<span class="badge ok">on</span>' : '<span class="badge medium">off</span>';
        html += '<tr><td><code style="font-size:12px">' + esc(b.name) + '</code></td><td>' + valueBadge + '</td></tr>';
      });
      html += '</tbody></table>';
    }
    document.getElementById('selinuxInfo').innerHTML = html;
  });
}

// 设置 SELinux 模式(setenforce 1/0, 高危操作确认)
function setSelinuxMode(mode) {
  const modeNames = {enforcing: 'enforcing(强制)', permissive: 'permissive(宽容)'};
  if (!confirm('确定将 SELinux 切换为 ' + (modeNames[mode] || mode) + ' 模式吗?\n\n⚠️ 高危操作: 降低 SELinux 强制级别可能降低系统安全性\n仅临时生效, 重启恢复; 永久生效需改 /etc/selinux/config\n操作将记录审计日志')) return;
  api('/api/system/selinux/mode', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({mode: mode})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) loadSelinux();
  });
}

// 告警通知管理(通知渠道配置/告警规则/告警历史/测试发送)
// 恢复告警配置到上次备份(0.1.1-11 功能优化)
// 告警配置变更历史(0.1.1-12 功能拓展): 字段级 diff, 追溯谁改了什么
function showConfigHistoryModal() {
  showModal('配置变更历史', '<div class="loading">加载中...</div>');
  api('/api/system/alerts/config/history?limit=50').then(d => {
    if (d.error) {
      showModal('配置变更历史', '<div class="error">' + esc(d.error) + '</div><div style="display:flex;justify-content:flex-end;margin-top:10px"><button class="btn" onclick="hideModal()">关闭</button></div>');
      return;
    }
    const history = d.history || [];
    let html = '<p style="font-size:12px;color:#7f8c8d;margin-bottom:10px">每次保存告警配置时自动记录字段级变更(谁改了什么), 保留最近 200 条。用于追溯配置错误(如 webhook URL 改错导致告警失联时定位变更者与原值)。</p>';
    if (history.length === 0) {
      html += '<p style="color:#95a5a6;padding:2em;text-align:center">(暂无配置变更记录——保存一次告警配置后开始记录)</p>';
    } else {
      html += '<div style="max-height:380px;overflow-y:auto">';
      history.forEach(rec => {
        html += '<div style="border:1px solid #ecf0f1;border-radius:6px;padding:10px 12px;margin-bottom:10px">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">' +
          '<span style="font-size:12px;color:#7f8c8d">' + esc(rec.ts || '') + '</span>' +
          '<span style="font-size:12px;color:#555">操作者: <b>' + esc(rec.operator || '?') + '</b> · ' + (rec.change_count || 0) + ' 处变更</span></div>';
        (rec.changes || []).forEach(c => {
          html += '<div style="font-size:12px;font-family:monospace;padding:3px 0;border-top:1px dashed #f0f0f0">' +
            '<code style="color:#8e44ad">' + esc(c.path || '') + '</code>: ' +
            '<span style="color:#c0392b;text-decoration:line-through">' + esc(String(c.old)) + '</span>' +
            ' → <span style="color:#27ae60">' + esc(String(c.new)) + '</span></div>';
        });
        html += '</div>';
      });
      html += '</div>';
    }
    html += '<div style="display:flex;justify-content:flex-end;gap:10px;margin-top:10px">' +
      (history.length > 0 ? '<button class="btn btn-primary" onclick="exportConfigHistory()">📥 导出 CSV</button>' : '') +
      '<button class="btn" onclick="hideModal()">关闭</button></div>';
    showModal('配置变更历史(共 ' + (d.total || 0) + ' 条)', html);
  }).catch(() => {
    showModal('配置变更历史', '<div class="error">加载变更历史失败</div><div style="display:flex;justify-content:flex-end;margin-top:10px"><button class="btn" onclick="hideModal()">关闭</button></div>');
  });
}

// 配置变更历史导出(0.1.1-12 功能拓展): 审计留存, 走服务端 CSV 端点
function exportConfigHistory() {
  const a = document.createElement('a');
  a.href = '/api/system/alerts/config/history/export';
  a.download = '';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  showToast('正在导出配置变更历史…', 'success');
}

function restoreAlertConfigBackup() {
  if (!confirm('确定恢复告警配置到上次备份吗?\n将覆盖当前渠道/规则配置(改错 webhook URL/脚本路径导致告警失联时使用)。')) return;
  api('/api/system/alerts/restore-backup', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) loadAlertConfig();
  });
}

// 告警配置导出(0.1.1-12 功能拓展): 服务端生成 JSON 附件(含 _meta 元信息), 供多机同步/备份
function exportAlertConfig() {
  const a = document.createElement('a');
  a.href = '/api/system/alerts/config/export';
  a.download = '';  // 文件名由服务端 Content-Disposition 决定
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  showToast('正在导出告警配置(多渠道+规则+阈值)…', 'success');
}

// 告警配置导入(0.1.1-12 功能拓展): 弹文件选择, 读取后提交服务端校验导入
function importAlertConfig() {
  document.getElementById('alertConfigFileInput').click();
}

function _handleAlertConfigFile(input) {
  const file = input.files && input.files[0];
  if (!file) return;
  if (!confirm('确定从 "' + file.name + '" 导入告警配置吗?\n将自动备份当前配置, 渠道/规则经白名单+格式校验后覆盖。')) {
    input.value = '';  // 取消则重置 input(允许再次选同一文件)
    return;
  }
  const reader = new FileReader();
  reader.onload = function(e) {
    const text = e.target.result;
    api('/api/system/alerts/config/import', {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({config: text})}).then(d => {
      showToast(d.message || d.error, d.error ? 'error' : 'success');
      if (!d.error) loadAlertConfig();
    }).catch(err => {
      showToast('导入失败: ' + err, 'error');
    });
    input.value = '';  // 导入后重置 input
  };
  reader.onerror = function() {
    showToast('读取文件失败', 'error');
    input.value = '';
  };
  reader.readAsText(file);
}

let alertConfigData = null;

// 告警统计看板(0.1.1-12 功能拓展): 级别分布/发送率/趋势迷你柱图
// 支持时间范围切换(24h/7d/30d, 0.1.1-12 功能拓展): 看长期告警态势
// 失败不阻断(catch 清空容器), 历史为空时显示引导提示
function loadAlertStats(hours) {
  const container = document.getElementById('alertStatsCards');
  if (!container) return;
  // 时间范围(缺省从缓存读, 默认 24h)
  if (hours === undefined) hours = window._alertStatsHours || 24;
  window._alertStatsHours = hours;
  const hoursLabel = hours >= 24 ? Math.round(hours / 24) + ' 天' : hours + ' 小时';
  api('/api/system/alerts/stats?hours=' + hours).then(d => {
    if (d.error) { container.innerHTML = ''; return; }
    if (!d.total) {
      container.innerHTML = '<div style="background:#f8f9fa;border:1px dashed #dfe4ea;border-radius:6px;padding:14px;text-align:center;color:#95a5a6;font-size:13px">最近 ' + hoursLabel + '无告警记录 ✓ 系统运行平稳</div>' + _alertStatsRangeButtons(hours);
      return;
    }
    const bl = d.by_level || {};
    const levelColors = {critical: '#c0392b', high: '#e67e22', medium: '#3498db', low: '#95a5a6'};
    const levelNames = {critical: '严重', high: '高危', medium: '中等', low: '低'};
    // 级别分布卡片(有色块 + 计数)
    let levelCards = '';
    ['critical', 'high', 'medium', 'low'].forEach(lv => {
      const n = bl[lv] || 0;
      if (n <= 0) return;
      levelCards += '<div style="flex:1;min-width:90px;background:#fff;border:1px solid #ecf0f1;border-left:4px solid ' + levelColors[lv] + ';border-radius:6px;padding:10px 12px">' +
        '<div style="font-size:22px;font-weight:700;color:' + levelColors[lv] + '">' + n + '</div>' +
        '<div style="font-size:12px;color:#7f8c8d">' + levelNames[lv] + '</div></div>';
    });
    // 发送率卡片
    const rateColor = d.send_rate >= 80 ? '#27ae60' : (d.send_rate >= 50 ? '#e67e22' : '#95a5a6');
    const rateCard = '<div style="flex:1;min-width:110px;background:#fff;border:1px solid #ecf0f1;border-left:4px solid ' + rateColor + ';border-radius:6px;padding:10px 12px">' +
      '<div style="font-size:22px;font-weight:700;color:' + rateColor + '">' + d.send_rate + '%</div>' +
      '<div style="font-size:12px;color:#7f8c8d">发送率(' + d.sent + '/' + d.total + ')</div></div>';
    // 24h 趋势迷你柱图(SVG, 复用现有风格; 峰值着色)
    const hourly = d.hourly || [];
    const maxCount = Math.max(1, Math.max.apply(null, hourly));
    const chartW = 560, chartH = 56, barGap = 2;
    const barW = Math.max(2, Math.floor((chartW - barGap * (hourly.length - 1)) / Math.max(1, hourly.length)));
    let bars = '';
    hourly.forEach((c, i) => {
      const h = c <= 0 ? 1 : Math.max(2, Math.round((c / maxCount) * (chartH - 14)));
      const x = i * (barW + barGap);
      const y = chartH - h;
      const color = c >= maxCount * 0.7 ? '#e74c3c' : (c > 0 ? '#3498db' : '#ecf0f1');
      bars += '<rect x="' + x + '" y="' + y + '" width="' + barW + '" height="' + h + '" fill="' + color + '" rx="1"><title>' + i + 'h 前: ' + c + ' 条</title></rect>';
    });
    const trend = '<div style="background:#fff;border:1px solid #ecf0f1;border-radius:6px;padding:10px 12px;margin-top:10px">' +
      '<div style="font-size:12px;color:#7f8c8d;margin-bottom:6px">最近 ' + hoursLabel + '告警趋势(左旧右新, 共 ' + d.total + ' 条, 已发送 ' + d.sent + ' / 抑制 ' + d.suppressed + ')</div>' +
      '<svg width="100%" height="' + chartH + '" viewBox="0 0 ' + chartW + ' ' + chartH + '" style="display:block">' + bars + '</svg></div>';
    // 来源 TOP(0.1.1-12 功能拓展): 横向条图展示哪类告警最高频, 指导运维优化对应规则
    const bySource = d.by_source || {};
    const sourceEntries = Object.entries(bySource).slice(0, 6);
    let sourceTopHtml = '';
    if (sourceEntries.length > 0) {
      const maxSrc = Math.max.apply(null, sourceEntries.map(function(e) { return e[1]; }));
      let srcBars = '';
      sourceEntries.forEach(function(e, i) {
        const pct = Math.round(e[1] * 100 / d.total);
        const w = Math.max(4, Math.round((e[1] / maxSrc) * 220));
        const color = i === 0 ? '#e74c3c' : '#3498db';
        srcBars += '<div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;font-size:12px">' +
          '<span style="width:80px;color:#555;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' + esc(e[0]) + '">' + esc(e[0]) + '</span>' +
          '<div style="background:' + color + ';height:14px;width:' + w + 'px;border-radius:2px"></div>' +
          '<span style="color:#7f8c8d">' + e[1] + ' 条(' + pct + '%)</span></div>';
      });
      sourceTopHtml = '<div style="background:#fff;border:1px solid #ecf0f1;border-radius:6px;padding:10px 12px;margin-top:10px">' +
        '<div style="font-size:12px;color:#7f8c8d;margin-bottom:8px">高频告警来源 TOP ' + sourceEntries.length + '(指导优化对应规则/巡检)</div>' + srcBars + '</div>';
    }
    container.innerHTML = '<div style="display:flex;gap:10px;flex-wrap:wrap">' + levelCards + rateCard + '</div>' + trend + sourceTopHtml + _alertStatsRangeButtons(hours);
  }).catch(() => { container.innerHTML = ''; });
}

// 统计看板时间范围切换按钮(0.1.1-12 功能拓展): 24h/7d/30d
function _alertStatsRangeButtons(currentHours) {
  const ranges = [[24, '24 小时'], [168, '7 天'], [720, '30 天']];
  const btns = ranges.map(function(r) {
    const active = r[0] === currentHours;
    return '<button class="btn btn-sm' + (active ? ' btn-primary' : '') + '" onclick="loadAlertStats(' + r[0] + ')"' + (active ? ' disabled' : '') + '>' + r[1] + '</button>';
  }).join(' ');
  return '<div style="margin-top:8px;font-size:12px;color:#7f8c8d">时间范围: ' + btns + '</div>';
}

// 告警摘要弹窗(0.1.1-12 功能拓展): 预览摘要后一键发送到渠道
function showDigestModal() {
  const hours = 24;
  showModal('告警摘要', '<div class="loading">生成中...</div>');
  api('/api/system/alerts/digest?hours=' + hours).then(d => {
    if (d.error) {
      showModal('告警摘要', '<div class="error">' + esc(d.error) + '</div><div style="display:flex;justify-content:flex-end;margin-top:10px"><button class="btn" onclick="hideModal()">关闭</button></div>');
      return;
    }
    const preview = '<pre style="background:#f8f9fa;border:1px solid #ecf0f1;border-radius:6px;padding:12px;font-size:12px;line-height:1.7;white-space:pre-wrap;word-break:break-word;max-height:320px;overflow-y:auto">' + esc(d.digest_text || '') + '</pre>';
    const hint = d.empty
      ? '<div style="font-size:12px;color:#27ae60;margin-bottom:8px">窗口内无告警, 可发送"平稳"摘要确认通知链路畅通</div>'
      : '<div style="font-size:12px;color:#7f8c8d;margin-bottom:8px">共 ' + d.total + ' 条, 发送到全部启用渠道(不受冷却/静默/升级影响)</div>';
    showModal('告警摘要(最近 ' + d.hours + ' 小时)',
      hint + preview +
      '<div style="display:flex;gap:10px;justify-content:flex-end;margin-top:10px">' +
      '<button class="btn" onclick="hideModal()">关闭</button>' +
      '<button class="btn btn-primary" onclick="sendDigest(' + d.hours + ')">📤 发送到启用渠道</button></div>');
  }).catch(() => {
    showModal('告警摘要', '<div class="error">生成摘要失败</div><div style="display:flex;justify-content:flex-end;margin-top:10px"><button class="btn" onclick="hideModal()">关闭</button></div>');
  });
}

function sendDigest(hours) {
  api('/api/system/alerts/digest', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({hours: hours})}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    const ok = d.sent_count > 0;
    showToast(ok ? ('摘要已发送: 成功 ' + d.sent_count + '/' + d.total_channels + ' 渠道')
                 : ('摘要发送失败(0/' + (d.total_channels || 0) + ' 渠道可达), 检查渠道配置'), ok ? 'success' : 'error');
    if (ok) hideModal();
  });
}

function loadAlertConfig() {
  api('/api/system/alerts/config').then(d => {
    if (d.error) { document.getElementById('alertChannelsTable').innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    alertConfigData = d;
    renderAlertChannels(d.channels || {});
    // 统计看板(0.1.1-12): 并行加载, 失败不阻断
    loadAlertStats();
    // 上次巡检指示(0.1.1-12): 并行加载, 失败不阻断
    loadLastCheckIndicator();
    // 并行拉静默+升级状态(任一失败不阻断规则表渲染, 徽章缺失可接受)
    const silP = api('/api/system/alerts/silence').catch(() => ({}));
    const escP = api('/api/system/alerts/escalation').catch(() => ({}));
    Promise.all([silP, escP]).then(([s, e]) => {
      const silMap = {};
      if (!s.error) (s.silenced || []).forEach(x => { silMap[x.rule] = x; });
      const escMap = {};
      if (!e.error) (e.escalations || []).forEach(x => { escMap[x.rule] = x; });
      renderAlertRules(d.rules || {}, silMap, escMap);
    });
    loadMaintenanceStatus();
    // 渠道启用状态徽章
    const badge = document.getElementById('alertChannelBadge');
    const enabledChannels = Object.entries(d.channels || {}).filter(([k, v]) => v && v.enabled);
    if (badge) {
      if (enabledChannels.length > 0) {
        badge.style.display = 'inline-block';
        badge.textContent = '✓ ' + enabledChannels.length + ' 个渠道已启用';
        badge.className = 'sec-badge sec-badge-ok';
      } else {
        badge.style.display = 'inline-block';
        badge.textContent = '⚠️ 无启用渠道';
        badge.className = 'sec-badge sec-badge-warning';
      }
    }
  }).catch(() => {
    document.getElementById('alertChannelsTable').innerHTML = '<div class="error">加载告警配置失败</div>';
  });
}

// 通知渠道配置表(wecom/webhook/script 启用状态与配置)
// 维护窗口状态加载与横幅(0.1.1-12 功能拓展): 维护期间醒目提示, 防误以为告警失效
function loadMaintenanceStatus() {
  api('/api/system/alerts/maintenance').then(d => {
    const banner = document.getElementById('maintenanceBanner');
    if (!banner) return;
    if (d.active) {
      const mins = Math.floor(d.remaining_seconds / 60);
      const secs = d.remaining_seconds % 60;
      banner.style.display = 'block';
      banner.innerHTML = '<div style="background:#fff3cd;border-left:4px solid #f39c12;padding:12px 16px;border-radius:4px;margin-bottom:12px;display:flex;justify-content:space-between;align-items:center">' +
        '<span style="color:#856404;font-size:13px">🛠️ <b>维护窗口生效中</b>：所有告警仅记录历史不发送，剩佘 <b>' + mins + '分' + secs + '秒</b>(至 ' + esc(d.until_str || '') + ')</span>' +
        '<button class="btn btn-sm btn-warning" onclick="closeMaintenanceWindow()">提前结束</button></div>';
    } else {
      banner.style.display = 'none';
      banner.innerHTML = '';
    }
  }).catch(() => {});
}

// 维护窗口设置弹窗(快捷时长选项 + 自定义分钟数)
function showMaintenanceModal() {
  api('/api/system/alerts/maintenance').then(d => {
    let statusHtml;
    if (d.active) {
      const mins = Math.ceil(d.remaining_seconds / 60);
      statusHtml = '<div style="background:#fff3cd;padding:10px 14px;border-radius:4px;font-size:13px;color:#856404;margin-bottom:12px">当前维护窗口生效中，剩佘约 <b>' + mins + ' 分钟</b>(至 ' + esc(d.until_str || '') + ')</div>';
    } else {
      statusHtml = '<div style="background:#eafaf1;padding:10px 14px;border-radius:4px;font-size:13px;color:#1e8449;margin-bottom:12px">当前无维护窗口，告警正常发送</div>';
    }
    const html = '<h3>告警维护窗口</h3>' + statusHtml +
      '<p style="font-size:12px;color:#7f8c8d;margin-bottom:12px">运维变更/批量加固前开启，窗口期内所有告警仅记录历史不发送(防预期内告警风暴)，到期自动失效。</p>' +
      '<div class="form-group"><label>快捷时长</label><div style="display:flex;gap:8px;flex-wrap:wrap">' +
      '<button class="btn btn-sm" onclick="setMaintenanceWindow(30)">30 分钟</button>' +
      '<button class="btn btn-sm" onclick="setMaintenanceWindow(60)">1 小时</button>' +
      '<button class="btn btn-sm" onclick="setMaintenanceWindow(120)">2 小时</button>' +
      '<button class="btn btn-sm" onclick="setMaintenanceWindow(480)">8 小时</button></div></div>' +
      '<div class="form-group"><label>自定义(分钟, 1~1440)</label><input id="mwCustom" type="number" min="1" max="1440" value="60" style="width:120px"> ' +
      '<button class="btn btn-sm btn-primary" onclick="setMaintenanceWindow(parseInt(document.getElementById(\'mwCustom\').value))">开启</button></div>' +
      '<div style="display:flex;gap:10px;justify-content:flex-end;margin-top:10px">' +
      (d.active ? '<button class="btn btn-warning" onclick="closeMaintenanceWindow()">提前结束维护</button>' : '') +
      '<button class="btn" onclick="hideModal()">关闭</button></div>';
    showModal('告警维护窗口', html);
  });
}

function setMaintenanceWindow(minutes) {
  if (!minutes || isNaN(minutes) || minutes < 1) { showToast('请输入有效分钟数(1~1440)', 'error'); return; }
  api('/api/system/alerts/maintenance', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({duration_minutes: minutes})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) { hideModal(); loadMaintenanceStatus(); }
  });
}

// 规则静默设置弹窗(0.1.1-12 静默功能, 风格与维护窗口一致)
function showSilenceModal(ruleName) {
  const html = '<h3>静默规则: ' + esc(ruleName) + '</h3>' +
    '<p style="font-size:12px;color:#7f8c8d;margin-bottom:12px">该规则告警在静默期间仅记录历史不发送(用于已知误报/已介入处理时降噪), 到期自动恢复。与维护窗口(全停)/规则禁用(永久)互补。</p>' +
    '<div class="form-group"><label>快捷时长</label><div style="display:flex;gap:8px;flex-wrap:wrap">' +
    '<button class="btn btn-sm" onclick="setSilence(\'' + ruleName + '\', 30)">30 分钟</button>' +
    '<button class="btn btn-sm" onclick="setSilence(\'' + ruleName + '\', 60)">1 小时</button>' +
    '<button class="btn btn-sm" onclick="setSilence(\'' + ruleName + '\', 240)">4 小时</button>' +
    '<button class="btn btn-sm" onclick="setSilence(\'' + ruleName + '\', 1440)">1 天</button></div></div>' +
    '<div class="form-group"><label>自定义(分钟, 1~10080)</label><input id="silenceCustom" type="number" min="1" max="10080" value="60" style="width:120px"> ' +
    '<button class="btn btn-sm btn-primary" onclick="setSilence(\'' + ruleName + '\', parseInt(document.getElementById(\'silenceCustom\').value))">静默</button></div>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end;margin-top:10px">' +
    '<button class="btn" onclick="hideModal()">关闭</button></div>';
  showModal('静默告警规则', html);
}

function setSilence(ruleName, minutes) {
  if (!minutes || isNaN(minutes) || minutes < 1) { showToast('请输入有效分钟数(1~10080)', 'error'); return; }
  api('/api/system/alerts/silence', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({rule: ruleName, duration_minutes: minutes})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) { hideModal(); loadAlertConfig(); }
  });
}

function cancelSilence(ruleName) {
  api('/api/system/alerts/silence', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({rule: ruleName, duration_minutes: 0})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) loadAlertConfig();
  });
}

// 重置规则升级计数(0.1.1-12 升级策略): 处理完久拖告警后归零重计
function resetEscalation(ruleName) {
  api('/api/system/alerts/escalation/reset', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({rule: ruleName})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) loadAlertConfig();
  });
}

function closeMaintenanceWindow() {
  api('/api/system/alerts/maintenance', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({duration_minutes: 0})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) { hideModal(); loadMaintenanceStatus(); }
  });
}

function renderAlertChannels(channels) {
  const channelNames = {
    wecom: '企业微信机器人',
    webhook: '自定义 Webhook',
    script: '自定义脚本',
  };
  let html = '<h4>通知渠道(' + Object.keys(channels).length + ' 个)</h4>';
  html += '<table><thead><tr><th>渠道</th><th>类型</th><th>启用状态</th><th>配置</th><th>操作</th></tr></thead><tbody>';
  for (const [key, cfg] of Object.entries(channels)) {
    const enabledBadge = cfg && cfg.enabled ? '<span class="badge ok">已启用</span>' : '<span class="badge medium">未启用</span>';
    let configText = '';
    if (key === 'wecom') {
      const keys = (cfg && cfg.webhook_keys) || [];
      configText = keys.length > 0 ? keys.length + ' 个 webhook key' : '(未配置 key)';
    } else if (key === 'webhook') {
      configText = (cfg && cfg.url) ? cfg.url.substring(0, 40) : '(未配置 URL)';
    } else if (key === 'script') {
      configText = (cfg && cfg.path) ? cfg.path : '(未配置脚本)';
    }
    // 渠道级别路由(0.1.1-12): 非默认 min_level 在配置列标注, 运维一眼可见分级配置
    const ml = (cfg && cfg.min_level) || 'low';
    if (ml !== 'low') configText += ' <span class="badge low" title="仅接收 ' + esc(ml) + ' 及以上级别告警">≥' + esc(ml) + '</span>';
    html += '<tr><td>' + esc(channelNames[key] || key) + '</td><td><code>' + esc(key) + '</code></td><td>' + enabledBadge + '</td>' +
      '<td style="font-size:12px;color:#7f8c8d">' + configText + '</td>' +
      '<td><button class="btn btn-primary btn-sm" onclick="showChannelConfigModal(\'' + key + '\')">配置</button></td></tr>';
  }
  html += '</tbody></table>';
  document.getElementById('alertChannelsTable').innerHTML = html;
}

// 告警规则表(启用状态/级别/说明 + 静默/升级状态与操作, 0.1.1-12 静默+升级功能)
// silences: {rule: {until_str, remaining_seconds}} 静默状态映射(可空)
// escalations: {rule: {count, last_str}} 升级计数映射(可空)
function renderAlertRules(rules, silences, escalations) {
  silences = silences || {};
  escalations = escalations || {};
  let html = '<h4>告警规则(' + Object.keys(rules).length + ' 个)</h4>';
  html += '<table><thead><tr><th>规则</th><th>说明</th><th>启用状态</th><th>级别</th><th>操作</th></tr></thead><tbody>';
  for (const [key, rule] of Object.entries(rules)) {
    const sil = silences[key];
    const enabledBadge = rule && rule.enabled ? '<span class="badge ok">启用</span>' : '<span class="badge medium">禁用</span>';
    const levelBadge = _alertLevelBadge(rule && rule.level);
    // 静默徽章: 显示剩余分钟与截止时间(惰性恢复, 到期自动消失)
    const silenceBadge = sil ? ' <span class="badge low" title="静默期间该规则告警仅记录历史不发送, 到期自动恢复">🔕 静默 ' + Math.ceil(sil.remaining_seconds / 60) + '分</span>' : '';
    // 升级计数徽章(0.1.1-12 升级策略): 连续触发未恢复次数, 提示久拖未处理
    // (局部变量命名 escItem 避免遮蔽全局 esc() HTML 转义函数)
    const escItem = escalations[key];
    const escBadge = escItem ? ' <span class="badge high" title="已连续触发 ' + escItem.count + ' 次未恢复(最近 ' + esc(escItem.last_str || '') + '), 达升级阈值自动升级级别">🔥 连发 ' + escItem.count + ' 次</span>' : '';
    const silenceBtn = sil
      ? '<button class="btn btn-sm" onclick="cancelSilence(\'' + key + '\')" title="取消静默(至 ' + esc(sil.until_str || '') + '), 立即恢复告警">🔔 恢复</button> '
      : '<button class="btn btn-sm" onclick="showSilenceModal(\'' + key + '\')" title="临时静默该规则(仅记录历史不发送, 到期自动恢复)">🔕 静默</button> ';
    const escBtn = escItem ? '<button class="btn btn-sm" onclick="resetEscalation(\'' + key + '\')" title="已处理完毕, 重置连续计数(回到基础级别重新计)">↺ 重置</button> ' : '';
    html += '<tr><td><code style="font-size:12px">' + esc(key) + '</code></td>' +
      '<td style="font-size:12px">' + (rule && rule.description || '-') + silenceBadge + escBadge + '</td>' +
      '<td>' + enabledBadge + '</td><td>' + levelBadge + '</td>' +
      '<td>' + silenceBtn + escBtn +
      '<button class="btn btn-' + (rule && rule.enabled ? 'warning' : 'success') + ' btn-sm" onclick="toggleAlertRule(\'' + key + '\',' + (rule && rule.enabled ? 'false' : 'true') + ')">' + (rule && rule.enabled ? '禁用' : '启用') + '</button> ' +
      '<button class="btn btn-primary btn-sm" onclick="showRuleEditor(\'' + key + '\')" title="统一编辑启用状态与告警级别">✏️ 编辑</button></td></tr>';
  }
  html += '</tbody></table>';
  document.getElementById('alertRulesTable').innerHTML = html;
}

// 告警级别徽章(critical红/high橙/medium蓝/low灰)
function _alertLevelBadge(level) {
  const map = {
    critical: ['严重', '#c0392b'],
    high: ['高', '#e67e22'],
    medium: ['中', '#3498db'],
    low: ['低', '#95a5a6'],
  };
  const info = map[level] || [level || '-', '#7f8c8d'];
  return '<span style="background:' + info[1] + ';color:#fff;padding:2px 8px;border-radius:3px;font-size:12px">' + info[0] + '</span>';
}

// 通知渠道配置弹窗(按渠道类型显示配置字段)
function showChannelConfigModal(channel) {
  const channelNames = {wecom: '企业微信机器人', webhook: '自定义 Webhook', script: '自定义脚本'};
  const cfg = (alertConfigData && alertConfigData.channels && alertConfigData.channels[channel]) || {};
  let fieldsHtml = '';
  if (channel === 'wecom') {
    const keys = (cfg.webhook_keys || []).join('\n');
    fieldsHtml = '<div class="form-group"><label>Webhook Keys(每行一个, 企业微信机器人 key)</label>' +
      '<textarea id="ccWebhookKeys" rows="3" style="width:100%;font-family:monospace;font-size:12px" placeholder="a30ddcea-b52a-4b2a-9103-659454c8ccbf">' + keys + '</textarea></div>';
  } else if (channel === 'webhook') {
    fieldsHtml = '<div class="form-group"><label>Webhook URL(POST JSON)</label>' +
      '<input id="ccWebhookUrl" value="' + (cfg.url || '') + '" placeholder="https://example.com/webhook"></div>';
  } else if (channel === 'script') {
    fieldsHtml = '<div class="form-group"><label>通知脚本路径(接收 JSON 参数)</label>' +
      '<input id="ccScriptPath" value="' + (cfg.path || '') + '" placeholder="/usr/local/bin/notify.sh"></div>';
  }
  const enabledChecked = cfg.enabled ? 'checked' : '';
  // 渠道级别路由(0.1.1-12): min_level 下拉, 低于该级别的告警不送此渠道
  const curMinLevel = (cfg.min_level || 'low');
  const levelOpts = [['low', 'low(全部接收)'], ['medium', 'medium(中等及以上)'], ['high', 'high(高危及以上)'], ['critical', 'critical(仅严重)']];
  const levelSelect = '<div class="form-group"><label>最低接收级别(低于此级别的告警不送此渠道, 用于分级通知)</label>' +
    '<select id="ccMinLevel" style="width:100%">' +
    levelOpts.map(function(lv) { return '<option value="' + lv[0] + '"' + (lv[0] === curMinLevel ? ' selected' : '') + '>' + lv[1] + '</option>'; }).join('') +
    '</select></div>';
  let html = '<h3>配置通知渠道: ' + (channelNames[channel] || channel) + '</h3>' +
    '<div class="form-group"><label><input type="checkbox" id="ccEnabled" ' + enabledChecked + '> 启用此渠道</label></div>' +
    fieldsHtml +
    levelSelect +
    '<div style="display:flex;gap:10px;justify-content:flex-end">' +
    '<button class="btn" onclick="hideModal()">取消</button>' +
    '<button class="btn btn-warning" onclick="testChannelFromModal(\'' + channel + '\')">测试发送</button>' +
    '<button class="btn btn-primary" onclick="saveChannelConfig(\'' + channel + '\')">保存</button></div>';
  showModal('配置通知渠道', html);
}

// 保存通知渠道配置(按渠道类型收集字段)
function saveChannelConfig(channel) {
  const enabled = document.getElementById('ccEnabled').checked;
  let settings = {enabled: enabled};
  if (channel === 'wecom') {
    const keysText = document.getElementById('ccWebhookKeys').value.trim();
    settings.webhook_keys = keysText ? keysText.split('\n').map(k => k.trim()).filter(k => k) : [];
  } else if (channel === 'webhook') {
    settings.url = document.getElementById('ccWebhookUrl').value.trim();
  } else if (channel === 'script') {
    settings.path = document.getElementById('ccScriptPath').value.trim();
  }
  const minLevelEl = document.getElementById('ccMinLevel');
  if (minLevelEl) settings.min_level = minLevelEl.value;
  api('/api/system/alerts/channel', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({channel: channel, settings: settings})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) {
      hideModal();
      loadAlertConfig();
    }
  });
}

// 测试渠道发送(配置弹窗内测试按钮)
function testChannelFromModal(channel) {
  // 测试前置(0.1.1-11 功能优化): 先静默保存当前输入, 测试通过后提示确认;
  // 测试失败时明确告知配置已保存但不可达(用户可继续修改或恢复备份)
  const inputSnapshot = _snapshotChannelInputs(channel);
  saveChannelConfigSilent(channel, () => {
    showToast('正在测试 ' + channel + ' 渠道...', 'info');
    api('/api/system/alerts/test', {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({channel: channel, title: '测试告警', message: '这是一条来自 security-baseline 的测试告警消息, 验证通知渠道配置是否正常。'})}).then(d => {
      const results = d.results || [];
      if (d.success && results.length > 0 && results[0].success) {
        showToast('✓ 测试告警发送成功(' + channel + '), 配置已保存并可正常使用', 'success');
      } else {
        const errMsg = results.length > 0 ? results[0].message : (d.error || '发送失败');
        // 测试失败: 明确提示配置已保存但不可达, 给恢复备份指引(0.1.1-11 功能优化)
        showToast('✗ 测试告警发送失败: ' + errMsg + '。配置已保存但不可达, 请检查后重新测试, 或点"恢复备份"回滚', 'error');
      }
    });
  });
}

// 快照渠道弹窗当前输入(0.1.1-11 功能优化): 供测试失败时对比/恢复参考
function _snapshotChannelInputs(channel) {
  const snap = {enabled: document.getElementById('ccEnabled') ? document.getElementById('ccEnabled').checked : false};
  if (channel === 'wecom') {
    snap.webhook_keys = (document.getElementById('ccWebhookKeys') || {}).value || '';
  } else if (channel === 'webhook') {
    snap.url = (document.getElementById('ccWebhookUrl') || {}).value || '';
  } else if (channel === 'script') {
    snap.path = (document.getElementById('ccScriptPath') || {}).value || '';
  }
  return snap;
}

// 静默保存渠道配置(测试前先保存, 不弹 toast)
function saveChannelConfigSilent(channel, callback) {
  const enabled = document.getElementById('ccEnabled').checked;
  let settings = {enabled: enabled};
  if (channel === 'wecom') {
    const keysText = document.getElementById('ccWebhookKeys').value.trim();
    settings.webhook_keys = keysText ? keysText.split('\n').map(k => k.trim()).filter(k => k) : [];
  } else if (channel === 'webhook') {
    settings.url = document.getElementById('ccWebhookUrl').value.trim();
  } else if (channel === 'script') {
    settings.path = document.getElementById('ccScriptPath').value.trim();
  }
  const minLevelEl2 = document.getElementById('ccMinLevel');
  if (minLevelEl2) settings.min_level = minLevelEl2.value;
  api('/api/system/alerts/channel', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({channel: channel, settings: settings})}).then(() => {
    if (callback) callback();
  });
}

// 切换告警规则启用状态(启用/禁用)
function toggleAlertRule(ruleName, enabled) {
  api('/api/system/alerts/rule', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({rule: ruleName, settings: {enabled: enabled}})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    loadAlertConfig();
  });
}

// #15 可用性增强: 告警规则可视化编辑器(单弹窗同时编辑启用状态+级别,
// 附触发条件说明, 一次保存取代此前"启用/级别"两个分离弹窗)
function showRuleEditor(ruleName) {
  const rule = (alertConfigData && alertConfigData.rules && alertConfigData.rules[ruleName]) || {};
  const currentLevel = rule.level || 'medium';
  const enabled = !!rule.enabled;
  // 规则触发条件说明(帮助用户理解何时会触发该告警)
  const triggerHints = {
    fix_failed: '加固操作执行失败时触发(任何加固项 fix 返回非 success)',
    check_failed_high: '巡检发现高危未过项时触发(按 severity=high 过滤)',
    integrity_change: '文件完整性基线比对发现变更时触发(关键文件 hash 变化)',
    cert_expiring: '证书到期检查触发(剩余天数低于阈值)',
    security_update: '检测到可安装的安全更新时触发',
    disk_full: '磁盘使用率超过阈值时触发',
    inode_full: 'inode 使用率超过阈值时触发(海量小文件场景 inode 先尽于空间)',
    service_failed: '关键服务运行状态异常时触发(systemd is-active 非 active)',
    cpu_high: 'CPU 使用率连续 N 次超阈值时触发(防抖, 瞬时尖峰不告警)',
    mem_high: '内存使用率超阈值时触发(泄漏/占用通常持续, 单次即告警)',
  };
  const levels = [['critical', '严重(立即处理)'], ['high', '高(优先处理)'], ['medium', '中(常规关注)'], ['low', '低(信息提示)']];
  let optionsHtml = '';
  levels.forEach(function(lv) {
    optionsHtml += '<option value="' + lv[0] + '" ' + (lv[0] === currentLevel ? 'selected' : '') + '>' + lv[1] + '</option>';
  });
  // 阈值编辑(0.1.1-11 功能优化): disk_full/cert_expiring 规则暴露阈值配置
  // (阈值存 policy alert.*, 与后端告警检查共用同一阈值源)
  let thresholdHtml = '';
  if (ruleName === 'disk_full') {
    const curThreshold = (policyData && policyData.policy && policyData.policy.alert && policyData.policy.alert.disk_percent) || 90;
    thresholdHtml = '<div class="form-group"><label>磁盘使用率告警阈值(%, 50~99)</label>' +
      '<input id="reThreshold" type="number" min="50" max="99" value="' + curThreshold + '" style="width:100px"></div>';
  } else if (ruleName === 'inode_full') {
    const curThreshold = (policyData && policyData.policy && policyData.policy.alert && policyData.policy.alert.inode_percent) || 90;
    thresholdHtml = '<div class="form-group"><label>inode 使用率告警阈值(%, 50~99)</label>' +
      '<input id="reThreshold" type="number" min="50" max="99" value="' + curThreshold + '" style="width:100px"></div>';
  } else if (ruleName === 'cert_expiring') {
    const curThreshold = (policyData && policyData.policy && policyData.policy.alert && policyData.policy.alert.cert_days) || 30;
    thresholdHtml = '<div class="form-group"><label>证书到期告警阈值(天, 1~365)</label>' +
      '<input id="reThreshold" type="number" min="1" max="365" value="' + curThreshold + '" style="width:100px"></div>';
  } else if (ruleName === 'security_update') {
    const curThreshold = (policyData && policyData.policy && policyData.policy.alert && policyData.policy.alert.update_min_count) || 1;
    thresholdHtml = '<div class="form-group"><label>最小更新数告警阈值(个, 1~100)</label>' +
      '<input id="reThreshold" type="number" min="1" max="100" value="' + curThreshold + '" style="width:100px"></div>';
  } else if (ruleName === 'cpu_high') {
    const alertPol = (policyData && policyData.policy && policyData.policy.alert) || {};
    const curThreshold = alertPol.cpu_percent || 90;
    const curStreak = alertPol.cpu_streak || 3;
    thresholdHtml = '<div class="form-group"><label>CPU 使用率告警阈值(%, 50~100)</label>' +
      '<input id="reThreshold" type="number" min="50" max="100" value="' + curThreshold + '" style="width:100px"></div>' +
      '<div class="form-group"><label>连续超阈值次数(防抖, 1~20)</label>' +
      '<input id="reThreshold2" type="number" min="1" max="20" value="' + curStreak + '" style="width:100px"></div>';
  } else if (ruleName === 'mem_high') {
    const curThreshold = (policyData && policyData.policy && policyData.policy.alert && policyData.policy.alert.mem_percent) || 90;
    thresholdHtml = '<div class="form-group"><label>内存使用率告警阈值(%, 50~100)</label>' +
      '<input id="reThreshold" type="number" min="50" max="100" value="' + curThreshold + '" style="width:100px"></div>';
  }
  // 冷却秒数(0.1.1-12 功能拓展): 防止同一规则在持续异常时每轮巡检重复发送。
  const curCooldown = (rule && rule.cooldown_seconds !== undefined && rule.cooldown_seconds !== null) ? rule.cooldown_seconds : 0;
  const cooldownHtml = '<div class="form-group"><label>告警冷却(秒, 0=不限制, 最大 86400)</label>' +
    '<input id="reCooldown" type="number" min="0" max="86400" value="' + curCooldown + '" style="width:120px">' +
    '<span style="color:#95a5a6;font-size:11px;margin-left:8px">冷却期内同一规则仅记录历史不重复发送</span></div>';
  // 升级阈值(0.1.1-12 升级策略): 连续触发 N 次未恢复自动升一级, 0=禁用升级
  const curEscalate = (rule && rule.escalate_after !== undefined && rule.escalate_after !== null) ? rule.escalate_after : 3;
  const escalateHtml = '<div class="form-group"><label>告警升级(连续 N 次未恢复升一级, 0=禁用)</label>' +
    '<input id="reEscalate" type="number" min="0" max="100" value="' + curEscalate + '" style="width:120px">' +
    '<span style="color:#95a5a6;font-size:11px;margin-left:8px">久拖未处理告警自动升级级别(24h 未再触发视为已恢复)</span></div>';
  const html = '<h3>编辑告警规则</h3>' +
    '<p style="margin-bottom:4px"><code style="font-size:13px;background:#f0f0f0;padding:2px 8px;border-radius:3px">' + esc(ruleName) + '</code></p>' +
    '<p style="color:#7f8c8d;font-size:13px;margin-bottom:12px">' + (rule.description || '-') + '</p>' +
    '<div style="background:#eff6fd;border-left:4px solid #3498db;padding:10px 14px;border-radius:4px;font-size:12px;color:#2c3e50;margin-bottom:14px">' +
      '<b>触发条件:</b> ' + (triggerHints[ruleName] || '满足该规则定义的检测条件时触发') + '</div>' +
    '<div class="form-group"><label style="font-weight:normal"><input type="checkbox" id="reEnabled" ' + (enabled ? 'checked' : '') + '> 启用该规则(禁用后不再发送此类告警)</label></div>' +
    '<div class="form-group"><label>告警级别(决定推送优先级与展示颜色)</label><select id="reLevel">' + optionsHtml + '</select></div>' +
    cooldownHtml +
    escalateHtml +
    thresholdHtml +
    '<div style="display:flex;gap:10px;justify-content:flex-end;margin-top:10px">' +
    '<button class="btn" onclick="hideModal()">取消</button>' +
    '<button class="btn btn-warning" onclick="testAlertRule(\'' + ruleName + '\')" title="立即执行该规则的检测(真实读当前系统状态), 拦截实际发送, 验证配置改后会不会触发">▶️ 试运行</button>' +
    '<button class="btn btn-primary" onclick="saveRuleEditor(\'' + ruleName + '\')">保存</button></div>';
  showModal('编辑告警规则', html);
}

// 批量试运行全部规则(0.1.1-12 功能拓展): 一次看所有规则当前触发状态
function testAllAlertRules() {
  showToast('正在批量试运行全部规则…', 'info');
  api('/api/system/alerts/rules/test-all', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({})}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    const rules = d.rules || {};
    // 按触发状态分组: 会触发的排前面
    const entries = Object.entries(rules).sort((a, b) => (b[1].triggered ? 1 : 0) - (a[1].triggered ? 1 : 0));
    let rowsHtml = '';
    entries.forEach(([name, r]) => {
      const badge = r.error
        ? '<span class="badge medium">检测异常</span>'
        : (r.triggered ? '<span class="badge fail">🔴 会触发</span>' : '<span class="badge ok">🟢 不会</span>');
      rowsHtml += '<tr><td><code style="font-size:12px">' + esc(name) + '</code></td>' +
        '<td>' + badge + '</td>' +
        '<td style="font-size:12px;color:#7f8c8d">' + esc(r.error || r.detail || '-') + '</td></tr>';
    });
    const summaryColor = d.triggered_count > 0 ? '#fdf2f0' : '#eafaf1';
    const summaryBorder = d.triggered_count > 0 ? '#e74c3c' : '#27ae60';
    showModal('批量试运行全部规则',
      '<div style="background:' + summaryColor + ';border-left:4px solid ' + summaryBorder + ';padding:10px 14px;border-radius:4px;font-size:13px;margin-bottom:12px">' +
      esc(d.message || '') + '</div>' +
      '<table><thead><tr><th>规则</th><th>状态</th><th>检测数据</th></tr></thead><tbody>' + rowsHtml + '</tbody></table>' +
      '<div style="display:flex;justify-content:flex-end;margin-top:10px">' +
      '<button class="btn" onclick="hideModal()">关闭</button></div>');
  });
}

// 规则试运行(0.1.1-12 功能拓展): 立即检测该规则会不会触发, 拦截实际发送
function testAlertRule(ruleName) {
  showToast('正在试运行规则 ' + ruleName + '…', 'success');
  api('/api/system/alerts/rule/test', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({rule: ruleName})}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    const triggered = d.triggered;
    const icon = triggered ? '🔴' : '🟢';
    let detailHtml = '<div style="background:' + (triggered ? '#fdf2f0' : '#eafaf1') + ';border-left:4px solid ' + (triggered ? '#e74c3c' : '#27ae60') + ';padding:10px 14px;border-radius:4px;font-size:13px;margin-bottom:12px">' +
      icon + ' <b>' + (triggered ? '会触发' : '不会触发') + '</b>：' + esc(d.message || '') + '</div>';
    if (d.detail) {
      detailHtml += '<div class="form-group"><label>检测数据</label><div style="font-size:12px;color:#555;background:#f8f9fa;padding:8px;border-radius:4px">' + esc(d.detail) + '</div></div>';
    }
    if (triggered && d.intercepted_channels && d.intercepted_channels.length > 0) {
      detailHtml += '<div class="form-group"><label>已拦截的渠道发送(试运行不真发)</label><div style="font-size:12px;color:#856404">' + d.intercepted_channels.length + ' 条发送被拦截(标题: ' + esc(d.intercepted_channels[0].title || '') + ')</div></div>';
    }
    showModal('规则试运行: ' + ruleName,
      detailHtml +
      '<div style="display:flex;justify-content:flex-end;gap:10px;margin-top:10px">' +
      '<button class="btn" onclick="hideModal()">关闭</button></div>');
  });
}

function saveRuleEditor(ruleName) {
  const enabled = document.getElementById('reEnabled').checked;
  const level = document.getElementById('reLevel').value;
  // 阈值保存(0.1.1-11 功能优化): disk_full/cert_expiring 先同步 policy alert.*
  const thresholdEl = document.getElementById('reThreshold');
  // 冷却秒数(0.1.1-12 功能拓展): 一并随启用/级别提交, 后端白名单字段钳制
  const cooldownEl = document.getElementById('reCooldown');
  let cooldownSeconds = 0;
  if (cooldownEl) {
    cooldownSeconds = parseInt(cooldownEl.value);
    if (isNaN(cooldownSeconds) || cooldownSeconds < 0) cooldownSeconds = 0;
    if (cooldownSeconds > 86400) cooldownSeconds = 86400;
  }
  // 升级阈值(0.1.1-12 升级策略): 一并随启用/级别/冷却提交, 后端钳制 0~100
  const escalateEl = document.getElementById('reEscalate');
  let escalateAfter = 3;
  if (escalateEl) {
    escalateAfter = parseInt(escalateEl.value);
    if (isNaN(escalateAfter) || escalateAfter < 0) escalateAfter = 0;
    if (escalateAfter > 100) escalateAfter = 100;
  }
  const doSaveRule = () => {
    // 一次请求同时保存启用状态+级别+冷却+升级阈值(后端 update_alert_rule 支持多字段 settings)
    api('/api/system/alerts/rule', {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({rule: ruleName, settings: {enabled: enabled, level: level, cooldown_seconds: cooldownSeconds, escalate_after: escalateAfter}})}).then(d => {
      showToast(d.message || d.error, d.error ? 'error' : 'success');
      if (!d.error) {
        hideModal();
        loadAlertConfig();
      }
    });
  };
  if (thresholdEl) {
    // 阈值键值对列表(0.1.1-12 功能拓展): cpu_high 双字段(阈值+连续次数), 其余单字段。
    const pairs = [];
    const policyKey = ruleName === 'disk_full' ? 'alert.disk_percent' : ruleName === 'inode_full' ? 'alert.inode_percent' : ruleName === 'security_update' ? 'alert.update_min_count' : ruleName === 'cpu_high' ? 'alert.cpu_percent' : ruleName === 'mem_high' ? 'alert.mem_percent' : 'alert.cert_days';
    pairs.push([policyKey, parseInt(thresholdEl.value)]);
    const threshold2El = document.getElementById('reThreshold2');
    if (threshold2El) {
      pairs.push(['alert.cpu_streak', parseInt(threshold2El.value)]);
    }
    // 串行保存所有阈值到 policy(与后端告警检查共用阈值源), 全部成功后保存规则启用/级别
    const savePairs = (idx) => {
      if (idx >= pairs.length) { doSaveRule(); return; }
      const key = pairs[idx][0], val = pairs[idx][1];
      api('/api/policy', {method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({key: key, value: val})}).then(d => {
        if (d.error) {
          showToast('阈值保存失败: ' + d.error, 'error');
          return;
        }
        // 阈值保存成功后同步 policyData 缓存(下次编辑读到新值)
        if (policyData && policyData.policy && policyData.policy.alert) {
          policyData.policy.alert[key.split('.')[1]] = val;
        }
        savePairs(idx + 1);
      });
    };
    savePairs(0);
  } else {
    doSaveRule();
  }
}

// 告警规则级别设置弹窗(critical/high/medium/low)
function showRuleLevelModal(ruleName) {
  const rule = (alertConfigData && alertConfigData.rules && alertConfigData.rules[ruleName]) || {};
  const currentLevel = rule.level || 'medium';
  const levels = [['critical', '严重(立即处理)'], ['high', '高(优先处理)'], ['medium', '中(常规关注)'], ['low', '低(信息提示)']];
  let optionsHtml = '';
  levels.forEach(([val, label]) => {
    const selected = val === currentLevel ? 'selected' : '';
    optionsHtml += '<option value="' + val + '" ' + selected + '>' + label + '</option>';
  });
  let html = '<h3>设置告警级别: ' + ruleName + '</h3>' +
    '<p style="color:#7f8c8d;font-size:13px">' + (rule.description || '-') + '</p>' +
    '<div class="form-group"><label>告警级别</label><select id="rlLevel">' + optionsHtml + '</select></div>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end">' +
    '<button class="btn" onclick="hideModal()">取消</button>' +
    '<button class="btn btn-primary" onclick="saveRuleLevel(\'' + ruleName + '\')">保存</button></div>';
  showModal('设置告警级别', html);
}

function saveRuleLevel(ruleName) {
  const level = document.getElementById('rlLevel').value;
  api('/api/system/alerts/rule', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({rule: ruleName, settings: {level: level}})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) {
      hideModal();
      loadAlertConfig();
    }
  });
}

// 发送测试告警弹窗(选择渠道或全部启用渠道)
function showTestAlertModal() {
  const channels = (alertConfigData && alertConfigData.channels) || {};
  const enabledChannels = Object.entries(channels).filter(([k, v]) => v && v.enabled);
  let optionsHtml = '<option value="">全部启用渠道(' + enabledChannels.length + ' 个)</option>';
  enabledChannels.forEach(([key, cfg]) => {
    const names = {wecom: '企业微信机器人', webhook: '自定义 Webhook', script: '自定义脚本'};
    optionsHtml += '<option value="' + key + '">' + (names[key] || key) + '</option>';
  });
  let html = '<h3>发送测试告警</h3>' +
    '<div class="form-group"><label>目标渠道</label><select id="taChannel">' + optionsHtml + '</select></div>' +
    '<div class="form-group"><label>告警标题</label><input id="taTitle" value="测试告警"></div>' +
    '<div class="form-group"><label>告警内容</label><textarea id="taMessage" rows="3" style="width:100%">这是一条来自 security-baseline 的测试告警消息, 验证通知渠道配置是否正常。</textarea></div>' +
    '<div id="taResult" style="min-height:40px;margin:10px 0"></div>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end">' +
    '<button class="btn" onclick="hideModal()">关闭</button>' +
    '<button class="btn btn-primary" onclick="sendTestAlert()">发送测试</button></div>';
  showModal('发送测试告警', html);
}

function sendTestAlert() {
  const channel = document.getElementById('taChannel').value;
  const title = document.getElementById('taTitle').value.trim() || '测试告警';
  const message = document.getElementById('taMessage').value.trim() || '测试消息';
  const resultEl = document.getElementById('taResult');
  resultEl.innerHTML = '<div class="loading">发送中...</div>';
  api('/api/system/alerts/test', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({channel: channel || null, title: title, message: message})}).then(d => {
    const results = d.results || [];
    if (d.success && d.sent_count > 0) {
      resultEl.innerHTML = '<div style="background:#d4edda;color:#155724;padding:12px;border-radius:6px;border-left:4px solid #27ae60">' +
        '<b>✓ 发送成功</b>: ' + d.sent_count + '/' + (d.total_channels || results.length) + ' 个渠道成功</div>';
    } else {
      let errHtml = '<div style="background:#f8d7da;color:#721c24;padding:12px;border-radius:6px;border-left:4px solid #c0392b">' +
        '<b>✗ 发送失败</b>: ' + (d.error || '所有渠道发送失败') + '<ul style="margin:8px 0 0 18px;font-size:12px">';
      results.forEach(r => {
        errHtml += '<li>' + r.channel + ': ' + (r.success ? '成功' : r.message) + '</li>';
      });
      errHtml += '</ul></div>';
      resultEl.innerHTML = errHtml;
    }
  }).catch(e => {
    if (e && e.need_login) return;
    resultEl.innerHTML = '<div class="error">发送请求失败</div>';
  });
}

// 告警历史弹窗(最近 N 条, 按级别过滤)
// #3 可用性增强: 操作时间线(合并 audit/daemon/alert 三源统一展示)
function loadTimeline() {
  const source = document.getElementById('timelineSource').value;
  const limit = document.getElementById('timelineLimit').value;
  const params = new URLSearchParams({limit: limit});
  if (source) params.append('source', source);
  api('/api/timeline?' + params.toString()).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    renderTimeline(d.entries || []);
  });
}

function renderTimeline(entries) {
  const el = document.getElementById('timelineTable');
  if (entries.length === 0) {
    el.innerHTML = '<p style="color:#95a5a6;padding:2em;text-align:center">(无操作记录)</p>';
    return;
  }
  // 级别 → 颜色/图标(与告警级别一致: critical 红 / warning 黄 / info 蓝)
  const levelStyle = {
    critical: ['#c0392b', '🔴'],
    high: ['#e67e22', '🟠'],
    warning: ['#e67e22', '🟡'],
    medium: ['#3498db', '🔵'],
    info: ['#3498db', 'ℹ️'],
    low: ['#95a5a6', '⚪'],
  };
  const sourceNames = {audit: '审计', daemon: '自动加固', alert: '告警'};
  let html = '<table><thead><tr><th>时间</th><th>级别</th><th>来源</th><th>类型</th><th>标题</th><th>结果</th></tr></thead><tbody>';
  entries.forEach(e => {
    const [color, icon] = levelStyle[e.level] || levelStyle.info;
    const resultBadge = e.result ? '<span class="badge ' + (e.result === 'success' || e.result === 'sent' ? 'ok' : 'medium') + '">' + e.result + '</span>' : '-';
    html += '<tr>' +
      '<td style="font-size:12px;white-space:nowrap">' + (e.ts || '-') + '</td>' +
      '<td><span style="color:' + color + '">' + icon + '</span></td>' +
      '<td style="font-size:12px">' + (sourceNames[e.source] || e.source || '-') + '</td>' +
      '<td style="font-size:12px">' + (e.type || '-') + '</td>' +
      '<td style="font-size:12px;word-break:break-all;max-width:360px">' + (e.title || '-') + '</td>' +
      '<td>' + resultBadge + '</td>' +
    '</tr>';
  });
  html += '</tbody></table>';
  el.innerHTML = html;
}

function loadAlertHistory(level, source) {
  // 级别过滤(0.1.1-11 功能优化) + 来源过滤(0.1.1-12 功能拓展, 可叠加)
  // 参数缺省 undefined 时保持当前缓存的过滤状态(点击级别筛选不改变来源筛选)
  if (level === undefined) level = window._alertHistoryLevel || '';
  if (source === undefined) source = window._alertHistorySource || '';
  let url = '/api/system/alerts/history?limit=100';
  if (level) url += '&level=' + encodeURIComponent(level);
  if (source) url += '&source=' + encodeURIComponent(source);
  api(url).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    const history = d.history || [];
    const levelCount = d.level_count || {};
    const sources = d.sources || [];
    window._alertHistoryLevel = level || '';  // 缓存当前级别(导出/刷新用)
    window._alertHistorySource = source || '';  // 缓存当前来源
    // 来源下拉(0.1.1-12): 动态从后端 sources 生成, 当前选中项高亮
    let sourceOptions = '<option value="">全部来源</option>';
    sources.forEach(s => {
      sourceOptions += '<option value="' + esc(s) + '"' + (s === source ? ' selected' : '') + '>' + esc(s) + '</option>';
    });
    const sourceFilterHtml = sources.length > 1
      ? ' | 来源: <select onchange="loadAlertHistory(undefined, this.value)" style="padding:2px 4px;font-size:12px">' + sourceOptions + '</select>'
      : '';
    const hasFilter = window._alertHistoryLevel || window._alertHistorySource;
    // 补发入口(0.1.1-12 功能拓展): 历史里有未送达告警(sent=False 且非冷却/维护抑制)
    // 时显示一键补发按钮——渠道临时故障恢复后补发丢失告警
    const unsentCount = history.filter(h => !h.sent && !(h.detail && (h.detail.indexOf('冷却') !== -1 || h.detail.indexOf('维护') !== -1 || h.detail.indexOf('静默') !== -1))).length;
    const resendBtn = unsentCount > 0
      ? '<button class="btn btn-warning btn-sm" onclick="resendFailedAlerts()" title="补发最近 24h 内未送达的告警到启用渠道(渠道临时故障恢复后用, 标题带[补发]标注)">📤 补发未送达(' + unsentCount + ')</button> '
      : '';
    let html = '<div style="display:flex;justify-content:space-between;align-items:center">' +
      '<h3 style="margin:0">告警历史(' + (d.total || 0) + ' 条)</h3>' +
      '<div>' + resendBtn +
      (history.length > 0 ? '<button class="btn btn-primary btn-sm" onclick="exportAlertHistory()">📥 导出 CSV</button>' : '') +
      '</div></div>' +
      '<p style="font-size:13px;color:#7f8c8d">级别统计(点击筛选): ' +
      '<span onclick="loadAlertHistory(\'critical\')" style="color:#c0392b;cursor:pointer;text-decoration:underline" title="只看严重告警">严重 ' + (levelCount.critical || 0) + '</span> / ' +
      '<span onclick="loadAlertHistory(\'high\')" style="color:#e67e22;cursor:pointer;text-decoration:underline" title="只看高级告警">高 ' + (levelCount.high || 0) + '</span> / ' +
      '<span onclick="loadAlertHistory(\'medium\')" style="color:#3498db;cursor:pointer;text-decoration:underline" title="只看中级告警">中 ' + (levelCount.medium || 0) + '</span> / ' +
      '<span onclick="loadAlertHistory(\'low\')" style="color:#95a5a6;cursor:pointer;text-decoration:underline" title="只看低级告警">低 ' + (levelCount.low || 0) + '</span>' +
      sourceFilterHtml +
      (hasFilter ? ' | <span onclick="loadAlertHistory(\'\', \'\')" style="cursor:pointer;color:#3498db;text-decoration:underline">[清除过滤]</span>' : '') +
      '</p>';
    if (history.length === 0) {
      html += '<p style="color:#95a5a6;padding:2em;text-align:center">(无告警历史记录)</p>';
    } else {
      html += '<table><thead><tr><th>时间</th><th>级别</th><th>标题</th><th>内容</th><th>来源</th><th>发送状态</th><th>操作</th></tr></thead><tbody>';
      history.forEach((h, idx) => {
        const levelBadge = _alertLevelBadge(h.level);
        // 发送状态徽章(0.1.1-12 功能优化): 区分已发送/冷却抑制/维护抑制/未发送,
        // 依据 detail 关键字识别抑制原因(冷却/维护), 让运维看懂“未发送”的具体原因。
        let sentBadge;
        if (h.sent) {
          sentBadge = '<span class="badge ok">已发送</span>';
        } else if (h.detail && h.detail.indexOf('冷却') !== -1) {
          sentBadge = '<span class="badge" style="background:#dfe6e9;color:#636e72" title="' + esc(h.detail) + '">❄️ 冷却抑制</span>';
        } else if (h.detail && (h.detail.indexOf('维护') !== -1 || h.detail.indexOf('抑制') !== -1)) {
          sentBadge = '<span class="badge" style="background:#fff3cd;color:#856404" title="' + esc(h.detail) + '">🛠️ 维护抑制</span>';
        } else {
          sentBadge = '<span class="badge medium">未发送</span>';
        }
        html += '<tr><td style="font-size:12px">' + (h.ts || '-') + '</td>' +
          '<td>' + levelBadge + '</td>' +
          '<td style="font-size:12px">' + (h.title || '-').substring(0, 30) + '</td>' +
          '<td style="font-size:12px;word-break:break-all;max-width:240px">' + (h.message || '-').substring(0, 50) + '</td>' +
          '<td style="font-size:12px">' + (h.source || '-') + '</td>' +
          '<td>' + sentBadge + '</td>' +
          '<td><button class="btn btn-primary btn-sm" onclick="copyAlertDetail(' + idx + ')" title="复制完整告警详情(含时间/级别/标题/内容/来源)">📋 复制</button></td></tr>';
      });
      html += '</tbody></table>';
    }
    // 缓存当前告警历史供复制按钮使用(#5 可用性增强)
    window._alertHistoryCache = history;
    showModal('告警历史', html);
  });
}

// 告警历史批量导出 CSV(0.1.1-11 功能优化): 导出当前缓存的告警供取证分析,
// 若已按级别过滤则只导出该级别(与当前查看的过滤状态一致)
// 一键补发未送达告警(0.1.1-12 功能拓展): 渠道故障恢复后补发丢失告警
function resendFailedAlerts() {
  if (!confirm('确认补发最近 24 小时内未送达的告警?\n(标题带 [补发] 标注, 发送到全部启用渠道, 最多 10 条)')) return;
  api('/api/system/alerts/resend', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({limit: 10, hours: 24})}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    showToast(d.message || ('补发完成: ' + d.resent + '/' + d.attempted + ' 条'), d.resent > 0 ? 'success' : 'error');
    if (d.resent > 0) loadAlertHistory();  // 刷新历史显示最新状态
  });
}

function exportAlertHistory() {
  // 服务端 CSV 导出优先(0.1.1-12 功能拓展): 调用 /api/system/alerts/history/export,
  // 数据更全(上限 5000 条 vs 前端缓存 100)、含详情列、服务端审计留痕。级别过滤经 query 传递。
  // 前端本地导出保留作离线兜底(服务端不可达时)。
  const activeLevel = window._alertHistoryLevel || '';
  const activeSource = window._alertHistorySource || '';
  let url = '/api/system/alerts/history/export?limit=5000';
  if (activeLevel) url += '&level=' + encodeURIComponent(activeLevel);
  if (activeSource) url += '&source=' + encodeURIComponent(activeSource);
  // 直接打开下载(浏览器触发 Content-Disposition 附件, 无需解析 CSV)
  const a = document.createElement('a');
  a.href = url;
  a.download = '';  // 由服务端 Content-Disposition 决定文件名
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  const filterDesc = [activeLevel ? '级别: ' + activeLevel : '', activeSource ? '来源: ' + activeSource : ''].filter(Boolean).join(', ');
  showToast('正在从服务端导出告警历史' + (filterDesc ? '(' + filterDesc + ')' : '') + '…', 'success');
}

// 前端本地导出(离线兜底, 0.1.1-12 起仅服务端不可达时手动调用 exportAlertHistoryLocal)
function exportAlertHistoryLocal() {
  let history = window._alertHistoryCache || [];
  if (history.length === 0) { showToast('无告警历史可导出', 'error'); return; }
  // 级别过滤继承(0.1.1-11 功能优化): 当前查看若按级别过滤, 导出也只含该级别
  const activeLevel = window._alertHistoryLevel || '';
  if (activeLevel) {
    history = history.filter(h => h.level === activeLevel);
    if (history.length === 0) { showToast('当前级别(' + activeLevel + ')无告警可导出', 'error'); return; }
  }
  const levelNames = {critical: '严重', high: '高', medium: '中', low: '低'};
  // CSV 头 + 逐行(含时间/级别/标题/内容/来源/发送状态/渠道)
  const rows = [['时间', '级别', '标题', '内容', '来源', '发送状态', '渠道']];
  history.forEach(h => {
    rows.push([
      h.ts || '',
      levelNames[h.level] || h.level || '',
      h.title || '',
      h.message || '',
      h.source || '',
      h.sent ? '已发送' : '未发送',
      (h.channels || []).join(';'),
    ]);
  });
  const csv = rows.map(r => r.map(c => {
    c = String(c).replace(/"/g, '""');
    return /[",\n]/.test(c) ? '"' + c + '"' : c;
  }).join(',')).join('\n');
  // BOM 前缀(Excel 打开中文不乱码)
  const blob = new Blob(['\ufeff' + csv], {type: 'text/csv;charset=utf-8'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  // 文件名含级别标记(0.1.1-11 功能优化): 按级别导出时文件名带级别
  const levelSuffix = activeLevel ? '-' + activeLevel : '';
  a.download = 'alert-history' + levelSuffix + '-' + new Date().toISOString().slice(0, 10) + '.csv';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(a.href);
  showToast('告警历史已导出(' + history.length + ' 条)', 'success');
}

// #5 可用性增强: 一键复制告警详情(完整信息含时间/级别/标题/内容/来源)
function copyAlertDetail(idx) {
  const h = (window._alertHistoryCache || [])[idx];
  if (!h) { showToast('告警记录不存在', 'error'); return; }
  const levelNames = {critical: '严重', high: '高', medium: '中', low: '低'};
  const text = '【安全告警】' + (levelNames[h.level] || h.level || '?') + '\n' +
    '时间: ' + (h.ts || '-') + '\n' +
    '标题: ' + (h.title || '-') + '\n' +
    '内容: ' + (h.message || '-') + '\n' +
    '来源: ' + (h.source || '-') + '\n' +
    '发送状态: ' + (h.sent ? '已发送' : '未发送') + '\n' +
    '渠道: ' + ((h.channels || []).join(', ') || '-');
  // navigator.clipboard 复制(HTTPS/localhost 可用; 降级 textarea 兼容旧浏览器)
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => {
      showToast('告警详情已复制到剪贴板', 'success');
    }).catch(() => {
      _fallbackCopyText(text);
    });
  } else {
    _fallbackCopyText(text);
  }
}

// 复制降级(旧浏览器无 navigator.clipboard): textarea + execCommand
function _fallbackCopyText(text) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand('copy');
    showToast('告警详情已复制到剪贴板', 'success');
  } catch (e) {
    showToast('复制失败, 请手动复制', 'error');
  }
  document.body.removeChild(ta);
}

// 上次巡检指示(0.1.1-12 功能拓展): 显示"上次巡检: X 前, 触发 N 条", 点击展开历史回顾
function loadLastCheckIndicator() {
  const el = document.getElementById('lastCheckIndicator');
  if (!el) return;
  api('/api/system/alerts/check/history?limit=5').then(d => {
    if (d.error || !d.history || d.history.length === 0) { el.innerHTML = ''; return; }
    const latest = d.history[0];
    const alertBadge = latest.total_alerts > 0
      ? '<span class="badge fail">触发 ' + latest.total_alerts + ' 个告警</span>'
      : '<span class="badge ok">无告警触发</span>';
    // 相对时间(X 分钟/小时前)
    const agoSec = Math.max(0, Math.floor(Date.now() / 1000) - (latest.ts_epoch || 0));
    let ago;
    if (agoSec < 60) ago = agoSec + ' 秒前';
    else if (agoSec < 3600) ago = Math.floor(agoSec / 60) + ' 分钟前';
    else ago = Math.floor(agoSec / 3600) + ' 小时前';
    el.innerHTML = '<div style="background:#f0f7ff;border:1px solid #d6e9ff;border-radius:6px;padding:8px 12px;font-size:12px;color:#2c3e50;display:flex;justify-content:space-between;align-items:center">' +
      '<span>🕐 上次巡检: <b>' + ago + '</b>(' + esc(latest.ts || '') + ') ' + alertBadge + '</span>' +
      '<span onclick="showCheckHistoryModal()" style="cursor:pointer;color:#3498db;text-decoration:underline">查看巡检历史(' + d.total + ' 次) ›</span></div>';
  }).catch(() => { el.innerHTML = ''; });
}

// 巡检历史回顾弹窗(0.1.1-12 功能拓展): 显示最近几次巡检的触发汇总
function showCheckHistoryModal() {
  showModal('巡检历史', '<div class="loading">加载中...</div>');
  api('/api/system/alerts/check/history?limit=10').then(d => {
    if (d.error) {
      showModal('巡检历史', '<div class="error">' + esc(d.error) + '</div><div style="display:flex;justify-content:flex-end;margin-top:10px"><button class="btn" onclick="hideModal()">关闭</button></div>');
      return;
    }
    const history = d.history || [];
    let html = '<p style="font-size:12px;color:#7f8c8d;margin-bottom:10px">一键巡检结果自动保留最近 20 次(各规则触发数与总览), 供回看历史巡检结论。</p>';
    if (history.length === 0) {
      html += '<p style="color:#95a5a6;padding:2em;text-align:center">(暂无巡检记录——执行一次一键巡检后开始记录)</p>';
    } else {
      html += '<div style="max-height:360px;overflow-y:auto">';
      history.forEach(rec => {
        const alertBadge = rec.total_alerts > 0
          ? '<span class="badge fail">触发 ' + rec.total_alerts + '</span>'
          : '<span class="badge ok">无告警</span>';
        // 各规则触发标记(只显示触发的规则名)
        const triggered = Object.entries(rec.checks || {}).filter(([k, v]) => v && v.alerted).map(([k]) => k);
        html += '<div style="border:1px solid #ecf0f1;border-radius:6px;padding:8px 12px;margin-bottom:8px;display:flex;justify-content:space-between;align-items:center">' +
          '<span style="font-size:12px;color:#555">' + esc(rec.ts || '') + '</span>' +
          '<span style="font-size:12px">' + alertBadge +
          (triggered.length > 0 ? ' <span style="color:#95a5a6">(' + esc(triggered.join(', ')) + ')</span>' : '') +
          (rec.total_sent > 0 ? ' <span class="badge ok">发送 ' + rec.total_sent + '</span>' : '') +
          '</span></div>';
      });
      html += '</div>';
    }
    html += '<div style="display:flex;justify-content:flex-end;margin-top:10px">' +
      '<button class="btn" onclick="hideModal()">关闭</button></div>';
    showModal('巡检历史(共 ' + (d.total || 0) + ' 次)', html);
  }).catch(() => {
    showModal('巡检历史', '<div class="error">加载巡检历史失败</div><div style="display:flex;justify-content:flex-end;margin-top:10px"><button class="btn" onclick="hideModal()">关闭</button></div>');
  });
}

// 一键巡检(文件完整性/证书/安全更新/关键服务 全部告警检查)
function runAlertChecks() {
  const resultEl = document.getElementById('alertCheckResult');
  resultEl.style.display = 'block';
  resultEl.innerHTML = '<div class="loading">正在巡检(文件完整性/证书/安全更新/关键服务)...</div>';
  showToast('正在执行一键巡检...', 'info');
  api('/api/system/alerts/check', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({})}).then(d => {
    if (d.error) { resultEl.innerHTML = '<div class="error">巡检失败: ' + esc(d.error) + '</div>'; return; }
    renderAlertCheckResult(d);
    // 巡检后刷新上次巡检指示(新结果已落盘)
    loadLastCheckIndicator();
    // 巡检后刷新告警历史(新触发的告警会记录)
    setTimeout(() => { if (document.getElementById('alertChannelsTable')) loadAlertConfig(); }, 500);
  }).catch(e => {
    if (e && e.need_login) return;
    resultEl.innerHTML = '<div class="error">巡检请求失败</div>';
  });
}

// 巡检结果展示(各告警检查结果卡片 + 汇总)
function renderAlertCheckResult(d) {
  const resultEl = document.getElementById('alertCheckResult');
  const categories = [
    ['integrity', '文件完整性', 'changes', '个变更'],
    ['cert', '证书到期', 'expiring', '个即将到期'],
    ['update', '安全更新', 'count', '个安全更新'],
    ['service', '关键服务', 'failed', '个失败'],
  ];
  let html = '<div style="background:#f8f9fa;border-radius:8px;padding:14px;margin-bottom:10px">' +
    '<div style="display:flex;gap:10px;align-items:center;margin-bottom:10px">' +
    '<b>一键巡检结果</b> <span style="color:#7f8c8d;font-size:12px">' + (d.ts || '') + '</span>' +
    '<span style="margin-left:auto">' +
    (d.total_alerts > 0
      ? '<span class="badge fail">触发 ' + d.total_alerts + ' 个告警</span>'
      : '<span class="badge ok">无告警触发</span>') +
    (d.total_sent > 0 ? ' <span class="badge ok">发送 ' + d.total_sent + ' 条</span>' : '') +
    '</span></div>';
  // 各检查结果卡片(4 宫格)
  html += '<div style="display:flex;gap:12px;flex-wrap:wrap">';
  categories.forEach(([key, name, countKey, countLabel]) => {
    const sub = d[key] || {};
    const count = sub[countKey] || 0;
    const alerted = sub.alerted;
    const sent = sub.sent || 0;
    const cardColor = alerted ? '#c0392b' : count > 0 ? '#e67e22' : '#27ae60';
    const cardBg = alerted ? '#fdf6f5' : count > 0 ? '#fef9e7' : '#f0f9f0';
    const statusText = alerted ? '已触发告警' : count > 0 ? '需关注' : '正常';
    html += '<div style="flex:1;min-width:160px;background:' + esc(cardBg) + ';border-radius:8px;padding:12px;border-left:4px solid ' + esc(cardColor) + '">' +
      '<div style="font-weight:600;font-size:14px;margin-bottom:6px">' + name + '</div>' +
      '<div style="font-size:22px;font-weight:700;color:' + cardColor + '">' + count + '</div>' +
      '<div style="font-size:12px;color:#7f8c8d">' + countLabel + '</div>' +
      '<div style="margin-top:8px;font-size:12px">' +
      '<span style="color:' + cardColor + ';font-weight:600">' + statusText + '</span>' +
      (sent > 0 ? ' <span style="color:#27ae60">(已发送 ' + sent + ')</span>' : '') +
      '</div>' +
      (sub.message ? '<div style="font-size:11px;color:#95a5a6;margin-top:4px;word-break:break-all">' + sub.message.substring(0, 50) + '</div>' : '') +
      '</div>';
  });
  html += '</div>';
  // 详细结果(可折叠)
  html += '<details style="margin-top:10px;font-size:12px"><summary style="color:#3498db;cursor:pointer">查看详细结果</summary>' +
    '<pre style="background:#2c3e50;color:#ecf0f1;padding:10px;border-radius:4px;font-size:11px;max-height:240px;overflow:auto;margin-top:8px">' +
    _escapeHtml(JSON.stringify(d, null, 2)) + '</pre></details>';
  html += '</div>';
  resultEl.innerHTML = html;
  // 汇总提示
  if (d.total_alerts > 0) {
    showToast('巡检完成: 触发 ' + d.total_alerts + ' 个告警, 发送 ' + d.total_sent + ' 条通知', 'warning');
  } else {
    showToast('巡检完成: 无告警触发, 各检查项正常', 'success');
  }
}

// HTML 转义(防 XSS, 详细结果展示用)
function _escapeHtml(text) {
  if (typeof text !== 'string') return String(text);
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// 审计日志查看(操作记录/动作过滤/时间范围/详情)
function loadAuditLogs() {
  const action = document.getElementById('auditAction').value;
  const itemId = document.getElementById('auditItemId').value.trim();
  const limit = document.getElementById('auditLimit').value;
  const result = (document.getElementById('auditResult') || {}).value || '';
  const keyword = ((document.getElementById('auditKeyword') || {}).value || '').trim();
  const since = (document.getElementById('auditSince') || {}).value || '';
  const until = (document.getElementById('auditUntil') || {}).value || '';
  let url = '/api/audit?limit=' + limit;
  if (action) url += '&action=' + encodeURIComponent(action);
  if (itemId) url += '&item_id=' + encodeURIComponent(itemId);
  // 多维度过滤(0.1.1-12 功能拓展): 结果/关键词/时间范围, 后端审计检索增强支持
  if (result) url += '&result=' + encodeURIComponent(result);
  if (keyword) url += '&keyword=' + encodeURIComponent(keyword);
  if (since) url += '&since=' + encodeURIComponent(since);
  if (until) url += '&until=' + encodeURIComponent(until);
  api(url).then(d => {
    if (d.error) { document.getElementById('auditLogsTable').innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    renderAuditLogs(d.entries || [], d.total, d.log_size);
  }).catch(() => {
    document.getElementById('auditLogsTable').innerHTML = '<div class="error">加载审计日志失败</div>';
  });
}

// 导出审计日志为 CSV(0.1.1-12 功能拓展): 按当前过滤条件导出, 合规留存
function exportAuditLogs() {
  const action = document.getElementById('auditAction').value;
  const itemId = document.getElementById('auditItemId').value.trim();
  const result = (document.getElementById('auditResult') || {}).value || '';
  const keyword = ((document.getElementById('auditKeyword') || {}).value || '').trim();
  const since = (document.getElementById('auditSince') || {}).value || '';
  const until = (document.getElementById('auditUntil') || {}).value || '';
  let url = '/api/audit/export?limit=5000';
  if (action) url += '&action=' + encodeURIComponent(action);
  if (itemId) url += '&item_id=' + encodeURIComponent(itemId);
  if (result) url += '&result=' + encodeURIComponent(result);
  if (keyword) url += '&keyword=' + encodeURIComponent(keyword);
  if (since) url += '&since=' + encodeURIComponent(since);
  if (until) url += '&until=' + encodeURIComponent(until);
  const a = document.createElement('a');
  a.href = url;
  a.download = '';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  showToast('正在导出审计日志…', 'success');
}

// 清除审计过滤条件(0.1.1-12 功能拓展): 一键重置所有过滤控件并重新查询
function clearAuditFilters() {
  ['auditAction', 'auditResult', 'auditLimit'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.selectedIndex = id === 'auditLimit' ? 1 : 0;  // limit 默认 100(第2项)
  });
  ['auditItemId', 'auditKeyword', 'auditSince', 'auditUntil'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.value = '';
  });
  loadAuditLogs();
}

function renderAuditLogs(entries, total, logSize) {
  const sizeEl = document.getElementById('auditLogSize');
  if (sizeEl && logSize) {
    const sizeKB = (logSize / 1024).toFixed(1);
    sizeEl.textContent = '日志大小: ' + sizeKB + ' KB | 共 ' + (total || 0) + ' 条';
  }
  let html = '<table><thead><tr><th>时间</th><th>动作</th><th>加固项</th><th>结果</th><th>详情</th><th>操作者</th></tr></thead><tbody>';
  if (entries.length === 0) {
    html += '<tr><td colspan="6" style="text-align:center;color:#95a5a6;padding:2em">(无审计日志记录)</td></tr>';
  }
  entries.forEach(e => {
    const actionBadge = _auditActionBadge(e.action);
    const resultBadge = e.result === 'success' ? '<span class="badge ok">成功</span>'
      : e.result === 'failed' ? '<span class="badge fail">失败</span>'
      : '<span class="badge medium">' + (e.result || '-') + '</span>';
    const rowClass = e.result === 'failed' ? 'row-fail' : '';
    html += '<tr class="' + rowClass + '"><td style="font-size:12px">' + esc(e.ts || '-') + '</td>' +
      '<td>' + actionBadge + '</td>' +
      '<td>' + (e.item_id ? '<code>' + e.item_id + '</code>' : '-') + '</td>' +
      '<td>' + resultBadge + '</td>' +
      '<td style="font-size:12px;word-break:break-all;max-width:280px">' + (e.detail || '-').substring(0, 60) + '</td>' +
      '<td style="font-size:12px">' + (e.operator || '-') + '</td></tr>';
  });
  html += '</tbody></table>';
  document.getElementById('auditLogsTable').innerHTML = html;
}

// 审计动作徽章(按动作类型着色)
function _auditActionBadge(action) {
  const actionMap = {
    'fix': ['加固', '#3498db'],
    'restore': ['还原', '#e67e22'],
    'recovery': ['回滚', '#9b59b6'],
    'service_start': ['启动服务', '#27ae60'],
    'service_stop': ['停止服务', '#c0392b'],
    'service_restart': ['重启服务', '#e67e22'],
    'service_reload': ['重载服务', '#3498db'],
    'service_enable': ['启用自启', '#27ae60'],
    'service_disable': ['禁用自启', '#c0392b'],
    'kill_process': ['结束进程', '#c0392b'],
    'terminal': ['终端命令', '#3498db'],
    'set_hostname': ['设置主机名', '#e67e22'],
    'set_selinux_mode': ['SELinux 模式', '#9b59b6'],
    'add_cron_job': ['添加计划任务', '#27ae60'],
    'delete_cron_job': ['删除计划任务', '#c0392b'],
    'add_watch_file': ['添加监控文件', '#3498db'],
    'remove_watch_file': ['移除监控文件', '#c0392b'],
    'clear_perf_history': ['清空性能历史', '#c0392b'],
    'service_fix': ['服务加固', '#3498db'],
    'interrupted': ['中断', '#e67e22'],
    'acknowledged': ['已确认', '#95a5a6'],
  };
  const info = actionMap[action] || [action || '-', '#7f8c8d'];
  return '<span style="background:' + info[1] + ';color:#fff;padding:2px 8px;border-radius:3px;font-size:12px">' + info[0] + '</span>';
}

function loadCronJobs() {
  const user = document.getElementById('cronUser').value.trim();
  let url = '/api/system/cron';
  if (user) url += '?user=' + encodeURIComponent(user);
  api(url).then(d => {
    if (d.error) { document.getElementById('cronJobsTable').innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    cronJobsData = d;
    renderCronJobs(d);
  });
}

function renderCronJobs(d) {
  let html = '';
  // 用户 crontab 任务
  const userJobs = d.user_crontab || [];
  html += '<h4>用户计划任务(' + userJobs.length + ' 项)</h4>';
  if (userJobs.length === 0) {
    html += '<p style="color:#95a5a6;font-size:13px">(无用户计划任务)</p>';
  } else {
    html += '<table><thead><tr><th>时间表达式</th><th>命令</th><th>状态</th><th>操作</th></tr></thead><tbody>';
    userJobs.forEach((job, idx) => {
      const statusBadge = job.enabled ? '<span class="badge ok">启用</span>' : '<span class="badge medium">禁用</span>';
      html += '<tr><td><code>' + esc(job.schedule) + '</code></td>' +
        '<td style="font-size:12px;word-break:break-all;max-width:300px">' + job.command + '</td>' +
        '<td>' + statusBadge + '</td>' +
        '<td><button class="btn btn-danger btn-sm" onclick="deleteCronJob(\'' + job.schedule.replace(/'/g, "\\'") + '\',\'' + job.command.replace(/'/g, "\\'").substring(0, 80) + '\')">删除</button></td></tr>';
    });
    html += '</tbody></table>';
  }
  // 系统级 /etc/cron.d 任务
  const sysJobs = d.system_cron_d || [];
  html += '<h4 style="margin-top:16px">系统级任务(/etc/cron.d, ' + sysJobs.length + ' 项)</h4>';
  if (sysJobs.length === 0) {
    html += '<p style="color:#95a5a6;font-size:13px">(无系统级计划任务)</p>';
  } else {
    html += '<table><thead><tr><th>文件</th><th>时间表达式</th><th>用户</th><th>命令</th></tr></thead><tbody>';
    sysJobs.forEach(job => {
      html += '<tr><td><code>' + esc(job.file) + '</code></td><td><code>' + esc(job.schedule) + '</code></td>' +
        '<td>' + job.user + '</td><td style="font-size:12px;word-break:break-all;max-width:300px">' + job.command + '</td></tr>';
    });
    html += '</tbody></table>';
  }
  // 特殊目录任务数统计
  const special = d.special || {};
  html += '<h4 style="margin-top:16px">特殊目录任务</h4><div style="display:flex;gap:14px;flex-wrap:wrap">';
  for (const [name, count] of Object.entries(special)) {
    const nameMap = {daily: '每日', weekly: '每周', monthly: '每月', hourly: '每小时'};
    html += '<div class="sys-card" style="min-width:110px;flex:0 1 auto"><div class="sys-card-label">' + (nameMap[name] || name) + '</div><div class="sys-card-value" style="font-size:18px">' + count + '</div></div>';
  }
  html += '</div>';
  document.getElementById('cronJobsTable').innerHTML = html;
}

// 添加计划任务弹窗
function showAddCronModal() {
  let html = '<h3>添加计划任务</h3>' +
    '<div class="form-group"><label>时间表达式(5 字段: 分 时 日 月 周, 或宏 @daily/@weekly)</label><input id="acSchedule" placeholder="如 0 2 * * *(每日 2 点) 或 @daily"></div>' +
    '<div class="form-group"><label>执行命令</label><input id="acCommand" placeholder="如 /usr/local/sbin/backup.sh"></div>' +
    '<div class="form-group"><label>目标用户(缺省当前用户)</label><input id="acUser" placeholder="root"></div>' +
    '<div class="form-group"><label>注释(可选)</label><input id="acComment" placeholder="每日备份"></div>' +
    '<div id="acNextRuns" style="margin:10px 0;font-size:12px;color:#7f8c8d"></div>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end">' +
    '<button class="btn" onclick="hideModal()">取消</button>' +
    '<button class="btn btn-warning" onclick="previewCronNextRuns()">预览执行时间</button>' +
    '<button class="btn btn-primary" onclick="addCronJob()">添加</button></div>';
  showModal('添加计划任务', html);
}

// 预览 cron 表达式的下次执行时间(添加前预览)
function previewCronNextRuns() {
  const schedule = document.getElementById('acSchedule').value.trim();
  const resultEl = document.getElementById('acNextRuns');
  if (!schedule) { showToast('请输入时间表达式', 'error'); return; }
  api('/api/system/cron/next-runs?schedule=' + encodeURIComponent(schedule) + '&count=3').then(d => {
    if (d.error) { resultEl.innerHTML = '<span style="color:#c0392b">' + esc(d.error) + '</span>'; return; }
    resultEl.innerHTML = '<b>下 3 次执行时间:</b><br>' + (d.next_runs || []).join('<br>');
  });
}

// 添加计划任务(校验后提交)
function addCronJob() {
  const schedule = document.getElementById('acSchedule').value.trim();
  const command = document.getElementById('acCommand').value.trim();
  const user = document.getElementById('acUser').value.trim();
  const comment = document.getElementById('acComment').value.trim();
  if (!schedule || !command) { showToast('请输入时间表达式和执行命令', 'error'); return; }
  api('/api/system/cron', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({schedule: schedule, command: command, user: user || null, comment: comment})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) {
      hideModal();
      loadCronJobs();
    }
  });
}

// 删除计划任务(确认后提交)
function deleteCronJob(schedule, command) {
  if (!confirm('确定删除计划任务吗?\n时间: ' + schedule + '\n命令: ' + command)) return;
  const user = document.getElementById('cronUser').value.trim();
  api('/api/system/cron/delete', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({schedule: schedule, command: command, user: user || null})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    loadCronJobs();
  });
}

// 预览任意 cron 表达式的下次执行时间弹窗
function showCronNextRunsModal() {
  let html = '<h3>预览 cron 执行时间</h3>' +
    '<div class="form-group"><label>时间表达式(5 字段或宏)</label><input id="nrSchedule" placeholder="如 0 2 * * * 或 @daily"></div>' +
    '<div class="form-group"><label>预览次数</label><select id="nrCount"><option value="3">3 次</option><option value="5" selected>5 次</option><option value="10">10 次</option></select></div>' +
    '<div id="nrResult" style="min-height:60px;margin:10px 0"></div>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end">' +
    '<button class="btn" onclick="hideModal()">关闭</button>' +
    '<button class="btn btn-primary" onclick="queryCronNextRuns()">计算</button></div>';
  showModal('预览 cron 执行时间', html);
}

function queryCronNextRuns() {
  const schedule = document.getElementById('nrSchedule').value.trim();
  const count = document.getElementById('nrCount').value;
  const resultEl = document.getElementById('nrResult');
  if (!schedule) { showToast('请输入时间表达式', 'error'); return; }
  resultEl.innerHTML = '<div class="loading">计算中...</div>';
  api('/api/system/cron/next-runs?schedule=' + encodeURIComponent(schedule) + '&count=' + count).then(d => {
    if (d.error) { resultEl.innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    resultEl.innerHTML = '<b>下 ' + (d.next_runs || []).length + ' 次执行时间:</b><br>' +
      (d.next_runs || []).map((t, i) => (i + 1) + '. ' + t).join('<br>');
  });
}

// TOP 进程(资源占用最高 N 个, 运维快速定位高负载)
let topProcessesData = [];

function loadTopProcesses() {
  const sort = document.getElementById('topProcSort').value;
  const n = document.getElementById('topProcN').value;
  api('/api/system/processes/top?n=' + n + '&sort=' + sort).then(d => {
    if (d.error) { document.getElementById('topProcessesTable').innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    topProcessesData = d.processes || [];
    renderTopProcesses(topProcessesData);
  });
}

let _procSearchTimer = null;
function onProcSearchChange() {
  clearTimeout(_procSearchTimer);
  _procSearchTimer = setTimeout(() => {
    const q = document.getElementById('procSearch').value.toLowerCase();
    const filtered = topProcessesData.filter(p => (p.command || '').toLowerCase().includes(q) || String(p.pid).includes(q));
    renderTopProcesses(filtered);
  }, 300);
}

function renderTopProcesses(processes) {
  let html = '<table><thead><tr><th>PID</th><th>用户</th><th>CPU%</th><th>内存%</th><th>RSS(MB)</th><th>命令</th><th>操作</th></tr></thead><tbody>';
  if (processes.length === 0) html += '<tr><td colspan="7" style="text-align:center;color:#95a5a6;padding:2em">无匹配进程</td></tr>';
  processes.forEach(p => {
    const cpuColor = p.cpu_percent > 50 ? '#c0392b' : p.cpu_percent > 20 ? '#e67e22' : '#2c3e50';
    const memColor = p.mem_percent > 20 ? '#c0392b' : p.mem_percent > 10 ? '#e67e22' : '#2c3e50';
    html += '<tr><td><code>' + p.pid + '</code></td><td>' + esc(p.user) + '</td>' +
      '<td style="color:' + cpuColor + ';font-weight:' + (p.cpu_percent > 50 ? '700' : '400') + '">' + p.cpu_percent + '</td>' +
      '<td style="color:' + memColor + '">' + p.mem_percent + '</td>' +
      '<td>' + p.rss_mb + '</td>' +
      '<td style="font-size:12px;word-break:break-all;max-width:300px">' + (p.command || '').substring(0, 60) + '</td>' +
      '<td><button class="btn btn-primary btn-sm" onclick="viewProcessDetail(' + p.pid + ')">详情</button> ' +
      '<button class="btn btn-danger btn-sm" onclick="killProcess(' + p.pid + ')">结束</button></td></tr>';
  });
  html += '</tbody></table>';
  document.getElementById('topProcessesTable').innerHTML = html;
}

// 进程列表(全部进程, 排序/分页)
let sysProcessesData = [];

function loadSysProcesses() {
  const sort = document.getElementById('procSortBy').value;
  const limit = document.getElementById('procLimit').value;
  api('/api/system/processes?sort=' + sort + '&limit=' + limit).then(d => {
    if (d.error) { document.getElementById('sysProcessesTable').innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    sysProcessesData = d.processes || [];
    renderSysProcesses(sysProcessesData);
  });
}

function renderSysProcesses(processes) {
  let html = '<table><thead><tr><th>PID</th><th>用户</th><th>CPU%</th><th>内存%</th><th>VSZ(MB)</th><th>RSS(MB)</th><th>状态</th><th>命令</th><th>操作</th></tr></thead><tbody>';
  if (processes.length === 0) html += '<tr><td colspan="9" style="text-align:center;color:#95a5a6;padding:2em">无进程</td></tr>';
  processes.slice(0, 100).forEach(p => {
    const statusBadge = (p.stat || '').startsWith('R') ? '<span class="badge ok">运行</span>'
      : (p.stat || '').startsWith('S') ? '<span class="badge low">睡眠</span>'
      : (p.stat || '').startsWith('Z') ? '<span class="badge fail">僵尸</span>'
      : '<span class="badge medium">' + (p.stat || '-') + '</span>';
    html += '<tr><td><code>' + p.pid + '</code></td><td>' + esc(p.user) + '</td>' +
      '<td>' + p.cpu_percent + '</td><td>' + p.mem_percent + '</td>' +
      '<td>' + p.vsz_mb + '</td><td>' + p.rss_mb + '</td><td>' + statusBadge + '</td>' +
      '<td style="font-size:12px;word-break:break-all;max-width:240px">' + (p.command || '').substring(0, 50) + '</td>' +
      '<td><button class="btn btn-primary btn-sm" onclick="viewProcessDetail(' + p.pid + ')">详情</button></td></tr>';
  });
  html += '</tbody></table>';
  if (processes.length > 100) html += '<div class="hint" style="color:#7f8c8d;font-size:12px;padding:8px">仅显示前 100 个, 共 ' + processes.length + ' 个</div>';
  document.getElementById('sysProcessesTable').innerHTML = html;
}

// 进程详情弹窗(进程树/命令行/资源占用)
function viewProcessDetail(pid) {
  Promise.all([
    api('/api/system/processes/' + pid),
    api('/api/system/processes/tree?pid=' + pid),
  ]).then(([detail, tree]) => {
    if (detail.error) { showToast(detail.error, 'error'); return; }
    let html = '<h3>进程 ' + detail.pid + ': ' + (detail.name || '-') + '</h3>' +
      '<p><b>状态:</b> ' + (detail.state || '-') + ' <b>用户:</b> ' + (detail.user || '-') +
      ' <b>父进程:</b> ' + (detail.ppid || '-') + ' <b>线程数:</b> ' + (detail.threads || '-') + '</p>' +
      '<p><b>CPU:</b> ' + (detail.cpu_percent || 0) + '% <b>内存:</b> ' + (detail.mem_percent || 0) + '% (' + (detail.rss_mb || 0) + ' MB)</p>' +
      '<p><b>启动时间:</b> ' + (detail.started_at || '-') + '</p>' +
      '<p><b>命令行:</b> <code style="font-size:12px;word-break:break-all">' + (detail.cmdline || '-').substring(0, 200) + '</code></p>' +
      (detail.cwd ? '<p><b>工作目录:</b> <code>' + detail.cwd + '</code></p>' : '') +
      (detail.exe ? '<p><b>可执行文件:</b> <code>' + detail.exe + '</code></p>' : '');
    // 进程树(祖先链)
    if (tree.tree && tree.tree.length > 0) {
      html += '<h4>进程树(祖先链):</h4><div style="font-size:12px">';
      tree.tree.forEach((node, idx) => {
        html += '<div style="margin-left:' + (idx * 16) + 'px">└─ ' + esc(node.name) + ' (PID ' + node.pid + ')' +
          (node.pid === detail.pid ? ' <span class="badge ok">当前</span>' : '') + '</div>';
      });
      html += '</div>';
    }
    // 子进程
    if (tree.children && tree.children.length > 0) {
      html += '<h4 style="margin-top:12px">子进程(' + tree.children.length + ' 个):</h4><div style="font-size:12px">';
      tree.children.slice(0, 20).forEach(child => {
        html += '<div>├─ ' + esc(child.name) + ' (PID ' + child.pid + ')</div>';
      });
      if (tree.children.length > 20) html += '<div>... 共 ' + tree.children.length + ' 个</div>';
      html += '</div>';
    }
    html += '<div style="display:flex;gap:10px;justify-content:flex-end;margin-top:16px">' +
      '<button class="btn" onclick="hideModal()">关闭</button>' +
      '<button class="btn btn-danger" onclick="killProcessFromModal(' + detail.pid + ')">结束进程</button></div>';
    showModal('进程详情: PID ' + detail.pid, html);
  });
}

// 结束进程(SIGTERM 优雅停止 / SIGKILL 强制)
function killProcess(pid) {
  if (!confirm('确定结束进程 PID ' + pid + ' 吗?(先 SIGTERM 优雅停止, 失败可强制 SIGKILL)')) return;
  api('/api/system/processes/kill', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({pid: pid, signal: 15})}).then(d => {
    if (d.success) {
      showToast(d.message, 'success');
      loadTopProcesses();
      loadSysProcesses();
    } else {
      // SIGTERM 失败时提示可强制 SIGKILL
      if (confirm(d.error + '\n\n是否强制 SIGKILL(9) 杀死进程 PID ' + pid + '?')) {
        api('/api/system/processes/kill', {method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({pid: pid, signal: 9, force: true})}).then(d2 => {
          showToast(d2.message || d2.error, d2.error ? 'error' : 'success');
          loadTopProcesses();
          loadSysProcesses();
        });
      }
    }
  });
}

function killProcessFromModal(pid) {
  hideModal();
  killProcess(pid);
}

function loadSysLogs() {
  const source = document.getElementById('logSource').value;
  const lines = document.getElementById('logLines').value;
  const unit = document.getElementById('logUnit').value.trim();
  let url = '/api/system/logs?source=' + source + '&lines=' + lines;
  if (unit) url += '&unit=' + encodeURIComponent(unit);
  document.getElementById('sysLogsView').innerHTML = '<div class="loading">加载中...</div>';
  api(url).then(d => {
    if (d.error) { document.getElementById('sysLogsView').innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    document.getElementById('sysLogsView').textContent = (d.logs || []).join('\n') || '(无日志)';
  });
}

// 模拟终端执行(受限命令)
function execTerm() {
  const cmd = document.getElementById('termCmd').value.trim();
  const cwd = document.getElementById('termCwd').value.trim() || '/root';
  if (!cmd) { showToast('请输入命令', 'error'); return; }
  const out = document.getElementById('termOutput');
  out.innerHTML += '<div class="term-line term-cmd">[' + esc(cwd) + ']# ' + esc(cmd) + '</div>';
  api('/api/system/terminal', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({cmd: cmd, cwd: cwd})}).then(d => {
    const cls = d.success ? 'term-ok' : 'term-err';
    out.innerHTML += '<div class="term-line ' + cls + '">' + (d.output || '(无输出)').replace(/</g, '&lt;').replace(/\n/g, '<br>') + '</div>';
    out.scrollTop = out.scrollHeight;
    document.getElementById('termCmd').value = '';
    document.getElementById('termCmd').focus();
  });
}

// 网络配置(主机名/DNS/hosts)
function loadSysNetConfig() {
  api('/api/system/network/config').then(d => {
    if (d.error) { document.getElementById('sysNetConfig').innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    let html = '<p><b>当前主机名:</b> <code>' + (d.hostname || '-') + '</code></p>';
    if ((d.dns || []).length > 0) {
      html += '<p><b>DNS 服务器:</b> <code>' + (d.dns || []).map(esc).join('</code>, <code>') + '</code></p>';
    }
    if ((d.resolv_conf || []).length > 0) {
      html += '<h4 style="margin-top:12px">/etc/resolv.conf</h4><pre class="log-view">' + esc(d.resolv_conf.join('\n')) + '</pre>';
    }
    if ((d.hosts || []).length > 0) {
      html += '<h4 style="margin-top:12px">/etc/hosts(前20行)</h4><pre class="log-view">' + d.hosts.slice(0, 20).join('\n') + '</pre>';
    }
    document.getElementById('sysNetConfig').innerHTML = html;
    document.getElementById('newHostname').value = d.hostname || '';
  });
}

function setHostname() {
  const hostname = document.getElementById('newHostname').value.trim();
  if (!hostname) { showToast('请输入新主机名', 'error'); return; }
  if (!confirm('确定将主机名设置为 ' + hostname + ' 吗?(高危操作, 记录审计日志)')) return;
  api('/api/system/network/hostname', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({hostname: hostname})}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    if (!d.error) loadSysNetConfig();
  });
}

// ============ 用户管理(tab-users) ============

// 用户列表(管理员账户 CRUD)
function loadUsers() {
  api('/api/users').then(d => {
    if (d.error) { document.getElementById('usersTable').innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    const users = d.users || [];
    let html = '<table><thead><tr><th>用户名</th><th>角色</th><th>创建时间</th><th>状态</th><th>操作</th></tr></thead><tbody>';
    if (users.length === 0) html += '<tr><td colspan="5" style="text-align:center;color:#95a5a6;padding:2em">暂无用户</td></tr>';
    users.forEach(u => {
      const roleBadge = u.role === 'admin' ? '<span class="badge medium">管理员</span>' : '<span class="badge low">' + u.role + '</span>';
      const statusBadge = u.must_change_password ? '<span class="badge fail">需改密</span>' : '<span class="badge ok">正常</span>';
      html += '<tr><td><code>' + esc(u.username) + '</code></td><td>' + roleBadge + '</td>' +
        '<td style="font-size:12px;color:#7f8c8d">' + (u.created_at || '-') + '</td><td>' + statusBadge + '</td>' +
        '<td><button class="btn btn-danger btn-sm" onclick="deleteUser(\'' + u.username + '\')">删除</button></td></tr>';
    });
    html += '</tbody></table>';
    document.getElementById('usersTable').innerHTML = html;
  });
}

// 创建用户弹窗
function showCreateUserModal() {
  let html = '<h3>创建用户</h3>' +
    '<div class="form-group"><label>用户名(字母数字下划线连字符)</label><input id="nuUsername" placeholder="如 operator"></div>' +
    '<div class="form-group"><label>密码(至少 8 位)</label><input id="nuPassword" type="password" placeholder="输入密码"></div>' +
    '<div class="form-group"><label>确认密码</label><input id="nuPassword2" type="password" placeholder="再次输入密码"></div>' +
    '<div class="form-group"><label>角色</label><select id="nuRole"><option value="admin">系统管理员(可登录面板)</option><option value="viewer">只读查看(预留)</option></select></div>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end">' +
    '<button class="btn" onclick="hideModal()">取消</button>' +
    '<button class="btn btn-primary" onclick="createUser()">创建</button></div>';
  showModal('创建用户', html);
}

function createUser() {
  const username = document.getElementById('nuUsername').value.trim();
  const password = document.getElementById('nuPassword').value;
  const password2 = document.getElementById('nuPassword2').value;
  const role = document.getElementById('nuRole').value;
  if (!username || !password) { showToast('请输入用户名和密码', 'error'); return; }
  if (password !== password2) { showToast('两次输入的密码不一致', 'error'); return; }
  if (password.length < 8) { showToast('密码至少 8 位', 'error'); return; }
  api('/api/users', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({username: username, password: password, role: role})}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    showToast('用户 ' + username + ' 已创建', 'success');
    hideModal();
    loadUsers();
  });
}

// 删除用户(不能删最后一个管理员)
function deleteUser(username) {
  if (!confirm('确定删除用户 ' + username + ' 吗? 该用户的所有会话将被注销。')) return;
  api('/api/users/' + encodeURIComponent(username), {method: 'DELETE'}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    loadUsers();
  });
}

// 修改当前用户密码(验证旧密码, 修改后强制重新登录)
function changeMyPassword() {
  const oldPass = document.getElementById('ucOldPass').value;
  const newPass = document.getElementById('ucNewPass').value;
  const newPass2 = document.getElementById('ucNewPass2').value;
  if (!oldPass || !newPass) { showToast('请输入旧密码和新密码', 'error'); return; }
  if (newPass !== newPass2) { showToast('两次输入的新密码不一致', 'error'); return; }
  if (newPass.length < 8) { showToast('新密码至少 8 位', 'error'); return; }
  // 当前登录用户名(从用户徽章取)
  const username = currentUser;
  if (!username) { showToast('未获取到当前登录用户', 'error'); return; }
  api('/api/users/change-password', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({username: username, old_password: oldPass, new_password: newPass})}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    showToast('密码已修改, 请用新密码重新登录', 'success');
    // 清空输入框
    document.getElementById('ucOldPass').value = '';
    document.getElementById('ucNewPass').value = '';
    document.getElementById('ucNewPass2').value = '';
    // 修改后强制重新登录(服务端已注销会话)
    setTimeout(() => doLogout(), 1500);
  });
}

// ============ 策略配置(tab-policy) ============
let policyData = null;

// #14 可用性增强: 配置包导出(策略/告警渠道/定时任务打包为 JSON 下载)
function exportConfig() {
  api('/api/config-export').then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    const blob = new Blob([JSON.stringify(d, null, 2)], {type: 'application/json'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'security-baseline-config-' + (d.exported_at || '').replace(/[: ]/g, '-') + '.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast('配置包已导出(策略/告警/定时任务)', 'success');
  });
}

// #14: 配置包导入(粘贴 JSON 或选择文件, 可选只导入部分)
function showImportConfig() {
  const html = '<div class="form-group"><label>导入范围</label>' +
    '<label style="font-weight:normal;font-size:13px"><input type="checkbox" id="impPolicy" checked> 策略配置</label> ' +
    '<label style="font-weight:normal;font-size:13px"><input type="checkbox" id="impAlert" checked> 告警渠道</label> ' +
    '<label style="font-weight:normal;font-size:13px"><input type="checkbox" id="impSchedule" checked> 定时任务</label></div>' +
    '<div class="form-group"><label>选择配置文件 (.json)</label>' +
    '<input type="file" id="impFile" accept=".json,application/json" onchange="_impFileChosen(this)"></div>' +
    '<div class="form-group"><label>或直接粘贴配置包 JSON</label>' +
    '<textarea id="impJson" rows="8" style="width:100%;font-family:monospace;font-size:12px"></textarea></div>' +
    '<div id="impResult"></div>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end;margin-top:10px">' +
    '<button class="btn" onclick="hideModal()">取消</button>' +
    '<button class="btn btn-success" onclick="runImportConfig()">执行导入</button></div>';
  showModal('导入配置包', html);
}

function _impFileChosen(input) {
  const f = input.files && input.files[0];
  if (!f) return;
  const reader = new FileReader();
  reader.onload = () => {
    document.getElementById('impJson').value = reader.result || '';
  };
  reader.readAsText(f);
}

function runImportConfig() {
  const raw = document.getElementById('impJson').value.trim();
  if (!raw) { showToast('请选择文件或粘贴配置包 JSON', 'error'); return; }
  let pkg;
  try { pkg = JSON.parse(raw); } catch (e) { showToast('JSON 解析失败: ' + e.message, 'error'); return; }
  const sections = [];
  if (document.getElementById('impPolicy').checked) sections.push('policy');
  if (document.getElementById('impAlert').checked) sections.push('alert');
  if (document.getElementById('impSchedule').checked) sections.push('schedule');
  if (sections.length === 0) { showToast('至少勾选一个导入范围', 'error'); return; }
  // 导入前预览(0.1.1-11 功能优化): 显示将导入的内容统计与变更数, 二次确认
  const preview = _buildImportPreview(pkg, sections);
  if (!preview.valid) { showToast(preview.error, 'error'); return; }
  const confirmMsg = '确定导入配置包吗? 将覆盖对应的现有配置。\n\n' +
    '📦 导入内容预览:\n' + preview.summary + '\n\n' +
    '⚠️ 建议先导出当前配置备份。';
  if (!confirm(confirmMsg)) return;
  const resultEl = document.getElementById('impResult');
  resultEl.innerHTML = '<div class="loading">导入中...</div>';
  api('/api/config-import?sections=' + sections.join(','), {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(pkg)}).then(d => {
    if (d.error) { resultEl.innerHTML = '<div class="error">' + esc(d.error) + '</div>'; return; }
    let html = '<div style="background:' + (d.success ? '#d4edda;color:#155724' : '#fff3cd;color:#856404') +
      ';padding:12px;border-radius:6px;margin-top:10px"><b>' + esc(d.message || '') + '</b><ul style="margin:8px 0 0 18px;font-size:12px">';
    const names = {policy: '策略配置', alert: '告警渠道', schedule: '定时任务'};
    Object.keys(d.results || {}).forEach(k => {
      const r = d.results[k];
      if (!r) return;
      if (r.failed && r.failed.length > 0) {
        html += '<li style="color:#c0392b">' + names[k] + ': 失败 - ' + esc(r.failed.join('; ')) + '</li>';
      } else if (r.applied > 0) {
        html += '<li style="color:#27ae60">' + names[k] + ': 成功(' + r.applied + ' 项)</li>';
      }
    });
    html += '</ul></div>';
    resultEl.innerHTML = html;
    // 导入后刷新策略展示, 让用户立即看到新值
    setTimeout(loadPolicy, 800);
  }).catch(e => {
    if (e && e.need_login) return;
    resultEl.innerHTML = '<div class="error">导入请求失败</div>';
  });
}

// 导入前预览构建(0.1.1-11 功能优化): 统计配置包内容并对比当前值的变更数
function _buildImportPreview(pkg, sections) {
  if (!pkg || pkg.format !== 'security-baseline-config') {
    return {valid: false, error: '非法配置包: 缺少 format=security-baseline-config 标识'};
  }
  const parts = [];
  // policy 部分: 统计键数与变更数(与当前 policyData 对比)
  if (sections.includes('policy') && pkg.policy) {
    let keyCount = 0, changeCount = 0;
    const curPolicy = (policyData && policyData.policy) || {};
    for (const sec in pkg.policy) {
      const kv = pkg.policy[sec];
      if (typeof kv !== 'object') continue;
      for (const k in kv) {
        keyCount++;
        const curVal = curPolicy[sec] && curPolicy[sec][k];
        if (curVal !== kv[k]) changeCount++;
      }
    }
    parts.push('策略配置: ' + keyCount + ' 键(' + changeCount + ' 个与当前值不同将变更)');
  }
  // alert 部分: 统计渠道数与规则数
  if (sections.includes('alert') && pkg.alert_config) {
    const channels = (pkg.alert_config.channels || {});
    const rules = (pkg.alert_config.rules || {});
    const enabledChannels = Object.keys(channels).filter(c => channels[c] && channels[c].enabled).length;
    parts.push('告警配置: ' + Object.keys(channels).length + ' 渠道(' + enabledChannels + ' 启用), ' +
      Object.keys(rules).length + ' 规则');
  }
  // schedule 部分: 统计任务数
  if (sections.includes('schedule') && pkg.schedule_jobs) {
    const jobs = pkg.schedule_jobs || [];
    const pendingJobs = jobs.filter(j => j && j.status === 'pending').length;
    parts.push('定时任务: ' + jobs.length + ' 个(' + pendingJobs + ' 待执行)');
  }
  if (parts.length === 0) {
    return {valid: false, error: '配置包无可导入内容(勾选的范围内无数据)'};
  }
  return {valid: true, summary: parts.join('\n')};
}

function loadPolicy() {
  api('/api/policy').then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    policyData = d;
    renderPolicy(d);
  });
}

// 策略单文件导出/导入(0.1.1-12 功能拓展): 与配置包(策略+告警+定时任务三模块)互补,
// 只含策略用户覆盖部分, 文件小适合单独备份/多机同步; 导入前服务端自动备份 policy.json.bak。
function exportPolicy() {
  showToast('正在导出策略...', 'info');
  const a = document.createElement('a');
  a.href = '/api/policy/export';
  a.download = '';  // 服务端 Content-Disposition 提供文件名 policy-export-<hostname>.json
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
}

function importPolicy() {
  document.getElementById('policyFileInput').click();
}

function _handlePolicyFile(input) {
  const file = input.files[0];
  if (!file) return;
  // 二次确认: 选择深合并(默认, 只覆盖文件里的键) 或整体替换(清空其他用户改动)
  const merge = confirm(
    '导入策略文件: ' + file.name + '\n\n' +
    '点「确定」= 深合并模式: 只覆盖文件里出现的策略键, 其余改动保留\n' +
    '点「取消」= 整体替换模式: 文件内容成为全部策略覆盖(其他自定义键丢失)\n\n' +
    '(导入前服务端会自动备份 policy.json.bak)');
  const reader = new FileReader();
  reader.onload = function(e) {
    api('/api/policy/import', {
      method: 'POST',
      body: JSON.stringify({config: e.target.result, merge: merge})
    }).then(d => {
      if (d.error) { showToast(d.error, 'error'); return; }
      showToast(d.message || '策略导入成功', 'success');
      loadPolicy();  // 刷新策略表
    });
  };
  reader.readAsText(file);
  input.value = '';  // 允许重复选同一文件
}

// 策略变更历史查看(0.1.1-11 功能优化): 从时间线端点过滤 policy_change 记录
function showPolicyHistory() {
  api('/api/timeline?type=policy_change&limit=50').then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    const entries = d.entries || [];
    let html = '<h3>策略变更历史(最近 ' + entries.length + ' 条)</h3>';
    if (entries.length === 0) {
      html += '<p style="color:#95a5a6;padding:2em;text-align:center">(无策略变更记录)</p>';
    } else {
      html += '<table><thead><tr><th>时间</th><th>操作者</th><th>变更内容</th></tr></thead><tbody>';
      entries.forEach(e => {
        html += '<tr><td style="font-size:12px;white-space:nowrap">' + esc(e.ts || '-') + '</td>' +
          '<td style="font-size:12px">' + esc(e.operator || 'web') + '</td>' +
          '<td style="font-size:12px;word-break:break-all">' + esc(e.detail || '-') + '</td></tr>';
      });
      html += '</tbody></table>';
    }
    showModal('策略变更历史', html);
  });
}

// policy 过滤状态(0.1.1-11 功能优化): 搜索 + 只看已修改
let policyFilterState = { search: '', onlyChanged: false };
let _policyFilterTimer = null;

function onPolicyFilterChange() {
  clearTimeout(_policyFilterTimer);
  _policyFilterTimer = setTimeout(() => {
    policyFilterState.search = (document.getElementById('policySearch').value || '').toLowerCase();
    policyFilterState.onlyChanged = document.getElementById('policyOnlyChanged').checked;
    if (policyData) renderPolicy(policyData);
  }, 250);
}

function renderPolicy(d) {
  const changed = new Set(d.changed || []);
  // 分区元数据: 显示名 + 每项的中文说明与输入类型
  const sections = {
    password: { title: '口令策略', icon: '🔑', fields: {
      min_length: ['口令最小长度', 'number'], max_days: ['口令最长使用期限(天)', 'number'],
      min_days: ['口令最短使用期限(天)', 'number'], warn_age: ['到期前提醒(天)', 'number'],
      history: ['禁用最近N次旧口令', 'number'], min_class: ['复杂度类别数', 'number'],
    }},
    login_lock: { title: '登录失败锁定', icon: '🔒', fields: {
      deny: ['连续失败N次锁定', 'number'], unlock_time: ['锁定时长(秒)', 'number'],
      even_deny_root: ['root同样受锁定', 'bool'],
    }},
    session: { title: '会话与超时', icon: '⏱️', fields: {
      tmout: ['会话空闲超时(秒)', 'number'], login_grace_time: ['SSH登录宽限(秒)', 'number'],
      max_auth_tries: ['SSH认证尝试次数', 'number'], umask: ['默认权限掩码', 'text'],
    }},
    audit: { title: '审计策略', icon: '📋', fields: {
      log_keep_months: ['审计日志保留(月)', 'number'], max_log_file: ['单日志大小(MB)', 'number'],
      num_logs: ['日志保留份数', 'number'],
    }},
    backup: { title: '备份策略', icon: '💾', fields: {
      keep_days: ['配置备份保留(天)', 'number'], schedule_hour: ['每日备份小时', 'number'],
    }},
    grub: { title: 'GRUB引导', icon: '🥾', fields: {
      password: ['GRUB口令(留空用随机)', 'password'],
    }},
  };
  let html = '';
  let totalShown = 0, totalKeys = 0;
  for (const sec in sections) {
    const meta = sections[sec];
    const values = d.policy[sec] || {};
    const defs = d.defaults[sec] || {};
    const bindings = d.bindings || {};  // 策略键→加固项绑定(0.1.1-11, 后端返回)
    // 过滤逻辑(0.1.1-11 功能优化): 搜索匹配 key/label/加固项名, 只看已修改
    const visibleFields = [];
    for (const key in meta.fields) {
      totalKeys++;
      const fullKey = sec + '.' + key;
      const [label] = meta.fields[key];
      const b = bindings[fullKey];
      const isChanged = changed.has(fullKey);
      if (policyFilterState.onlyChanged && !isChanged) continue;
      if (policyFilterState.search) {
        const haystack = (fullKey + ' ' + label + ' ' + (b ? b.name + ' ' + b.desc : '')).toLowerCase();
        if (haystack.indexOf(policyFilterState.search) < 0) continue;
      }
      visibleFields.push(key);
      totalShown++;
    }
    // 全部字段被过滤掉的分区不显示(避免空表)
    if (visibleFields.length === 0) continue;
    html += '<div class="policy-section"><h3>' + esc(meta.icon) + ' ' + esc(meta.title) + '</h3><table>' +
      '<thead><tr><th>监测项</th><th>策略键</th><th>加固项</th><th>当前值</th><th>默认值</th><th>操作</th></tr></thead><tbody>';
    for (const key of visibleFields) {
      const [label, type] = meta.fields[key];
      const fullKey = sec + '.' + key;
      const cur = values[key] !== undefined ? values[key] : '';
      const def = defs[key] !== undefined ? defs[key] : '';
      const isChanged = changed.has(fullKey);
      const curDisplay = (cur === null || cur === '') ? '<i style="color:#95a5a6">(空)</i>' : String(cur);
      const defDisplay = (def === null || def === '') ? '<i style="color:#95a5a6">(空)</i>' : String(def);
      // 加固项归属徽章(0.1.1-11): 显示"#ID 类名", 附范围/单位提示(title)
      const b = bindings[fullKey];
      let itemCell = '<span style="color:#95a5a6;font-size:12px">-</span>';
      if (b && b.id > 0) {
        const rangeHint = (b.min !== null && b.max !== null) ? '范围 ' + b.min + '~' + b.max + (b.unit ? ' ' + b.unit : '') : (b.unit || '');
        // 点击徽章跳转到加固项详情(0.1.1-11 功能优化): policy 键 → 加固项反查
        itemCell = '<span class="badge" onclick="viewItemPlan(' + b.id + ')" style="background:#3498db;color:#fff;padding:2px 6px;border-radius:3px;font-size:11px;cursor:pointer" title="' +
          esc(b.desc || '') + (rangeHint ? ' | ' + esc(rangeHint) : '') + ' | 点击查看加固项详情">#' + b.id + ' ' + esc(b.name || '') + '</span>';
      } else if (b) {
        itemCell = '<span style="color:#7f8c8d;font-size:11px" title="' + esc(b.desc || '') + '">' + esc(b.name || '-') + '</span>';
      }
      html += '<tr class="' + (isChanged ? 'policy-changed' : '') + '">' +
        '<td>' + label + '</td><td><code>' + fullKey + '</code></td>' +
        '<td>' + itemCell + '</td>' +
        '<td><span id="pv-' + fullKey.split('.').join('_') + '">' + curDisplay + '</span>' +
        (isChanged ? ' <span class="badge medium">改</span>' : '') + '</td>' +
        '<td style="color:#7f8c8d">' + defDisplay + '</td>' +
        '<td><button class="btn btn-primary btn-sm" onclick="editPolicyValue(\'' + fullKey + '\',\'' + type + '\')">编辑</button></td></tr>';
    }
    html += '</tbody></table></div>';
  }
  if (html === '') {
    html = '<div class="hint" style="color:#95a5a6;padding:2em;text-align:center">(无匹配策略项, 试试调整搜索或取消"只看已修改")</div>';
  }
  document.getElementById('policyTable').innerHTML = html;
  // 过滤计数显示(0.1.1-11 功能优化)
  const countEl = document.getElementById('policyCount');
  if (countEl) {
    if (policyFilterState.search || policyFilterState.onlyChanged) {
      countEl.textContent = '显示 ' + totalShown + '/' + totalKeys + ' 项';
    } else {
      countEl.textContent = '共 ' + totalKeys + ' 项';
    }
  }
}

function editPolicyValue(fullKey, type) {
  const spanId = 'pv-' + fullKey.split('.').join('_');
  const span = document.getElementById(spanId);
  if (!span) return;
  const cur = span.textContent.replace(/ *改$/, '').trim();
  const curVal = (cur === '(空)') ? '' : cur;
  let inputHtml;
  if (type === 'bool') {
    inputHtml = '<select id="pi-input"><option value="true"' + (curVal === 'true' ? ' selected' : '') + '>true</option>' +
      '<option value="false"' + (curVal === 'false' ? ' selected' : '') + '>false</option></select>';
  } else {
    const itype = (type === 'number') ? 'number' : (type === 'password' ? 'password' : 'text');
    inputHtml = '<input id="pi-input" type="' + itype + '" value="' + curVal.replace(/"/g, '&quot;') + '" style="width:100px">';
  }
  span.innerHTML = inputHtml +
    ' <button class="btn btn-success btn-sm" onclick="savePolicyValue(\'' + fullKey + '\',\'' + type + '\')">✓</button>' +
    ' <button class="btn btn-sm" onclick="loadPolicy()">✕</button>';
}

function savePolicyValue(fullKey, type) {
  const input = document.getElementById('pi-input');
  if (!input) return;
  let value = input.value;
  if (type === 'number') value = parseFloat(value) || 0;
  else if (type === 'bool') value = (value === 'true');
  api('/api/policy', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({key: fullKey, value: value})}).then(d => {
    if (d.error) { showToast(d.error, 'error'); return; }
    showToast('已保存 ' + fullKey + ' = ' + value + ' (即时生效)', 'success');
    loadPolicy();
  });
}

function resetPolicy() {
  // 重置确认增强(0.1.1-11 功能优化): 显示将重置的已修改键清单, 二次确认防误重置
  const changed = (policyData && policyData.changed) || [];
  if (changed.length === 0) {
    showToast('当前无已修改的策略(全部已是默认值), 无需重置', 'info');
    return;
  }
  // 弹窗列出将重置的键(最多显示 10 个, 超出+N)
  let listHtml = '<h3 style="color:#c0392b">⚠️ 确认重置全部策略为默认值?</h3>' +
    '<p style="font-size:13px;color:#555">以下 <b>' + changed.length + '</b> 个已修改的策略键将恢复默认:</p>' +
    '<ul style="max-height:240px;overflow:auto;font-size:12px;background:#f8f9fa;padding:10px 14px;border-radius:4px">';
  changed.slice(0, 10).forEach(k => {
    listHtml += '<li><code>' + esc(k) + '</code></li>';
  });
  if (changed.length > 10) listHtml += '<li style="color:#7f8c8d">... 还有 ' + (changed.length - 10) + ' 个</li>';
  listHtml += '</ul>' +
    '<p style="font-size:12px;color:#c0392b">此操作不可撤销(建议先导出配置包备份)。</p>' +
    '<div style="display:flex;gap:10px;justify-content:flex-end;margin-top:10px">' +
    '<button class="btn" onclick="hideModal()">取消</button>' +
    '<button class="btn btn-danger" onclick="confirmResetPolicy()">确认重置(' + changed.length + ' 键)</button></div>';
  showModal('重置策略确认', listHtml);
}

function confirmResetPolicy() {
  hideModal();
  api('/api/policy/reset', {method: 'POST'}).then(d => {
    showToast(d.message || d.error, d.error ? 'error' : 'success');
    loadPolicy();
  });
}

// Tab 切换
document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    tab.classList.add('active');
    document.getElementById('tab-' + tab.dataset.tab).classList.add('active');
    if (tab.dataset.tab === 'timeline') loadTimeline();
    if (tab.dataset.tab === 'snapshots') loadSnapshots();
    if (tab.dataset.tab === 'schedule') loadSchedule();
    if (tab.dataset.tab === 'logs') loadLogs();
    if (tab.dataset.tab === 'sandbox') loadSandboxes();
    if (tab.dataset.tab === 'groups') loadGroups();
    if (tab.dataset.tab === 'policy') loadPolicy();
    if (tab.dataset.tab === 'sysadmin') {
      loadSysInfo();
      loadSysServices();
      loadSysNetwork();
      loadSysPackages();
      loadSysLogs();
      loadSysNetConfig();
      loadTopProcesses();
      loadSysProcesses();
      loadCronJobs();
      loadFirewall();
      loadSelinux();
      loadSysUpdates();
      loadCertificates();
      loadIntegrity();
      loadDiskIO();
      loadSysctl();
      loadAuditdConfig();  // 0.1.1-11 功能扩充 B: auditd 审计策略
      loadAuditLogStats();  // 0.1.1-11 功能扩充 D: 审计日志统计图表
      loadPerfHistory();
      loadAuditLogs();
      loadAlertConfig();
    }
    if (tab.dataset.tab === 'users') loadUsers();
  });
});

// ============ 浏览器授权码消费(0.1.1-12 功能拓展) ============
// 页面加载时检测 URL 的 ?auth=<code>(CLI --authorize 生成的授权链接),
// 调 /api/auth/authorize 换长期 token 并存 localStorage, 然后清掉 URL 参数
// (防分享链接泄露授权码; 授权码一次性+5分钟过期, 即使泄露也只能用一次)。
// 返回 Promise(授权流程完成/无授权码), 初始化链等它完成再检查登录状态。
function _consumeAuthCode() {
  const params = new URLSearchParams(window.location.search);
  const code = params.get('auth');
  if (!code) return Promise.resolve(false);  // 无授权码, 走正常登录流程
  return fetch('/api/auth/authorize?code=' + encodeURIComponent(code), {
    credentials: 'same-origin'
  }).then(r => r.json()).then(d => {
    // 无论成败都清掉 URL 的 auth 参数(防泄露 + 防刷新重复消费)
    const cleanUrl = window.location.pathname + window.location.hash;
    window.history.replaceState({}, document.title, cleanUrl);
    if (d.success && d.token) {
      _setLongToken(d.token, d.username);
      showToast('✓ ' + (d.message || '授权成功'), 'success');
      return true;
    }
    showToast(d.error || '授权码无效/已过期', 'error');
    return false;
  }).catch(() => {
    const cleanUrl = window.location.pathname + window.location.hash;
    window.history.replaceState({}, document.title, cleanUrl);
    return false;
  });
}

// 初始化 + 自动刷新: 先消费授权码(如有), 再检查登录状态(未登录显示登录覆盖层)
_consumeAuthCode().then(() => {
  checkLoginStatus();
  loadStatus();
  loadItems();
  setInterval(() => { loadStatus(); }, 30000);
});
</script>
</body>
</html>
"""


@route("GET", "/")
def ui_index(request):
    """监控面板首页。"""
    return Response(200, _HTML, "text/html; charset=utf-8")


@route("GET", "/health")
def ui_health(request):
    """健康检查(监控/负载均衡探活)。"""
    return Response(200, '{"status": "ok"}', "application/json; charset=utf-8")
