# Proxy Traffic Lens

[English](./README.en.md)

一个面向 **sing-box** 和 **Mihomo (Clash Meta)** 的超轻量本地流量统计与分析看板。零 Docker、无重型前端依赖，后台常驻内存仅约 **15–25 MB**，按天持久化记录每条规则、策略组、出站节点、直连与漏网之鱼的流量消耗。

## 核心特性

- **极低占用**：纯 Python + SQLite WAL + 单文件离线 HTML/SVG，无常驻浏览器或容器开销。
- **通用双核兼容**：原生支持 **sing-box**（含 `rule_set=[...]` 多规则集）与 **Mihomo / Clash Meta** 的 Clash API（`/connections`）。
- **双轨配置**：
  - 自动探测常见本地端口（`20123` / `9090` / `9097`）
  - 只读引用外部配置文件（`sing-box` JSON 或 `Mihomo` YAML，绝不修改原配置）
  - 网页端「设置抽屉」手动填写 Controller 与 Secret，支持在线测试连接
- **艺术画廊液态玻璃 UI**：
  - 暖象牙珠光画布配柔和的翡翠/钴蓝/琥珀光晕与高透毛玻璃折射层（默认浅色画廊 + 一键切换深空画廊主题）
  - **优雅衬线展示大数字**混排无衬线 `tabular-nums` 数据界面，中 / 英双语切换
  - 3 列固定悬浮顶栏：**`单日 / 7天 / 30天 / 本月` 时间胶囊永久锁死正中央、切换绝不跳动**，右侧常驻日期胶囊支持弹出带数据圆点的毛玻璃月历
  - **首屏大留白 × 交互流向棱镜舞台**：底层搭载**粒子拟合 `01`/代码数据流**（鼠标滑过物理斥力散开、离开后弹性回弹归位）；前景为无框超大号衬线总流量数字 + 光谱分流条 + 半屏 **3 列流向桑基拓扑**（悬停聚光路径、其余黯淡，点击规则侧滑下钻）
  - **全站统一悬停聚光** & **网页内开机自启 / 静默后台开关**：在设置面板即可管理 Windows 启动项快捷方式（默认 `pythonw.exe` 无黑框运行）
  - **底部悬浮毛玻璃 Dock**：一键在 `流向棱镜` / `规则明细` / `趋势与环` / `域名优化` 四个纯净视图间流畅切换
- **规则优化与排查**：
  - 点击任意规则行即可侧滑下钻查看该规则下的 Top 域名、进程与原始匹配规则
  - 域名/进程视图内置一键复制：`域名` / `sing-box` 规则片段 / `Mihomo` 规则片段
  - 支持 **CSV / JSON** 一键导出
- **终端快查**：内置 `report.py`，无需打开浏览器即可查看每日汇总、规则排行或漏网之鱼 Top 域名。

## 快速开始

### 1. 安装依赖

```powershell
pip install -r requirements.txt
```

> 提示：若未安装 `websocket-client`，采集器会自动退化为每秒 1 次的 HTTP 轮询。

### 2. 启动后台采集与看板（Windows）

双击 `open-dashboard.cmd`，或执行：

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start-background.ps1
```

然后打开浏览器访问：`http://127.0.0.1:20129`

首次使用可点击右上角 **设置** 图标，选择你的 `sing-box` JSON 或 `Mihomo` YAML 配置文件路径（只读），或直接填写 `external_controller` 与 `secret`。

### 3. 常用命令

```powershell
# 停止后台服务
powershell -ExecutionPolicy Bypass -File scripts\stop-background.ps1

# 设置开机无窗口静默自启（无需管理员权限）
powershell -ExecutionPolicy Bypass -File scripts\install-autostart.ps1

# 取消开机自启
powershell -ExecutionPolicy Bypass -File scripts\uninstall-autostart.ps1

# 终端查看今日流量日报
python report.py

# 查看近 7 天每日汇总
python report.py --days 7

# 查看今日漏网之鱼 Top 20 域名与进程
python report.py --fallback

# 下钻查看包含某个关键词的规则
python report.py --rule Google
```

## 自定义规则中文别名（可选）

可将 `rule_aliases.example.json` 复制为 `rule_aliases.json`（已加入 `.gitignore`，不会入库），为你的规则配置友好显示名：

```json
[
  {
    "match": ["GeoSite-CN", "GeoIP-CN"],
    "label": "国内直连 · GeoSite/GeoIP CN"
  }
]
```

修改后实时生效，无需重启采集器。

## 统计口径与短连接说明

- 采集器订阅 WebSocket（默认每秒 1 帧）并按连接 `id` 计算流量增量。
- 首次建立连接时仅记录基线，**不会**把已存在连接的历史字节重复计入；检测到代理核心重启时自动重置基线。
- 生命周期不足 1 秒的极短请求可能在两次采样间关闭，看板使用核心自带的 `uploadTotal/downloadTotal` 与规则累计值对账，并在「总流量」卡片下标注 `短连接未归因差额`。

## 隐私与安全

- Web 服务**仅绑定 `127.0.0.1`**，并对 `POST` 配置接口校验 `Host` 与 `Origin`，防止跨站修改。
- 本地运行数据（`data/`）、个人配置（`config.local.json`）与个人别名（`rule_aliases.json`）均已写入 `.gitignore`。
- 接口 `/api/settings` 永不回显 `secret` 明文，日志文件也不会记录 `secret` 或带 `token=` 的地址。

## License

[MIT](./LICENSE)
