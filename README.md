# exit-mcp：免费临时换区实验工具

[![M8ven Score](https://m8ven.ai/badge/mcp/erick-hj010-exit-mcp-jmyhms?v=5c1b3fc21df1cf8a60f63c0170a773fa)](https://m8ven.ai/mcp/erick-hj010-exit-mcp-jmyhms?s=readme)
![exit-mcp](promo/cover.png)

给智能体临时切换上网出口的小工具。节点来自 [VPNGate](https://www.vpngate.net/)
免费公共 VPN 池，本地内核用 [mihomo](https://github.com/MetaCubeX/mihomo)
（需 ≥ 1.19.34 才支持 openvpn 出站类型）。免费开源，不收钱。

**诚实定位**：节点是志愿者公共节点，速度和存活随缘。适合查地区权限、临时换
出口 IP、验证地区判定；不适合敏感流量和长期稳定代理。流量经志愿者节点，
不要传敏感信息。有 Shell 的智能体直接用 CLI 即可；MCP 形态主要给无 Shell 沙箱。

架构：`exit_tool.py` 核心 + CLI 为主体，`exit_mcp.py` 是调用同一核心的 MCP
薄适配层，`SKILL.md` 是写给智能体读的说明与坑清单。

## 应用场景

- **注册环境**：切到目标地区再注册，地区判定、免费档资格、手机号区号
  匹配与目标市场对齐。注意免费公共节点 IP 质量参差，部分节点可能被
  平台风控识别，注册成功率不作保证。
- **抓取环境**：地区限定内容、各国定价、不同国家的搜索结果与推荐流，
  按地区逐个抓取再横向对比。
- **地区功能验证**：只在某个国家开放的功能，切过去直接验开没开、
  界面与限制条件是什么。
- **限流自救**：出口 IP 被 403 或限流时切一个出口继续，任务不中断。
- **价格与政策核查**：同一商品各国定价、订阅价与税费差异一次抓全对比。
- **广告与落地页巡检**：各地区广告实际呈现与落地页状态，逐地区核查。
- **账号健康隔离**：不同任务走不同出口，互不污染、不连坐。
- **可用性监测**：服务在哪个国家不可用，切过去逐国实测确认范围。

凡是网站按你在哪儿决定给你看什么的场景，都能派上用场。边界不变：
免费公共节点，敏感流量不要走它。

## 安装

1. Python 3.9+，零第三方依赖。
2. 下载 mihomo 内核放到 `bin/mihomo` 并加执行权限：
   https://github.com/MetaCubeX/mihomo/releases
3. 验证：`python3 exit_tool.py list` 能列出国家即装好。

## CLI 用法（stdout 一行 JSON；退出码 0 成功 / 1 失败 / 2 参数错误）

```bash
python3 exit_tool.py list          # 可用国家及节点数
python3 exit_tool.py switch JP     # 切日本出口，实测出口国家一致才报成功
python3 exit_tool.py current       # 经代理查当前出口 IP/国家/城市
python3 exit_tool.py status        # 代理状态
python3 exit_tool.py stop          # 停代理（仅本会话租约；宿主接管加 --force）
```

`switch` 成功返回 `proxy: http://127.0.0.1:17890` 与
`socks5: socks5h://127.0.0.1:17890`（socks5h 表示域名也经代理解析，防 DNS 泄漏）。
把目标程序代理设为该地址即可，如 `HTTPS_PROXY=http://127.0.0.1:17890`。
本工具只起本地代理，不改系统代理；用完 `stop`。

安全设计：DNS 走 DoH + respect-rules 进隧道；回环/私有网段规则直连不进节点；
switch 必须经代理实测出口 IP 且国家与目标一致才报成功（`region_match: true`），
IP 接口全失败或国家不符一律报失败，不以连通性冒充换区成功；
节点 remote 只接受公网 IP 字面量，域名与私网/保留地址一律拒绝，
防投毒列表把拨号指向内网；停进程前校验命令行身份防误杀。

租约：出口归启动它的会话所有。MCP 每进程一个租约令牌，CLI 用
`cache/cli-session-token` 持久令牌（同一用户多次调用同一会话，默认体验不变），
也可用环境变量 `EXIT_TOOL_SESSION_TOKEN` 区分会话。跨会话 switch/stop
默认拒绝；宿主接管用 CLI `--force`（别名 `--takeover`），或 MCP 宿主配置
`EXIT_MCP_ALLOW_TAKEOVER=1`。MCP 工具参数不暴露接管开关，模型自填不算授权。

![拓扑](promo/topology.png)

![Codex 实测](promo/codex-test.png)

审核记录：[GEMINI-AUDIT.md](GEMINI-AUDIT.md)（bug 与必要性）、
[MENG-AUDIT.md](MENG-AUDIT.md)（机制漏洞），阻断项修复见下方实测记录。

## MCP 用法

工具：`list_regions` / `switch_exit` / `current_ip` / `stop_exit`。

```json
{ "mcpServers": { "exit": { "command": "python3", "args": ["/path/to/exit-tool/exit_mcp.py"] } } }
```

## 实测记录

2026-12-16 v1（改造前，日志 `test.log`）：基线出口美国圣何塞 `87.81.228.14`，
switch JP 后 `219.100.37.243` Japan。注：早期 README 误记基线为芝加哥
`87.81.233.58`，与日志不符，已按日志更正。

2026-12-16 v2（按外部审核改造后，日志 `test2.log`）：

- 基线直连美国（IPv6，Colorado）；`switch JP` 18 秒验证通过，
  出口 `219.100.37.233` Japan，`current` 一致
- DNS 解析出口检测（edns）：Japan - Google LLC，解析不泄漏本地
- 经代理访问 127.0.0.1 本地服务直连成功，内网不进节点
- 节点全死模拟：60 秒验证超时如实报失败（exit=1），进程清理无残留
- 伪造 pid 指向无关进程：拒绝发信号，未误杀；pid 文件损坏容错清理
- MCP 在 ASCII 编码环境、arguments:null、未知工具下均正常响应；
  MCP 退出后其启动的代理自动清理

2026-12-16 Codex 客户端实测（日志 `codex-test.log`，原始事件 `codex-test.jsonl`）：

- 客户端：Codex CLI 0.178.0（npx @openai/codex@latest）+ gpt-6.1-sol，
  exit-mcp 以 stdio 注册进 `config.toml` 的 `mcp_servers` 段
- 任务原话：「用 exit-mcp 工具依次完成：列出可用地区；切到日本出口；
  查当前出口 IP 和地区；停掉出口。只用 MCP 工具，不要用 shell。
  最后中文汇报每步结果和实测出口 IP、地区。」
- 调用序列（Codex 自选，参数无误）：`list_regions {}` →
  `switch_exit {"country":"JP"}` → `current_ip {}` → `stop_exit {}`
- 结果：地区 JP 46 / KR 36 / RU 5 / US 5 / TW 2 等；switch 验证通过，
  出口 `219.100.37.233` Japan；current 一致（Ushiku，SoftEther）；
  stop 成功，进程无残留。Codex 汇报准确读懂了返回。
- 踩坑（均为客户端环境问题，非本工具）：本机预装 Codex 0.164.0-alpha.9
  缺 `codex-code-mode-host` 二进制，工具编排 fail-closed，MCP 工具不可见；
  exec 非交互模式默认 MCP 调用需审批会被取消，须在 mcp_servers 段加
  `default_tools_approval_mode = "approve"`；`approval_policy="never"`
  反而会拒绝需审批的 MCP 调用。另 gpt-6-astra 上游两次流断开，换
  gpt-6.1-sol 后完成。全程约 95 秒（含模型推理）。

2026-12-16 v3（机制审核阻断 3 项修复后，日志 `test3.log`，脚本 `test3.py`）：

- remote 只收公网 IP：域名、localhost、私网、链路本地、共享地址、
  非标准 IP 写法共 11 类用例全部拒绝，公网 IP 正常放行
- 地区验证入成功条件：模拟 IP 接口全失败时 switch 如实报失败
  （不再 verified:true）；模拟实测国家不符同样失败；
  真 switch JP 成功，出口 `219.100.37.233` Japan，`region_match: true`
- 租约授权：跨会话（不同令牌）stop/switch 均被拒且原 JP 出口不受影响，
  本会话 stop 正常；MCP 会话持租约时 CLI stop 被拒，MCP 本会话 stop 正常
- 全部用例 PASS，stop 后进程与端口无残留

## 已知坑

见 `SKILL.md` 坑清单（redir-host、data-ciphers、socks5h 等，都是实测踩过的）。

## 许可证

MIT，见 `LICENSE`。
