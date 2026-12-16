# exit-tool：给智能体的临时换区出口

免费临时换区实验工具。节点来自 VPNGate 免费公共池，本地 mihomo 内核起代理。
适合：查某地区权限、临时换出口 IP、验证地区判定。不适合：敏感流量、长期稳定代理、绕过付费墙。
节点是志愿者公共节点，速度和存活随缘；流量经志愿者节点，不要传敏感信息。

## 何时用

- 用户要「切到某国出口」「换个日本/美国 IP」「查当前出口地区」时。
- 需要验证某服务对某地区的权限（如某功能只对美国区开放）时。
- 不需要时别开：用完必须 `stop`，别把代理留着。

## 安装（一次性）

1. Python 3.9+，零第三方依赖。
2. 下载 mihomo 内核（≥ 1.19.34，旧版不支持 openvpn 出站）放到本目录 `bin/mihomo` 并加执行权限：
   https://github.com/MetaCubeX/mihomo/releases
3. 验证：`python3 exit_tool.py list` 能列出国家即装好。

## 用法（CLI 为主体，stdout 一行 JSON，退出码 0 成功 / 1 失败 / 2 参数错误）

```bash
python3 exit_tool.py list          # 可用国家及节点数
python3 exit_tool.py switch JP     # 切日本出口，实测出口国家一致才报成功（最长约 60 秒）
python3 exit_tool.py current       # 经代理查当前出口 IP/国家/城市
python3 exit_tool.py status        # 代理是否在跑、pid、国家
python3 exit_tool.py stop          # 停代理
```

`switch` 成功返回含 `proxy: http://127.0.0.1:17890` 与 `socks5: socks5h://127.0.0.1:17890`
（注意 socks5h，h 表示域名也经代理解析，防 DNS 泄漏）。
之后把目标程序的代理设为该地址，例如 `HTTPS_PROXY=http://127.0.0.1:17890`。
本工具只起本地代理，不改系统代理、不管后续流量——设代理变量是调用方的事。

## MCP 形态（无 Shell 的智能体用）

`exit_mcp.py` 是薄适配层，工具 list_regions / switch_exit / current_ip / stop_exit，
与 CLI 同一核心。客户端配置：

```json
{ "mcpServers": { "exit": { "command": "python3", "args": ["/path/to/exit_tool_dir/exit_mcp.py"] } } }
```

有 Shell 的智能体优先用 CLI，MCP 主要给无 Shell 沙箱。

## 坑清单（都实测踩过，别重趟）

- mihomo DNS 必须 `enhanced-mode: redir-host`：默认 fake-ip 把域名解析成 198.18.x.x
  假地址，经 OpenVPN 隧道拨假地址必然超时。已在代码中处理，别改回去。
- OpenVPN `data-ciphers` 只能写节点自己的 cipher：写多了握手成功但数据黑洞。
- DNS 防泄漏靠 `respect-rules: true` + DoH nameserver + socks5h，三件套缺一泄漏。
- switch 报成功 = 已经经代理实测出口 IP 且国家与目标一致（region_match）；
  报失败就是节点全死、地区不符或 IP 接口全挂，换个国家或稍后重试，
  不要假装成功继续。
- 租约：出口归启动它的会话。跨会话 switch/stop 会被拒（报租约错误），
  这是防互踩，不是故障；不要自作主张加 --force 接管，那是宿主的决定。
  自己 switch 的出口自己 stop。
- VPNGate 官网偶尔超时：工具自动用旧缓存并在结果标 `stale: true`。
- 节点数少的国家（1–2 个）失败率高，优先选节点多的（JP/KR 通常最多）。
- 端口 17890 被占会报错，先 `stop` 或查占用进程，不要强杀不认识的进程。
- 代理无认证但只绑 127.0.0.1（allow-lan: false）；同机其他进程能用这个出口，
  共享机器上注意。
