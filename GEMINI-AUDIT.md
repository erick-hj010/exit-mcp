# 出口 MCP Gemini 审核 + 晚晴复核（2026-12-16）

审核方：Gemini 4 Hydrogen（agy / Antigravity CLI 1.5.30，xhigh），原文 GEMINI-RAW.md。
复核：晚晴逐条对代码定位 + 实测复现，标//。

## 一句话结论

Gemini 判：核心切换逻辑值得继续做，但当前形态不建议直接开源推广；先做健壮 CLI+SKILL.md，MCP 只作薄适配层。阻断项改完后值得作为轻量开源小工具发布，诚实定位「免费临时换区实验工具」。

## 严重问题（5 条，全部实锤）

1. **DNS 泄漏与地区解析失真**render_yaml 未启用 remote-dns-resolve，域名在本地直连 8.8.8.8 解析再进隧道：域名暴露给本地网络、GeoDNS 按本地 IP 解析与「切出口查地区」矛盾、受限网络直连 UDP/53 被污染则必败。返回 socks5:// 而非 socks5h:// 是第二重泄漏。
2. **虚假就绪**switch_exit 只轮询端口监听（mihomo 约 71ms 就开端口，隧道握手数秒），前 8 节点全死也返回成功。测试客户端自己都要 sleep+轮询 90 秒。
3. **进程/PID 生命周期**start_new_session + 退出不清理 = 孤儿进程占端口；read_pid 不校验 cmdline，pid 文件被改或 PID 复用会 SIGTERM→SIGKILL 误杀任意进程；alive 不捕获 PermissionError；pid 文件损坏则工具永久瘫痪。
4. **非 UTF-8 环境崩溃**PYTHONIOENCODING=ascii 下 tools/list 直接 UnicodeEncodeError 退出；stdin 非 UTF-8 字节同样终止服务端。
5. **无内网绕过规则**rules 只有 MATCH,EXIT，智能体设全局代理后访问 localhost/内网会把请求转发给志愿者节点。

## 中危（要点，均实锤）

- 不可信上游：无命令注入、无 YAML 注入（Gemini 实测确认，这两项是干净的）；但一个节点 ca 块混控制字符毒化整个配置、Score 非整数整国崩溃、remote 可指向内网做 SSRF 探测、current_ip 明文 HTTP 可被出口节点伪造、无下载体积上限。
- 端口竞态 TOCTOU、多实例无锁互踩、非原子切换（先杀旧代理再起新的，失败全没）。
- cache 目录权限 drwxrws---（实测属实），同组可替换 pid/yaml；代理无认证，同机任意进程可白嫖出口；日志无轮转。
- DIRECT 硬禁用系统代理，受限网络拉不到节点列表；ip-api.com 单点限流。

## 协议合规（要点）

initialize 原样回显任意 protocolVersion（含整数）、无 id 畸形请求被静默吞、非法 id 原样回显、arguments:null 报错（已复现）、未知工具应返 -32602、单线程阻塞 ping 心跳、无 Tool Annotations。真实客户端影响：非 UTF-8 直接断连，阻塞 ping 被误杀重连，虚假就绪引发后续命令雪崩。

## 必要性（正面回答主人质疑）

Gemini 诚实结论：目标智能体若有完整 Shell，当前 MCP 不可替代性很弱。
- 真价值：把高踩坑隐性知识（redir-host、data-ciphers 钉死、证书抽取、PID 生命周期）固封成低 Token 确定性接口；无 Shell 沙箱客户端的唯一通道；权限审批粒度清晰。
- 自嗨：仍需手工下载 mihomo、配 mcpServers；切换后 MCP 管不了后续流量，智能体还得自己设 HTTP_PROXY——「脱离命令操作」闭环不成立；VPNGate 节点掉线/风控被低估；四分之一代码在手写协议层，分散了测活与防泄漏投入。
- 路线对比：技能+CLI 维护低、前置低、受众是绝大多数 Coding Agent；MCP Token 极低、适合无 Shell 宿主。建议 CLI+SKILL.md 为主体，MCP 薄适配。

## 发布前阻断项（7 条）

1. remote-dns-resolve + socks5h，消 DNS 泄漏
2. rules 加回环/私有网段直连或拦截
3. switch_exit 真连通校验，全节点不可用报错回滚
4. PID 生命周期：退出清理、cmdline 校验、损坏容错、PermissionError
5. stdin/stdout 强制 UTF-8
6. 上游数据校验：remote 私网拒绝、Score 容错、PEM 校验、体积上限
7. LICENSE +.gitignore；修正 README 基线记录与 test.log 不符（README 写芝加哥 87.81.233.58，test.log 实为圣何塞 87.81.228.14）

建议/可选清单见 GEMINI-RAW.md 第④节。
