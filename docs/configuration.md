# 配置参考

安装会在 `/etc/bandwidthctl/config.toml` 放置[示例](../config/config.toml)。使用扁平 TOML 子集，每行一个键、十进制整数、双引号字符串或单行数组。支持 `#` 注释。未知键、重复键及越界值会被拒绝。配置、可信程序和身份登记文件应由 root 持有，其他账户不可写。

| 键 | 含义 |
|---|---|
| `interface` | 实际收发目标流量的单个接口。查看 `ip route get` 和 `ip -6 route get` 的结果 |
| `download_mbps`、`upload_mbps` | 各方向总量，整数 Mbit/s，分别大于登录保障且不超过 1000。给上游及协议开销留余量，尤其是下行 |
| `login_mbps` | 在每个方向内给未确认 SSH 的合计保障和上限，默认 2 |
| `ssh_ports` | 本机实际监听的 SSH 端口列表，核对 `ss -lntp`。若有端口转换，按主机看到的端口填写 |
| `ssh_executables` | 对应 `/proc/PID/exe` 的可信服务端程序实际路径。新版 OpenSSH 需包含持有会话套接字的 sshd-session，至少一项存在 |
| `uid_min`、`uid_max` | 两端都包含，默认 1000 到 65533。root 自动加入 |
| `groups` | 空数组按 UID 管理。非空还要求主组或附加组命中其中一个。账户和组须支持 NSS 枚举 |
| `subuid_file` | 默认 `/etc/subuid`，缺失且未配置登记表时仅处理普通 UID。设为空字符串可关闭 |
| `registry_file` | 可选的 JSON 交叉校验表，默认关闭。启用后子 UID 范围清单必须一致 |
| `bypass` | 附加 IPv4/IPv6 CIDR 数组，最多 256 项。单地址用 /32 或 /128。禁止默认路由 |
| `slots` | 3 到 256，默认 64。含 root、unknown 两份，预先创建固定数量的类，按实际账户数安排容量 |
| `max_flows` | 8 到 32768，默认 8192。每条动态映射在两个方向各有一条规则 |
| `poll_seconds`、`audit_seconds` | 识别轮询 1–5 秒，默认 1。完整核对 5–120 秒，默认 15 |
| `unknown_percent`、`capacity_percent`、`alert_seconds` | 默认未知流量达到任一方向上限的 15%、规则或账户槽位使用达到 85%、待确认 SSH 持续非零，任一持续 30 秒告警 |
| `download_target_ms`、`download_interval_ms` | 默认 150 和 500，队列上限 2048 包。过小可能造成下行重传和登录困难 |
| `upload_target_ms`、`upload_interval_ms` | 默认 20 和 150，队列上限 1024 包，登录类也用这些参数。两个方向都要求 1 ≤ target < interval ≤ 5000 |

## 旁路与身份示例

```toml
groups = ["developers"]
ssh_ports = [22, 2222]
bypass = ["10.20.0.0/16", "2001:db8:20::/48"]
```

内置旁路包含 RFC 1918 私网、共享地址空间、回环、链路本地、文档地址、基准测试、组播和部分保留范围。IPv6 只整形 `2000::/3`，排除文档地址。完整清单见 `src/bandwidthctl/config.py` 的 `RESERVED`。运营商或云内网有时使用其他前缀，按可信路由补充，避免放过需要管理的网段。域名可能变化，策略只匹配地址。

可选登记表使用如下格式，子范围的两个数字为起始 UID 和数量。

```json
{"accounts":{"alice":{"uid":1001,"subuid":[[200000,65536]]}}}
```

支持本地账户和可枚举的目录服务。身份查找阻塞时会影响更新延迟，先用 `doctor` 和真实登录做验证。变更策略需先停用，修改后重新试用。新增或移除已配置组中的账户会在运行中自动反映。
