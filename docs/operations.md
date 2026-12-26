# 部署与恢复

## 安装前

在有独立管理路径的维护窗口操作，保留第二个 SSH 会话。确认主机支持 systemd、Python 3.9 或更新版本、iproute2 的 `ip`、`tc`、`ss`，以及 IFB、HTB、fq_codel、clsact、flower、mirred、gact。内核缺模块时由管理员安装与内核匹配的模块包。程序使用 root 读取网络、进程和账户信息。应允许读取 `/proc` 和可信 SSH 程序。强制访问控制、容器和虚拟网络可能限制这些能力。

1. 核对接口实际路由、上游可用速度、存储地址和 SSH 路径。先测低负载与忙时的登录和短消息回显。两个方向可以设不同速率。
2. 查看 `tc qdisc show dev eth0` 和 `tc filter show dev eth0 ingress`、`egress`。接口名按现场替换。支持保留已有根队列和空 clsact。存在旧 ingress 或其他过滤规则时先评估冲突。避免与其他网络控制器共管。
3. 核验发布包来源。在两个发布附件所在目录执行 `sha256sum -c SHA256SUMS`，再解压。校验值与包从同一路径下载时只能发现传输或存储差异。
4. 阅读安装脚本。以 root 在解压目录执行 `./install.sh install`。该步骤不会启动服务。编辑配置后执行 `bandwidthctl doctor`，它会检查身份、容量、接口冲突和工具。实际模块能力需通过试用验证。

## 试用和启用

```bash
bandwidthctl trial --duration 5m
systemctl list-timers bandwidthctl-rollback.timer
bandwidthctl check
bandwidthctl --watch
```

试用时间 60 秒到 30 分钟。系统先启动独立临时定时器，再启动服务。另开连接测试普通用户和管理员的 SSH。确认上行、下行、SSH 归属及内网存储访问。通过后执行 `bandwidthctl enable`，会重新检查状态、设置自启、解除回退。若未确认，定时器会停用该服务并清理其规则。手动提前退出用 `bandwidthctl disable`。试用期间不要手动改动接口或队列。

旧系统迁移时保留旧配置、可执行程序、服务单元和恢复命令。产品试用只负责退出新策略，旧策略恢复应由独立的站点回退任务负责。涉及网卡初始化顺序时，在 `/etc/systemd/system/bandwidthctl.service.d/` 使用站点 drop-in 表达依赖，再执行 `systemctl daemon-reload`。

## 管理动作

| 操作 | 命令与效果 |
|---|---|
| 查看 | `bandwidthctl` 或 `bandwidthctl --watch`，脚本用 `bandwidthctl status --json` |
| 临时限制 | `bandwidthctl limit alice --download 15 --upload 8 --duration 10m`。省略一侧即恢复该侧的共享 |
| 提前取消 | `bandwidthctl clear alice`。不需要重启程序 |
| 调整策略 | 记下尚未到期的上限。`bandwidthctl disable`，修改配置，再执行检查、试用、确认 |
| 升级 | 保留旧发布包与配置。停用后在新包执行 `./install.sh upgrade`。配置原样保留。重新试用。回退可用同样步骤重新安装原包并恢复匹配的配置 |
| 卸载 | `/opt/bandwidthctl/install.sh uninstall`。停服务、撤规则、删除受管文件，保留配置。完全卸载时在该命令末尾添加 `--purge`，仅额外删除产品配置文件 |
| 日志 | `journalctl -u bandwidthctl.service -n 50` 与 `systemctl show bandwidthctl.service -p NRestarts` |

正常停止、停用和主机重启会清空临时上限。异常重启会尽力恢复尚有效的上限。需要稳定保留策略时使用配置和试用流程。仅有打包或文档修订时，可在新发布包中使用 `./install.sh upgrade --packaging-only`。它会核对文件清单，要求运行代码、启动入口和服务单元一致，允许版本常量更新。服务和队列保持运行。`--version` 反映已安装版本，状态 JSON 的 `version` 在服务下次启动前仍为当前进程的版本。校验未通过时按完整升级处理。

命令补全随安装写入系统 Bash、Zsh 补全目录，新会话需要启用对应 shell 的补全机制。

## 文件与权限

- `/opt/bandwidthctl` 保存可执行程序、源码、手册、配置示例和卸载入口。`/usr/local/bin/bandwidthctl` 指向该目录。
- `/etc/bandwidthctl/config.toml` 存放站点配置。`/etc/systemd/system/bandwidthctl.service` 定义服务。`/var/lib/bandwidthctl/installed.json` 记录安装文件摘要。手工变更受管文件会阻止覆盖或卸载，应先核对差异。
- `/run/bandwidthctl/status.json` 允许普通用户读，包含账户名、流数、速率、临时上限及告警。部署前评估账户间可见性。无对端、登录登记信息、进程命令或内容。`private/` 限 root，存放接口所有权、限额和核验信息。不要在服务运行时清空运行目录。

## 重启后检查

1. 执行 `systemctl is-enabled bandwidthctl`、`systemctl is-active bandwidthctl` 和 `bandwidthctl check`。确认限速、登录保障、队列及动态规则核验通过，日志无持续恢复或重启。
2. 从实际客户端另建普通用户及管理 SSH，检查 SSH 计数、登录和命令回显。分别验证私网存储与受管公网，检查 NIC 与队列统计是否符合预期。
3. 业务许可时再做两账户混合连接、临时上限和恢复测试。避免拿生产公网做极限压测。

## 排障顺序

- `inactive` 先查服务。`stale` 表示快照超过 10 秒或三个轮询周期中的较大值。`degraded` 或 `check` 非零时看最近日志和 `doctor`。处于活跃状态也可能有持续流量预警。
- `unresolved-ssh` 持续出现时核实 SSH 监听端口、可执行程序真实路径、FD 访问、用户域和 loginuid。升级 SSH 后旧进程可能仍持有原可执行文件。未确认连接会共享有限的登录带宽。
- `unknown-traffic` 先看本地服务、转发、短连接及 NAT，核对用户组与 UID 范围。`identity_errors` 检查 subuid 重叠与可选登记表。`overflow`、`roster_overflow` 分别检查动态规则或账户容量。扩大容量前测 CPU、内存及核验耗时。
- `kernel-state` 先核对接口索引、命名空间、IFB 别名、根队列和过滤器。可识别的缺失规则会尝试恢复。遇到所有权冲突时保留证据和管理通道，核清其他服务状态后再决定撤销，避免整体删除网卡队列。
- SSH 变慢先区分单一加密连接内的传输、真实公网拥塞、身份无法确认和重传。给上游留出余量。修改下行队列时同时检查 NIC 流量、有效速率与登录。只看成形后的总量容易漏掉上游丢包。

## 安装中断

执行前保存原包和独立配置。安装器在文件变更前记录 /var/lib/bandwidthctl/pending.json。中断后先查看原动作、前后文件清单、服务和接口状态，用同一份经校验的完整解压包，在原参数末尾增加 --resume。不得从已经部分删除的目录执行恢复。未完成时禁止启动新安装。发现不同版本、选项或手改文件时保留现场。卸载恢复前保持策略停用，不能把卸载恢复当成新的清除配置授权。完成后复核 installed.json、运行版本和队列。需要退回旧版时先处理未完成事务，再按升级退路操作。
