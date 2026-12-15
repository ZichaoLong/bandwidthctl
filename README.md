# bandwidthctl

在多人共用的 Linux 服务器上，按账户分享公网带宽。一个人打开很多下载连接，仍与只开一条连接的同事各占一份。空闲时可以借用剩余带宽。SSH 登录有单独的小队列，已识别的 SSH、SCP 和直连传输合并计入同一账户。

## 日常使用

```bash
bandwidthctl
bandwidthctl --watch
bandwidthctl status --json
bandwidthctl help limit
```

`DOWN` 和 `UP` 是公网队列交付速率，单位为 Mbit/s。`NIC` 是接口总量，包含旁路流量。`SSH` 为已识别连接数，`LIMIT D/U` 为临时下行和上行上限，`LEFT` 为剩余时间。`[login]` 汇总待确认的 SSH，`[unknown]` 汇总其余未归属流量。普通账户只能查看本机的汇总快照。

管理员可以临时限制一个账户，或提前恢复自动共享。

```bash
bandwidthctl limit alice --download 20 --duration 10m
bandwidthctl limit alice --download 20 --upload 8 --duration 1h
bandwidthctl clear alice
bandwidthctl check
```

## 首次部署

需要 Linux、systemd、Python 3.9+、iproute2 和内核流量控制模块。仅管理一个接口。建议保留独立管理通道，先阅读[部署与回退](docs/operations.md)。解压校验通过的发布包后，以 root 在包目录中执行。

```bash
./install.sh install
# 编辑 /etc/bandwidthctl/config.toml，特别核对接口、两个方向的上限、SSH 和内网。
bandwidthctl doctor
bandwidthctl trial --duration 5m
# 另开 SSH 登录，检查业务和内网。
bandwidthctl check
bandwidthctl enable
```

试用未确认会自动撤销。`bandwidthctl disable` 停用策略并撤销受管规则。安装和停用均不会改动 SSH、路由、防火墙或网卡根队列。

- [产品取舍与可核对规则](docs/design.md)
- [配置参考与示例](docs/configuration.md)
- [安装、升级、卸载、排查和重启验收](docs/operations.md)
- [架构、隔离测试与发布](docs/engineering.md)
- [版本记录](CHANGELOG.md)

公网入口的上游拥塞仍会影响下行速度和登录延迟。调度提供共享和故障降级能力，不能替代边界路由器限速或严格的安全隔离。
