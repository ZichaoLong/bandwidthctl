# 维护 bandwidthctl

先读 [设计](docs/design.md) 的偏好和验收规则、[配置](docs/configuration.md)、[运维](docs/operations.md) 和[工程说明](docs/engineering.md)。main 是唯一开发线，部署按发行标签与 SHA256SUMS。给现场升级时同时核对磁盘文件、运行进程版本和未到期的临时上限。

## 长期取舍

- 先保障能重新登录，再按账户分享剩余公网。以流数作为公平依据会奖励多连接。没有竞争时允许借用。不得把保障叠加到总上限以外。
- 分清内网旁路、上行与下行、SSH 交互和已归属传输。按 NSS 和从属 UID 识别用户，端口只能提供线索。统一层级中套接字创建组可以先于连接消失。1.0.2 只容忍已验证的两类组解析诊断，仍用 UID、inode 及 SSH 文件描述符核实身份。未知保留默认分类。
- 数据流走内核。守护程序更新分类和维护公平性。退出或移除前核对接口身份和规则归属，保护已有队列。远程试用保留第二个登录和定时撤回。站点的旧部署恢复由站点负责。

## 改动时

`src/bandwidthctl/` 中按 config、identity、queues、link、service、cli 分工。更新承诺同时修改设计、受影响的帮助、变更记录和测试。先跑 `python3 -IBm unittest discover -s tests` 和两次 `python3 -IB packaging/build.py` 比对归档。涉及内核行为时在隔离网络运行 tests/netns.py，压力对照按工程说明。CI 的合成 SSH 不覆盖实际登录。

只发布干净提交。归档和 SHA256SUMS 由同一标签生成，下载后复核。卸载保留配置，清除要单独选择。站点参数、例外账户和凭据留给部署方。
