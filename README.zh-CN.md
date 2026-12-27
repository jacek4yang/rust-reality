# rust-reality

[![CI](https://github.com/jacek4yang/rust-reality/actions/workflows/ci.yml/badge.svg)](https://github.com/jacek4yang/rust-reality/actions/workflows/ci.yml)
[![Security](https://github.com/jacek4yang/rust-reality/actions/workflows/security.yml/badge.svg)](https://github.com/jacek4yang/rust-reality/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/jacek4yang/rust-reality?display_name=tag&sort=semver)](https://github.com/jacek4yang/rust-reality/releases)

[English](README.md) | 简体中文

`rust-reality` 是面向 Linux 的单二进制代理服务端。唯一的公网客户端入口是
**VLESS + REALITY + `xtls-rprx-vision`**。可选的独立 NXR 协议用于把线路机上
已认证的用户流量逐条转发到受防火墙保护的落地机，客户端会话密钥仍留在
线路机。使用 TCP Handoff 时，线路机完成客户端握手与认证后，将密封的 TLS
会话状态和密钥交给落地机，此后只转发客户端 TLS 密文。落地机可以解密流量，
必须可信。使用 Handoff XUDP 时，线路机保留客户端会话，通过独立的加密 UDP
通道将已授权的数据报发给落地机。

新贡献者请从 [CONTRIBUTING.md](CONTRIBUTING.md) 和
[中文文档索引](docs/zh-CN/index.md) 开始；它们会继续指向架构、仓库归属、
开发流程和测试指南。

```text
兼容 Xray 的客户端
  -> VLESS + REALITY + Vision
  -> rust-reality 线路机或单机节点
  -> direct | block | SOCKS5 | NXR | Handoff
  -> 可选的 NXR 或 Handoff 落地机
  -> 目标地址
```

## 核心亮点

- v2 的自有协议使用统一的 X25519 边界；哈希、AEAD、签名和 ML-KEM 保留成熟的
  委托实现。参见[实现清单](docs/zh-CN/development/crypto-providers.md)与
  [有限的落地配置兼容范围](docs/adr/0027-preserve-the-existing-v18-handoff-landing.md)。
- 公网 VLESS + REALITY + Vision 入站以未经修改的 stock Xray 客户端做端到端门禁；
  当前资格验证版本统一记录于[参考 fixture](tools/fixtures/stock-xray.json)。
- 多条 LINE 通过不同 IP 连接同一台 LANDING 时，通配监听的 LANDING 使用收到
  Handoff UDP OPEN 的本地 IP 回复对应的 LINE。
  首个请求比 OPEN 略早到达时，LANDING 也能处理该请求。
  若 LANDING 丢失会话状态，LINE 可以在保留 Xray 连接的同时向原地址重建
  加密 UDP 通道。公网 UDP 源端口可能变化。每个出站标签使用独立的 XUDP 关联。参见
  [Handoff 配置](docs/zh-CN/configuration/handoff.md)、
  [原生通道设计](docs/adr/0069-native-udp-channel-for-handoff-xudp.md)和
  [通道恢复机制](docs/adr/0075-handoff-udp-channel-recovery.md)。
- LINE 在相邻路由快照之间[复用未变化的 GeoIP 和 GeoSite 索引](docs/adr/0077-share-unchanged-geo-labels.md)，
  已有连接继续使用原来的规则。突发连接数回落后，glibc 构建还会
  [请求分配器将空闲堆页归还内核](docs/adr/0072-glibc-malloc-trim-after-connection-burst.md)。
- 统一客户端提供逐 LINE 的 Chrome 156.0.8078.74 与 Firefox 159.0
  ClientHello 指纹，并以原生 Windows 浏览器抓包验证。参见
  [客户端配置](docs/zh-CN/configuration/client.md)。
- 已认证 REALITY 建连会在精确、保守的 ClientHello class 准备好时使用已验证的
  prebuilt cover profile；否则依次使用 warm live-cover TCP 和普通 cold
  live-cover 路径。未认证、畸形、不支持及重放流量始终看到真实 cover。
- 统一客户端将 SOCKS5 UDP ASSOCIATE 作为 XUDP 承载于 Direct、NXR 与 Handoff。
  这不是原生 QUIC，也不是已测量的加速。
- TCP 和 XUDP 都由实际出网的节点[解析目标域名](docs/zh-CN/configuration/dns-and-network.md#路由与-dns)。
  Direct 由 LINE 解析，NXR 和 Handoff 由 LANDING 解析。IP 分流规则需要时，LINE 也会查询。
  **从 v2.5.0 之前的版本升级时，先升级 LANDING，再升级 LINE。** 旧版接收端可能
  丢弃以域名为目标的数据报。升级后请分别使用 IP 地址和域名测试 XUDP 回包。
- Handoff 默认使用 TCP。在两端配置[独立的 UDP 端口](docs/zh-CN/configuration/handoff.md#通过-quic-流承载-tcp-会话)
  后，也可以通过已认证的 QUIC 流承载 TCP 会话。LINE 为新会话选择传输方式。
  已经提交到 LANDING 的会话不能迁移到另一种传输方式。
- [TCP 预连接池](docs/adr/0083-renew-the-warm-tcp-reserve-before-expiry.md)
  会在空闲连接到期前提前补足最低储备。请求恰好遇到多条连接集中到期时，
  可以省去一次 TCP 建连往返。
- 方向级 Vision Direct：每个方向在认证完成的瞬间就切换到 raw 内核 relay
  （优先 `splice`），分裂脑从结构上不可能发生。
- 可选 Handoff 拓扑：线路机可以通过一条已认证的密封信道，把已接受会话的
  TLS 属主转移给防火墙限制的落地机，把逐字节 TLS CPU 卸给落地机（loopback
  实测：线路机下载 CPU/GiB −82%）。
- 自适应、单次使用的 warm TCP pool 为 Handoff、NXR 与 SOCKS5 预付固定对端
  建连成本。有效命中时，LINE→LANDING/上游 TCP 握手不再位于逐流关键路径；
  每种协议仍逐会话正常认证，miss 会立即冷连接。
- framed 记录打包、稳态每条记录零分配、每条数据路径零可避免的用户态拷贝。
- 默认使用 ring（源自 BoringSSL）的 AES-128-GCM 记录 AEAD；纯 Rust 的
  RustCrypto 回退构建只差一个参数，并持续测试。
- 已认证服务端 flight 保留伪装目标派生的 ServerHello，并跟随可选 CCS、实测的
  四位置/合并握手形状以及可选第五条 Finished 后形状；后者以不携带恢复状态的
  空 ApplicationData 假 NST 表示。检查前缀最多保留 66,642 字节，fallback
  仍逐字节精确。
- 一切皆有界：连接、握手、fallback、密码学工作、重放状态、缓冲区、DNS 结果、
  描述符和 splice 资源——压力下迟滞降级而不是崩溃。
- 支持具体和单标签通配的 REALITY server name、用户按名字选用的路由策略、UUID
  独占多 short ID 认证，以及兼容 Xray 的 GeoIP/GeoSite 资产（原子
  last-known-good 更新）。
- 每一个准入上限、缓冲区大小和池边界都在启动时从机器推导——不跑基准、不走网络、
  确定性——并由 `explain` 报出每个值的来源。此外还有按基数自适应的 UUID/路由/
  出站索引，以及 deadline 驱动的重放过期，不再无条件扫描存活表。
- 严格 JSON 配置与编译器风格的诊断、SIGHUP 原子热更新、不含秘密的有界日志，
  以及七个运维命令：`run`、`check`、`doctor`、`explain`、`format`、
  `check-cover`、`generate`。
- 稳定 Rust：主协议 crate 禁止 `unsafe`（Linux ABI 的 unsafe 隔离在
  `crates/rr-linux` 并有显式 SAFETY 不变量），生产数据路径不使用
  panic/unwrap，标签发布包可复现。

## 与 Xray-core 的性能对比

本次 Handoff 的测量结果见 [v2.6.0 下载与网页延迟对照](docs/zh-CN/performance.md#v260-发布证据)。

v2.6.0 保留下表的历史测量结果及其原始硬件信息。
当前密码学实现选择及证据边界见
[ADR 0028](docs/adr/0028-finalize-the-v2-crypto-provider-set.md)。

对比对象：Xray-core 26.7.28（提交 `5ca6f4b`，go1.26.0，二进制 SHA-256
`23d228d7…04c5268`）是历史互操作参考；当前客户端测量及其局限见
[性能参考](docs/zh-CN/performance.md)。v1.9.0 受保护的
Xray 对比数字沿用 v1.6.1 在发布主机（Intel i3-8100 4C/4T，Linux
6.12）上的测量基础：两侧服务器均
使用 warn 级日志（rust-reality 在 warn 级不做任何逐连接日志工作），两台
服务器前置同一个未修改的 Xray SOCKS5 客户端，使用相同的 TLS 1.3 REALITY
cover，loopback origin，传输逐字节校验，并采用平衡 ABBA 交错。这些是受控
同机结果，不是互联网速率保证。完整方法与各次运行的工件索引见
[docs/benchmarks.zh-CN.md](docs/zh-CN/benchmarks.md)；更早版本的头条表格
作为历史证据保留在该文档中。

建连（accept → 首次 Vision 转换；144 样本 ABBA）：

| 并发 | rust-reality conn/s | Xray conn/s | 比值 | p99 rust | p99 Xray |
|---:|---:|---:|---:|---:|---:|
| 1 | 268.5 | 251.4 | 1.07× | 4.5 ms | 17.7 ms |
| 8 | 767.5 | 716.9 | 1.07× | 18.8 ms | 30.8 ms |
| 32 | 853.2 | 784.5 | 1.09× | 59.3 ms | 73.3 ms |

批量吞吐，v1.9.0 对 Xray 的 p50 比值（32 MiB × 并发 32，两轮）：

| 路径 | 比值 |
|---|---:|
| 双向 | 1.28× |
| Direct 下载 | 1.61× |
| framed 下载 | 1.13× |
| Direct 上传 | 1.06× |
| framed 上传 | 1.10× |
| fallback（伪装中继） | 0.98× |

服务端 DNS（loopback 解析器；每阶段 8 轮 × 32 连接）：cold p50 29.2 ms 对
30.4 ms，warm p50 23.1 ms 对 25.0 ms（两侧上游查询均为 0）；64 个并发同名
查询的 burst 在 80.2 ms 对 100.2 ms 墙钟时间内完成。

按规则数的路由决策成本（最坏情况——命中最后一条规则；每个规模点平衡
ABBA）：

| 规则数 | rust-reality conn/s | Xray conn/s | 比值 | p50 rust | p50 Xray |
|---:|---:|---:|---:|---:|---:|
| 10 | 795 | 787 | 1.01× | 29.3 ms | 32.3 ms |
| 100 | 803 | 753 | 1.07× | 28.1 ms | 32.1 ms |
| 1,000 | 813 | 685 | 1.19× | 29.9 ms | 34.9 ms |
| 10,000 | 794 | 324 | 2.45× | 29.8 ms | 81.1 ms |

内存：在 10 分钟混合负载 soak 后，standalone 服务器的常驻内存为
8.3 MiB，而 Xray 在等价负载形态下为 39.5 MiB。

对比 v1.5.1：fallback relay 现在使用 512 KiB splice pipe——服务端 CPU/GiB
比值 0.953（bootstrap95 [0.925, 0.974]，六个 ABBA block 均低于 1.0），
splice 系统调用减半；Vision framed 上行把解码记录批量写入目的端（并发 32
吞吐 +5.5%，源站 write 系统调用减少 3.5×，稀疏流无新增时延）。正式发布
评估器 40 项受保护指标全部通过、无回归。

对比 Xray：同一 perf 归因 setup 基准中服务端每建连 CPU 为 571 µs 对
925 µs——rust-reality 完成一次 VLESS + REALITY + Vision 建连的服务端
CPU 约为 Xray 的 0.62×。

### rust-reality 更快的场景

- 并发 32 下的批量 Direct 下载（1.61×）与双向负载（1.28×）——
  Vision Direct splice 快路径。
- 建连尾时延：c1 的 p99 最多低 3.9×（4.5 ms 对 17.7 ms），并一直领先到
  c32。
- 大规模路由：从 10 条到 10,000 条规则决策成本保持平坦，而 Xray 随之退化
  （10,000 条规则时建连速率领先 2.45×）。
- 同名 DNS burst（墙钟 1.25×）与常驻内存（10 分钟 soak 下 RSS 约低 4.8×）。
- 建连 CPU 成本：每连接服务端 CPU 约为 Xray 的 0.62×（571 µs 对
  925 µs task-clock，perf 归因）。

### 性能持平的场景

- fallback（伪装）中继：批量为 0.98×（正式逐字节 ABBA 门禁为 1.00×）。
- framed 上传（1.10×）以及单流或小载荷单元（≈1.0×，loopback
  上受时延约束）。
- c1 建连速率（1.07×）与 cold/warm DNS 解析时延（p50 相差约 2 ms）。

### 运维差异

- Xray 携带 10,000 条显式域名规则启动在本机约需 50 秒（matcher 构建）；
  rust-reality 约 1 秒启动，因为其路由索引在配置加载时编译。
- 在 cold DNS 测量中，rust-reality 发出 A 与 AAAA 两类上游查询（256 个
  名字对应 512 次上游查询），而该 Xray 配置仅发 A 查询（256 次）——这是
  配置差异，不是效率结论；warm 阶段两侧上游查询均为 0。

### 测量局限

- 单一主机（4 核 i3-8100）、单一内核（Linux 6.12）、仅 loopback；4 核上
  的并发 32 单元测的是调度争用与代理成本的混合。数字描述的是实现成本，
  不是互联网吞吐。
- 并发 32 的矩阵轮次使用探索性样本量；只有并发 1 的矩阵是正式发布门禁。
- 小载荷 c1 单元受时延约束，部分在本机呈双峰分布。
- 在 32 MiB × c1 的 Direct 上传单元中 Xray 更快（正式矩阵 223 MiB/s 对
  197 MiB/s；两轮探索性矩阵也是同一顺序）。
- DNS 各阶段使用 loopback 上游（RTT 约 0 ms），因此 cold/warm 数字隔离的
  是解析器与缓存机制成本，不含网络时延。

## 架构

单个 Tokio 多线程运行时；每连接一个任务，认证后拆成两个独立的方向任务。
framed 阶段运行带 Vision padding 的外层 TLS 记录 I/O；在已认证的 Direct
边界，每个方向独立切换到 raw relay——两个方向都到达时合并 socket 做双向
`splice`，否则单向 `splice`，后端拒绝时回退到有界 buffered 用户态 relay。
到伪装目标的 fallback（ camouflage ）流量使用同一个统一的、计入 FD 预算的
relay。生命周期、热路径拓扑、描述符预算模型和可观测事件见
[docs/architecture.zh-CN.md](docs/zh-CN/architecture.md)，协议栈本身见
[docs/protocol.zh-CN.md](docs/zh-CN/protocol.md)。

## 支持范围

正式发布目标：采用现代内核的 Linux x86_64 和 Linux aarch64。Release 提供四个
压缩包：`linux-x86_64-generic`（基线 x86-64 GNU/glibc，适合常规发行版）、
`linux-x86_64-musl`（基线 x86-64、完全静态，适合 Alpine、其他 musl 系统和
极简容器）、`linux-x86_64-v3`（可选；要求 x86-64-v3 微架构级别，无运行时
回退，在验证主机上没有实测优势——记录 AEAD 在每个档位都于运行时调度到 AES
硬件），以及 `linux-aarch64-generic`（ARMv8.0 含 neon，在 ARM runner 上原生
构建并通过冒烟测试）。不确定 CPU 能力时选择基线包，再根据部署用户空间选择
GNU 或 musl。公网入站不支持纯 VLESS、仅 TLS 的 VLESS、WebSocket、原生 QUIC/MASQUE、
或非 Vision flow。UDP 仅作为 REALITY + Vision 内的 **XUDP** 承载
（SOCKS5 UDP ASSOCIATE / Mux `0x03`），不是裸 UDP 代理入站。NXR 不是公网协议，一次
认证请求完成后也不会加密后续载荷。公网协议带有使用未经修改的 Xray-core
26.10.31 客户端的端到端互操作门禁。部署者仍须根据自己的 VPS 审查威胁模型、
防火墙、REALITY 目标和资源限制。

## 快速开始

装好、生成编不出来的那几个值、写大约二十行 JSON、连上客户端。

```shell
sha256sum --check SHA256SUMS
tar -xzf rust-reality-v<version>-linux-x86_64-generic.tar.gz
sudo install -m 0755 rust-reality /usr/local/bin/rust-reality
```

挑一个伪装目标，**在服务器上**测它，因为答案取决于网络路径：

```shell
rust-reality check-cover --cover www.microsoft.com:443
```

生成那三个不该手写的值：

```shell
rust-reality generate x25519     # 私钥那半 -> 服务端，公钥那半 -> 客户端
rust-reality generate uuid
rust-reality generate short-id
```

写 `/etc/rust-reality/config.json`：

```json
{
  "role": "entry",
  "listeners": [
    {
      "port": 443
    }
  ],
  "reality": {
    "cover": "www.microsoft.com:443",
    "privateKey": "ERERERERERERERERERERERERERERERERERERERERERE"
  },
  "users": [
    {
      "id": "11111111-1111-4111-8111-111111111111",
      "shortIds": [
        "0123456789abcdef"
      ],
      "label": "alice"
    }
  ],
  "routing": {
    "default": "direct"
  }
}
```

六个字段，每一个都是一个决定。其余一切——线程数、连接上限、缓冲区大小、超时、
DNS 缓存、转发策略——都在启动时从这台机器推导，`explain` 会告诉你它决定了什么。

```shell
rust-reality check   -c /etc/rust-reality/config.json   # 离线；什么都不碰
rust-reality doctor  -c /etc/rust-reality/config.json   # 拨号伪装目标、解析 DNS
rust-reality explain -c /etc/rust-reality/config.json   # 没写的字段变成了什么
rust-reality run     -c /etc/rust-reality/config.json
```

用 UUID、short ID、`generate x25519` 给出的**公钥**、伪装主机名作为 SNI，以及
flow `xtls-rprx-vision`，把兼容 Xray 的客户端指过来。

没有任何命令会替你写配置。文件很短，里面每个字段都是一个决定，而自己写过的人
才调得动它。完整流程（包括线路机/落地机拓扑）见
[快速上手](docs/zh-CN/getting-started.md)。

## 配置

一个严格 JSON 文件。第一个字段决定其余部分的形状：

- **`role: "entry"`**——公网节点：跑在 REALITY 上的 VLESS（Vision flow）、
  用户、路由。
- **`role: "landing"`**——防火墙后的隐藏节点，只能被入口节点访问，它的 IP 才是
  目的地看到的那个。
- **`role: "client"`**——本机回环节点：SOCKS5（CONNECT + 经 XUDP 的 UDP ASSOCIATE）
  与/或 HTTP CONNECT 入站、通向入口的 REALITY LINE、可选的多 LINE sticky+hedge
  选择（ADR 0032）。不是公网监听。

未知字段、未知枚举值、重复键、悬空引用、复用的密钥材料，全都在监听端口绑定之前
被拒绝，并附上出问题的那一行，密钥打码。

`outbounds` 和 `routing.policies` 是按名字索引的对象，键**就是**身份，所以没有
`tag` 字段。`routing.rules` 和 `listeners` 是数组，因为首个命中优先的顺序和端点
的多重性都是真实存在的。`direct` 和 `block` 一直都在，也从不声明。

凡是有随机器而变的默认值的字段都是可选的，**不写它意味着"推导它"**，而不是"用一个
常数"。写了一个值就是把它钉住，哪怕它等于推导会得到的值——这正是 `explain` 能把每个
值报成 `operator-pinned`、`startup-derived` 或 `default` 的原因。

v1.9 之前的 release 写的配置不被接受，没有迁移路径，也没有兼容模式。

从[配置是怎么回事](docs/zh-CN/configuration/index.md)开始；
[参考手册](docs/zh-CN/configuration/reference.md)列出每个对象、字段、默认值和
热更新规则。

## 部署

`rust-reality run -c <config>` 留在前台，适合 systemd。SIGINT/SIGTERM 排空活跃
转发后停止；SIGHUP 校验并原子发布新的一代，已建立的连接继续使用接纳它们的那一代。
改动冷配置——`role`、`listeners`、`network`、`dns`，或 `runtime` 的任意字段——的
重载会被指名拒绝，正在跑的配置继续服务。

请安装并审查 [`deploy/rust-reality.service`](deploy/rust-reality.service) 提供的
systemd 加固基线；release 验证、服务账号、防火墙边界、升级与回滚见
[部署](docs/zh-CN/operations/deployment.md)。出问题时，
[排障](docs/zh-CN/operations/troubleshooting.md)是按症状组织的。

## 安全

开放监听端口前请阅读[威胁模型](docs/zh-CN/threat-model.md)；支持版本、私密
漏洞报告和密码学边界——包括 ring AEAD 提供者已披露的清零取舍和
`--no-default-features` RustCrypto 回退构建——见
[安全策略](docs/zh-CN/security.md)。应用程序无法阻止上游流量型 DDoS 填满 VPS 链路。
NXR 必须由防火墙限制，其认证后的字节是明文。不要在 issue 或日志中公开真实
私钥、UUID、NXR PSK、凭据、抓包、访问令牌或部署配置。

## 文档

| 指南 | English | 简体中文 |
| --- | --- | --- |
| 文档索引 | [English](docs/en/index.md) | [简体中文](docs/zh-CN/index.md) |
| 快速上手 | [English](docs/en/getting-started.md) | [简体中文](docs/zh-CN/getting-started.md) |
| 配置是怎么回事 | [English](docs/en/configuration/index.md) | [简体中文](docs/zh-CN/configuration/index.md) |
| 单机节点 | [English](docs/en/configuration/standalone.md) | [简体中文](docs/zh-CN/configuration/standalone.md) |
| 用户与凭据 | [English](docs/en/configuration/users-and-credentials.md) | [简体中文](docs/zh-CN/configuration/users-and-credentials.md) |
| 路由 | [English](docs/en/configuration/routing.md) | [简体中文](docs/zh-CN/configuration/routing.md) |
| 线路节点与落地节点 | [English](docs/en/configuration/line-landing.md) | [简体中文](docs/zh-CN/configuration/line-landing.md) |
| Handoff | [English](docs/en/configuration/handoff.md) | [简体中文](docs/zh-CN/configuration/handoff.md) |
| 配置参考手册 | [English](docs/en/configuration/reference.md) | [简体中文](docs/zh-CN/configuration/reference.md) |
| 命令行参考 | [English](docs/en/cli.md) | [简体中文](docs/zh-CN/cli.md) |
| 部署指南 | [English](docs/en/operations/deployment.md) | [简体中文](docs/zh-CN/operations/deployment.md) |
| 排障 | [English](docs/en/operations/troubleshooting.md) | [简体中文](docs/zh-CN/operations/troubleshooting.md) |
| 协议概览 | [English](docs/en/protocol.md) | [简体中文](docs/zh-CN/protocol.md) |
| 架构 | [English](docs/en/architecture.md) | [简体中文](docs/zh-CN/architecture.md) |
| 性能 | [English](docs/en/performance.md) | [简体中文](docs/zh-CN/performance.md) |
| 基准测试 | [English](docs/en/benchmarks.md) | [简体中文](docs/zh-CN/benchmarks.md) |
| 威胁模型 | [English](docs/en/threat-model.md) | [简体中文](docs/zh-CN/threat-model.md) |
| 安全策略 | [English](SECURITY.md) | [简体中文](docs/zh-CN/security.md) |

## 构建与开发

固定工具链声明在 `rust-toolchain.toml`：

```shell
cargo install cargo-nextest --version 0.9.140 --locked
cargo install cargo-deny --version 0.19.4 --locked
cargo install cargo-audit --version 0.22.2 --locked
cargo dev check --all
cargo dev release build linux-x86_64-generic
```

质量门禁包含格式化、严格 Clippy、依赖策略、RustSec 审计、文档、nextest、
release 模式测试、doc test 和基准入口执行。Security CI 还把
`fuzz/Cargo.toml` 中每个目标分进有界 CI shard，定时运行更深预算，并执行
ASan/LSan 与 TSan 任务。默认构建使用 ring 作为 TLS 1.3 AES-128-GCM
记录 AEAD；`cargo build --release --no-default-features` 选择纯 Rust 的
RustCrypto 提供者，没有其他行为差异。

## 致谢

`rust-reality` 是独立、从零编写的 Rust 实现，但离不开更广泛的开源社区。在此
特别感谢：

- [Xray-core](https://github.com/XTLS/Xray-core)：构建了 VLESS、REALITY 与
  Vision 生态，提供协议行为参考，以及互操作和对比门禁所使用的未经修改的客户端。
- [Rust](https://www.rust-lang.org/) 与 [Tokio](https://tokio.rs/)：提供语言、
  工具链和异步网络运行时。
- [ring](https://github.com/briansmith/ring) 与
  [RustCrypto](https://github.com/RustCrypto) 各项目：提供协议栈使用的密码学实现。
- [Hickory DNS](https://github.com/hickory-dns/hickory-dns)：提供配置上游解析时
  使用的异步 DNS 解析器。

同时感谢 `Cargo.lock` 中所有依赖背后的维护者与贡献者。各第三方项目仍分别适用
其自身许可证。

## 友链

- [LINUX DO](https://linux.do/) — 一个友好的开发者与技术社区。

## 许可证

本仓库采用双重许可，可任选其一：

- Apache License 2.0 版（[LICENSE-APACHE](LICENSE-APACHE)）
- MIT 许可证（[LICENSE-MIT](LICENSE-MIT)）

第三方依赖保留其各自许可证；`deny.toml` 将其约束在宽松许可证白名单内。
