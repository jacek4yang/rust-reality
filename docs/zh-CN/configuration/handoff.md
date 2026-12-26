# Handoff

[English](../../en/configuration/handoff.md) | 简体中文

和[线路节点与落地节点](line-landing.md)一样的两机拓扑，但转移成功后活着的 TLS
会话属主不同。

## 它改变了什么

用 NXR 时，线路节点终结客户端会话，然后把已认证数据流以明文转发给落地节点。落地
节点什么都看得到，并连接目标。会话密钥从不离开线路节点。

用 Handoff 时，线路节点终结客户端的**握手**，完成 VLESS 解码与路由，然后用一条
密封消息把整个活着的 TLS 会话交给落地节点：当前流量秘密、记录序号、密码套件、
尚未发送的 KeyUpdate 响应、路由决策以及在途缓冲。转移成功之后：

- **落地节点**重建 TLS 1.3 记录层、持有会话密钥、连接目标，并运行标准 Vision
  relay；
- **线路节点**双向转发客户端的 TLS 密文。使用 TCP 时，可以在套接字间做
  splice。使用 QUIC 时，通过可靠流转发数据。两种情况下，客户端 TLS 和 Vision
  状态都由落地节点持有。

| | NXR | Handoff |
| --- | --- | --- |
| 落地节点能读数据流 | 能 | **能**（持有转移来的会话密钥） |
| 转移之后的线路节点 | 为整个连接周期转发明文 | 转发客户端密文 |
| LINE↔LANDING 跳上的内容 | 已认证流的明文 | 客户端 TLS 密文 |
| 建连后会话密钥所在 | 仅线路节点 | **落地节点**（其内存属于保密边界） |
| 落地节点需要被信任能看内容 | 需要 | 需要 |

**客户端 TLS 和 Vision 的逐字节处理移到落地节点。** 使用 QUIC 时，两个节点还需
处理私有链路的 QUIC 包加密和拥塞控制。TCP splice 的测量结果仅适用于 TCP 路径，见
[performance.md](../performance.md#handoff-line-node-offload-measured-single-host)。

**私有链路承载密文。** 观察者仍能看到流量大小和时序。落地节点持有活跃会话密钥，
可以读取数据流。详见
[architecture.md](../architecture.md#handoff-会话转移)、
[protocol.md](../protocol.md) 与
[threat-model.md](../threat-model.md)。

## 它的代价

LINE 每次尝试转移会话时都要封装消息，LANDING 验证通过后才会连接目标。
两端必须实现同一个续接状态契约。版本系列相同或配置未变，并不能证明线路兼容。

## 密钥

Handoff 需要两个互相独立的秘密，它们的角色不同：

| 值 | 线路节点上 | 落地节点上 |
| --- | --- | --- |
| `psk` | `outbounds.<名字>.psk` | `landing.psk`——同一个值 |
| 落地节点的密钥对 | `landingPublicKey`——公钥那半 | `privateKey`——私钥那半 |

分开生成：

```shell
rust-reality generate psk       # 共享的预共享密钥
rust-reality generate x25519    # 落地节点自己的一对
```

`psk` 让线路节点向落地节点证明身份。那对密钥用来封装转移，只有落地节点的私钥那半
能打开。

不要拿 REALITY 那对密钥来当落地节点的密钥。它们保护的是不同的东西，而且只要校验器
能在一份文件里同时看到这两个值，它就会拒绝这种复用。

## 落地节点

```json
{
  "role": "landing",
  "listeners": [
    {
      "port": 7443,
      "ip": "ipv4Only",
      "ipv4": "10.0.0.2"
    }
  ],
  "landing": {
    "protocol": "handoff",
    "psk": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI",
    "privateKey": "REREREREREREREREREREREREREREREREREREREREREQ"
  }
}
```

这里的 `privateKey` 是私钥那半。线路节点拿公钥那半；如果这份文件里的值也出现在线路
节点的文件里，说明拿反了。

## 线路节点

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
  "outbounds": {
    "landing-1": {
      "type": "handoff",
      "address": "10.0.0.2",
      "port": 7443,
      "psk": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI",
      "landingPublicKey": "MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM"
    }
  },
  "routing": {
    "default": "landing-1"
  }
}
```

两个节点之间路径慢或者不稳时，有两个可选的截止时间：

| 字段 | 默认 | 含义 |
| --- | --- | --- |
| `connectTimeoutMs` | 10000 | 拨号落地节点 |
| `firstByteTimeoutMs` | 15000 | 等落地节点第一个字节 |

没有实测出来的问题就别动它们。

默认开启 `warmTcp`。Handoff 预连接池启动时，LINE 在备齐最低数量后可以额外拨一批
TCP 连接。条件是还没有收到请求、实测建连时间至少 50 毫秒、补充正常且文件描述符
余量充足。原有数量上限仍然生效。首个请求到达后，剩余的额外连接最多再保留 1 秒，
供随后集中到达的请求使用。后续请求无法延长这个窗口，也不能超过原有截止时间
（收缩延迟与连接寿命一半中的较短者）。连接池只按实际需求补充。重载后新建的池
可能再次产生这笔开销。

有 1 至 3 个有效 CPU 时，共用的 TCP 预连接策略允许每个池同时拨号最多 32 条。
每轮最多发起的拨号数在单核时为 8 条，双核和三核时为 16 条。请求密集且链路
延迟较高时，可以同时补充多批连接。最低储备仍为 4 条。

允许多批拨号重叠之前，连接池会按每条在途拨号最多两个候选地址检查文件描述符
余量。余量不足时，新增拨号限制在一批之内。文件描述符或内存紧张时，
仍会暂停补充并释放空闲连接。

## 通过 QUIC 流承载 TCP 会话

QUIC **默认关闭**。要在上面的示例中启用它，分别在 LANDING 的 `landing` 对象
和 LINE 的 `outbounds.landing-1` 对象中添加 `"quicPort": 7444`。保留 TCP 7443
的连通性。客户端配置和使用 UDP 7443 的原生 XUDP 通道保持不变。

1. 选择 1 到 65535 之间的独立 UDP 端口。两端都要避开 XUDP 实际端口。
   省略 `udpPort` 时，LINE 使用出站的 `port`，LANDING 使用各监听器的端口。
2. 两端分别运行 `rust-reality check --config config.json`。LANDING 的 UDP 7444
   仅向 LINE 地址开放。先排空并重启 LANDING，再重载 LINE。要关闭 QUIC，先在
   LINE 删除该字段并重载，再在 LANDING 删除该字段，排空会话后重启。
3. 用同一入站的同一用户向同一主机和端口连续下载两次，每次至少 128 KiB。
   留出后台握手时间，在 30 秒内再发起新连接，查看 LINE 调试日志中的
   `handoff_transport`。

会话成功结束时，任一方向转发的密文达到 128 KiB 即可触发 QUIC 预热。
TCP 预连接池正常时，只有同一入站、用户和目标地址及端口在 30 秒内连续完成
两次大传输，LINE 才会让接下来最多两条新会话优先尝试 QUIC，以容纳上一条
流尚未关闭时发来的下一次请求。每次大传输完成后刷新这项偏好，小传输完成后
清除对应偏好。历史记录容量有限，可能提前淘汰。其他用户的选路单独判断。

针对重复的大传输，LINE 只比较主要方向相同、传输量与参照样本相差不超过
25% 的会话。若参照样本在本次传输的后半程才结束，则跳过比较。
如果 QUIC 比近期 TCP 多用的时间既超过 50 毫秒，又超过 TCP 耗时的一半，
LINE 会在 5 秒内优先选择健康的 TCP。若有可比较的 QUIC 会话更快完成，
可提前结束等待。连续 30 秒没有 TCP 样本后，改用最近一次 QUIC 传输作参照。
若后续同类传输耗时超过它的两倍，且多用超过 250 毫秒，LINE 会给 TCP 一次
重新参与比较的机会。测速只使用实际会话，不额外发送测试数据。

健康的 TCP 池暂时耗尽且仍可扩容时，短请求继续计入 TCP 需求。
没有可用的预连接且无法扩容时，8 秒内第二次冷请求会触发后台 QUIC 拨号，
两次冷请求均走 TCP。同一出站共享一条 QUIC 连接。每个方向的共享接收窗口为
4 MiB。单条流在 LINE 下载时最多使用 3 MiB，在 LANDING 接收上传时最多使用
2 MiB。LINE 会为该套接字申请
最多 4 MiB 的接收队列空间，实际容量受本机限制，不修改系统设置。

链路静默时每两秒保活一次。通常没有活跃流
约 10 秒后释放，大流量会话可延长到该会话完成后约 30 秒。资源紧张、配置重载
或对端关闭连接都可能提前结束预热。

每次使用 QUIC 承载新会话前，LINE 都会发送一条空的单向流，等待 LANDING
的传输层确认。健康链路上需要约一次往返。等待时间最多 350 毫秒，且不超过
`connectTimeoutMs` 的四分之一。当 TCP 池健康且有建连耗时数据时，LINE 还会取
TCP 建连耗时与 QUIC 往返时间中的较小值，加上 50 毫秒或该值的一半（取较大者），
用作额外上限。按最短上限执行。确认失败后仍可使用 TCP 预连接。探测不含客户
数据，也不会发起目标连接。确认后才发生的故障仍可能中断会话。

已有流停止收包时，LINE 可以直接为新请求选择健康的 TCP 池。静默满 1 秒后，
新的请求还可以触发一次空的 QUIC 探测，TCP 无需等待。只有收到新的确认后才可
重复这种探测。后续使用 QUIC 的会话仍需单独确认。

下载中断时，无需等到下一个请求，LINE 就可以尝试唤醒原连接。每新增至少
128 个 QUIC STREAM 帧，LINE 最多可在同一连接上发送 10 条空单向流。
仅在收包停顿同时达到 500 毫秒和 3 次往返时间、有空闲流名额且资源没有
压力时才会尝试。两次尝试至少相隔 500 毫秒。确认有进展或连接空闲后停止。
这有助于 QUIC 在短时中断后恢复，无法把已有会话迁移到 TCP，也不会延长超时。

握手尚未完成、流已满、确认停滞或处于丢包退避期时，新会话直接走 TCP。
往返时间出现新低或上升，且与 TCP 对照显示抖动严重时，LINE 可优先使用 TCP 10 秒。
QUIC 没有活跃流时，LINE 比较这一批收到的数据报载荷与转给客户端的密文字节数。
若接收量至少为 128 KiB，且额外开销超过转发量的 25%，LINE 会暂停向这条连接
分配新流 5 秒。反复超额时，暂停时间依次延长到 10 秒、20 秒。接收量至少为
128 KiB 且开销未超标的批次会重置这一惩罚。此检查无法计入抵达前已丢失的包，
也无法限制正在进行的下载。

每条 QUIC 双向流承载一个 Handoff 会话。LANDING 对每条新流使用当前 HND1 凭据，
并与所有 TCP 监听器共用重放缓存。只有能确认 QUIC 未写完整条 HND1 消息时，
LINE 才可以重新封装，在一条新 TCP 连接上再尝试一次。消息一旦写完，就不会在
另一种传输上重放。已建立的会话无法迁移到 TCP，失败后需要客户端重新建连。
详见 [ADR 0084](../../adr/0084-handoff-over-quic-streams.md)
和 [ADR 0085](../../adr/0085-scope-handoff-transport-preferences.md)。

## 通过原生通道传输 UDP（XUDP）

XUDP 关联保留在线路节点（LINE）。LINE 处理 REALITY/Vision/XUDP，按路由规则
对每个新增或变更的目标执行授权，包括 GeoIP、GeoSite 和 Block 判定。
[原生 UDP 通道](../../adr/0069-native-udp-channel-for-handoff-xudp.md) 只传递
已授权的数据报。落地节点（LANDING）无需加载路由资产。

目标是域名时，LANDING 通过本机的 [`dns.servers`](dns-and-network.md#路由与-dns)
解析原始域名。同一会话中发往相同域名和端口的数据报共用一次待完成的解析。
每个会话最多同时等待 16 个查询、64 个数据报，载荷合计不超过 120,416 字节。
每个监听器的上限为 128 个查询、512 个数据报和 963,328 字节载荷。
LANDING 丢弃超出上限的数据报，解析失败时丢弃等待该结果的整组数据报。
其他流量可继续转发。详见 [ADR 0082](../../adr/0082-bound-handoff-dns-by-target-and-bytes.md)。
回包携带真实来源 IP 和端口。
被阻止的目标不会到达 LANDING，LINE 也不会回退到 Direct。

该通道使用与 TCP 相同的 `psk` 和落地密钥对，但采用独立的密钥派生。每个关联
用新的临时密钥打开一个会话。数据报使用 ChaCha20-Poly1305 封装并带重放保护。
节点之间的路径 MTU 自动探测：从保守的 1200 字节开始，用填充探测包向上探测，
遇到丢包或 ICMP 时回退，并定期重新探测。超过路径上限的数据报在通道内分片和
重组，绝不依赖 IP 分片。客户端无需任何配置。

线路节点一次写入 Vision 时，最多合并同一关联的 4 个完整响应。它只读取
已经就绪的包，不等待凑齐批次。每个响应都保留自己的来源地址和数据报边界。
详见 [ADR 0076](../../adr/0076-batch-ready-handoff-replies.md)。

**本机拥塞。** 落地节点发送 UDP 时，如果本次发送需要等待，就放弃这个数据报，
保留会话，让同一监听地址上的其他会话继续收发。本机堵塞导致未能发出的 MTU
探测包不计为路径丢包。详见 [ADR 0078](../../adr/0078-isolate-blocked-handoff-udp-egress.md)。

**建立通道。** 线路节点立即发送首个数据报。若 DATA 或 FRAG 先于 OPEN 到达，
落地节点可短暂缓存密文（每个监听器最多 32 个包、共 32 KiB，满 250 毫秒即失效）。
只有同一监听器收到的 OPEN 通过认证，
且会话 ID、来源 IP 和端口、本地目的 IP 均匹配时，落地节点才会对这些包执行
常规认证、防重放检查和分片重组。缓存已满或包已过期时，早到的包仍可能丢失。

OPEN_ACK 仅确认通道已建立。收到确认前，线路节点重试 OPEN 时会携带首个
非空数据报的原始密文包。若路径 MTU 降低导致此次重试无法发送，线路节点会
丢弃缓存，后续数据报不会取代首包。

**通道恢复。** 确认后，如果有上行流量却没有通道回应，线路节点会发送小型
认证探测包。连续三次未获回应时，
线路节点保留客户端连接，向原地址尝试建立新通道。正常调度下，
从首个未获回应的上行包到发起重建约需 4.5 秒。新的 OPEN 必须在
`connectTimeoutMs` 内成功。收到对端 CLOSE 时关联结束。
公网 UDP 源端口可能变化。应用仍需容忍丢包、延迟和重复，
尤其是进程重启时。详见 [ADR 0075](../../adr/0075-handoff-udp-channel-recovery.md)。

以下字段均为可选项。

| 位置 | 字段 | 默认值 | 含义 |
| --- | --- | --- | --- |
| 线路节点，Handoff 出站 | `udpPort` | `port` | 落地节点上的通道 UDP 端口 |
| 线路节点，Handoff 出站 | `udpMtu` | 自动 | 固定通往落地节点的 IP MTU（576–9000），并关闭 MTU 探测 |
| 落地节点，`landing` 块 | `udpPort` | 各监听器的端口 | 落地节点绑定的 UDP 端口 |
| 落地节点，`landing` 块 | `udpMtu` | 自动 | 固定通往线路节点的 IP MTU |

**防火墙。** 默认情况下，落地节点在与 TCP 相同的地址和端口号上监听 UDP（上例中为
`10.0.0.2:7443/udp`），并在日志中记为监听器 `landing/udp`。只允许线路节点的地址
访问该 UDP 端口；放行落地节点访问互联网的出站 UDP，以及线路节点到落地节点的出站
UDP。Handoff XUDP 要求落地节点直接出站；出站为 SOCKS5 或 NXR 的落地节点会拒绝
该通道，经由它的 UDP 会以失败关闭。

**多地址监听。** 通配监听时，落地节点使用收到认证 OPEN 的本地 IP 向对应线路节点
回包。多个线路节点可以通过不同地址访问同一台 VPS。访问 UDP 目标的公网出口地址
仍由系统路由选择。显式绑定地址时，同地址族的出站继续使用指定的本地地址。

**多落地节点。** 每条线路可以将不同的 XUDP 关联路由到不同的落地节点。
同一关联可以通过同一出站标签访问多个目标。若新目标命中其他出站标签，
线路节点会在转发该数据报前关闭关联。要使用另一条路由，需新建关联。

**升级。** 先升级 LANDING，再升级 LINE。只支持 IP 目标的旧版接收端可能会
确认 OPEN，随后丢弃以域名为目标的数据报。升级后分别用 IP 和域名验证通道。
TCP Handoff 和客户端配置保持不变。

## 必须对上的东西

| 线路节点 | 落地节点 | 要求 |
| --- | --- | --- |
| `outbounds.landing-1.psk` | `landing.psk` | 相等 |
| `outbounds.landing-1.landingPublicKey` | `landing.privateKey` 的公钥那半 | 是同一对 |
| `outbounds.landing-1.port` | `listeners[].port` | 相等 |
| `outbounds.landing-1.udpPort`（默认 `port`） | `landing.udpPort`（默认监听端口） | 相等 |
| `outbounds.landing-1.quicPort` | `landing.quicPort` | 启用 QUIC 时相等 |

`check` 只读一个文件，验不了跨两台机器的密钥**对**。配错的一对会产生一个落地节点
打不开的转移，表现为认证之后连接才失败——这和 `psk` 写错的表现不一样。

## 部署与回滚当前契约

当前转移使用 `HND1` 封装、协议版本 **1** 和续接状态版本 **3**。封装版本不表示
接受旧状态版本。版本 3 转移每个方向的当前流量秘密、下一条记录序号以及尚未
发送的 KeyUpdate 响应，并增加显式会话类型、入站标签和策略快照字段。LANDING
随后可完成 KeyUpdate 响应并派生后续密钥代。只接受 TCP Vision 会话类型：XUDP
不再使用转移（见上文 UDP 一节），落地节点会拒绝 XUDP 续接。

本构建拒绝旧密封 blob，不做转换：

- 版本 1 只包含派生后的密钥和 IV，不能保留 KeyUpdate 状态。
- 版本 2 转移具备 KeyUpdate 能力的 TCP 秘密，但不含会话类型或策略快照；本构建
  不会将其静默重新解释为 XUDP。

当前只有一个解析器，没有协商、降级或转换。续接状态版本不匹配的 LINE 与
LANDING 会拒绝转移。接收端在读取消息体或连接目标之前拒绝不匹配的消息头，
不发送任何响应字节并关闭连接，因此受影响的客户端连接会失败。已退役的 PSK
或私钥只支持凭据轮换，不支持混用状态版本。

更改契约时：

1. 用 `rust-reality check --config config.json` 验证两端配置。它只检查各自的
   文件，不能验证远端二进制的契约。
2. 停止向受影响的 LINE/LANDING 配对接纳新会话。替换任一进程前，排空活跃会话，
   并退役未使用的 warm TCP 连接。强制关闭会终止剩余会话。
3. 两端部署相同的当前契约后，再恢复接纳。多节点拓扑中，每个可选的
   LINE→LANDING 配对都必须一致。只有路由不能跨越不同契约的群组时，才能隔离部署。
4. 恢复群组服务前，对确切的二进制配对做资格验证，包括请求式与后续 KeyUpdate。

回滚也必须经过同样的排空边界。停止接纳新的版本 3 会话，排空或终止已有会话，
再恢复相互匹配的旧版二进制配对，然后重新接纳。旧版二进制不能导入版本 3 状态，
也不能接管由 LANDING 持有的活跃会话。已有会话只有在原属主进程继续运行时才能
继续工作。不要单独回滚仍可被访问的一个端点。

## 轮换 Handoff 密钥

在轮换窗口内，HND1 接受当前密钥和一份有数量上限的退役密钥列表。下面的示例
同时更换两种密钥。

```json
{
  "landing": {
    "protocol": "handoff",
    "psk": "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVU",
    "privateKey": "REREREREREREREREREREREREREREREREREREREREREQ",
    "previousPsks": ["IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI"],
    "previousPrivateKeys": ["ERERERERERERERERERERERERERERERERERERERERERE"]
  }
}
```

1. 在 LANDING 启用新密钥，把旧密钥列为退役密钥。启用了 QUIC 且更换了当前
   `landing.psk` 时，须先排空会话，再**重启** LANDING。其他情况可重载。
2. 逐台更新 LINE 的出站 `psk` 和 `landingPublicKey`，然后重载。确认新会话
   可用后再关闭轮换窗口。
3. 在 LANDING 删除退役密钥条目并重载。

QUIC 双方的 TLS 身份只由当前 PSK 派生。`previousPsks` 为 HND1 转移和原生 XUDP
OPEN 消息提供轮换窗口。两端当前 PSK 暂时不一致时，只要 LANDING 仍接受
LINE 的 HND1 凭据，新会话就可以走 TCP。需要持续提供服务时，请先把新会话
分配到其他落地节点，再排空并重启待轮换的节点。

第 3 步不是可选的。退役密钥只要还列在那儿就仍然能打开封装转移，所以这次轮换本来要
恢复的前向保密性质，在它被删掉之前并没有恢复。只要列表非空，落地节点每一代都会记录
一次 `handoff_rotation_window_open`，让没做完的轮换保持可见。

如果只变更 `landing.privateKey`、`previousPrivateKeys` 或 `previousPsks`，重载
即可生效。已建立的会话继续使用原密钥。

## NXR 还是 Handoff

下面任意一条成立时，用 **NXR**：

- 落地节点是一台你控制程度和线路节点一样高的机器，并且你更想要简单的那一跳；
- 会话密钥绝不能离开线路节点（NXR 不转移任何密钥材料；私有跳在一次性认证之后
  承载的是明文）。

下面任意一条成立时，用 **Handoff**：

- 公网线路节点 CPU 受限，而更强的私有落地机可以吸收逐字节的 TLS/Vision 工作；
- 你希望 LINE↔LANDING 跳上承载客户端 TLS 密文，而不是 NXR 明文。

**不要**因为不信任落地节点读内容的能力而选择 Handoff。转移成功后落地节点持有
活跃会话密钥，能够读取数据流；被查封的落地节点仍在保密边界之内。两种拓扑都仍
要求对落地 listener 做防火墙限制，并且落地节点对它拨出的目标必须可信。

除此之外两种拓扑的运维完全一样，入口节点的配置只差一个出站 `type` 和一个多出来的
密钥。
