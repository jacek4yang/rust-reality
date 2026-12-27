# 排障

[English](../../en/operations/troubleshooting.md) | 简体中文

按症状组织。从你看到的现象开始，而不是从你怀疑的原因开始。

## 先跑三个命令

在做别的之前，按这个顺序：

```shell
rust-reality check   -c /etc/rust-reality/config.json   # 文件合法吗？
rust-reality explain -c /etc/rust-reality/config.json   # 它解析成了什么？
rust-reality doctor  -c /etc/rust-reality/config.json   # 环境同不同意？
```

`check` 离线，在哪儿跑都安全。`explain` 显示推导值和路由摘要。`doctor` 去联系文件里
点名的东西。这三个加起来，能在你翻日志之前回答掉大部分问题。

## 服务起不来

### `check` 报错

诊断会点名字段并指着那一行：

```
error: invalid value for `reality.privateKey`
 --> /etc/rust-reality/config.json:6:19
  |
6 |     "privateKey": "[REDACTED]"
  |                   ^^^^^^^^^^^^ must be URL-safe unpadded base64 decoding to exactly 32 bytes
```

常见原因：

| 报错里提到 | 原因 |
| --- | --- |
| `unknown field` | 拼错了，或者是上个版本的字段 |
| `unknown outbound` | `routing` 里点了一个 `outbounds` 没声明的名字 |
| `must be URL-safe unpadded base64` | 密钥复制时带了填充、空白，或者被截断 |
| `carries the same key material as` | 一个生成出来的值被用在了两处 |
| `field \`advanced\` was removed in v1.9` | 这是为更早版本写的配置 |

为旧版本写的文件会立刻失败并点名。没有迁移路径，也没有兼容模式：重写一份新的。它更
短，[单机节点](../configuration/standalone.md)会带你走一遍。

### `check` 过了但进程退出

看 journal 的头几行：

```shell
sudo journalctl -u rust-reality -n 50 --no-pager
```

| 事件 | 含义 |
| --- | --- |
| `:443` 绑定失败 | 端口被别人占了，或者进程没有绑定它的能力 |
| `descriptor_budget_report` 里 `fd_clamped: true` | 描述符上限撑不住配置的那些上限 |
| 完全没有 `listener_started` | 它在绑定之前就失败了；错误在这之前 |

要以非 root 用户绑定 443，在 unit 里授予能力，而不是用 root 跑——见
[部署](deployment.md)。

## 客户端连不上

几乎总是这两件事之一。先把两个都排掉再往下看。

### 1. 密钥两半拿反了

`rust-reality generate x25519` 打印两个值。**私钥**那半进服务端的
`reality.privateKey`，**公钥**那半进客户端。

如果你服务端文件里的值和客户端里的值是同一个，那就是拿反了。重新生成或者重新复制；
另外注意，公钥那半没法从服务端文件里恢复出来——生成那对的时候就该记下它。

症状按设计就没什么帮助：在服务端看来这个客户端只是没通过认证，于是它被代理到伪装
目标，拿到伪装目标真实的响应。客户端看到的是一条能用的 TLS 连接和一个从不承载流量的
代理。

### 2. 客户端 SNI 对不上

客户端的 server name 必须匹配 `reality.serverNames` 里的某一项。不写该字段时，唯一
被接受的名字是 `reality.cover` 的主机名部分。

```shell
rust-reality explain -c /etc/rust-reality/config.json
```

把客户端 SNI 设成那个主机名。注意在 `serverNames` 是隐式的情况下改 `cover`，同时也
改掉了被接受的 SNI。

### 然后再查这些

| 查什么 | 怎么查 |
| --- | --- |
| 端口通不通 | 从客户端网络 `nc -vz <服务器> 443` |
| UUID 对不对 | 它就是 `users[].id`，一字不差 |
| short ID 属不属于该用户 | 它必须是**那个用户**的 `shortIds` 里的一条 |
| flow 是不是 `xtls-rprx-vision` | 这个服务端不说别的 |
| 伪装目标还能不能用 | `rust-reality doctor` |

### 一开始能连，过一阵就不行了

在 journal 里找 `admission_limited`。节点顶到了某个推导出来的上限：

```shell
sudo journalctl -u rust-reality | grep admission_limited
```

```json
{"event":"admission_limited","resource":"connections"}
```

`rust-reality explain --json` 会显示那个上限、它的下限和上限。如果对这个负载来说它
确实太低，就钉住它——见[运行时与资源](../configuration/runtime-and-resources.md)。
如果不是，那就是有什么东西在不该占着的时候占着连接。

## 流量去错了地方

别读，直接问：

```shell
rust-reality explain -c /etc/rust-reality/config.json --route example.com
```

```
example.com for alice -> direct (routing, default outbound)
```

回答会点名出站、做决定的那份列表，以及是怎么决定的。然后：

- **期望命中规则却是 `default outbound`**——规则没匹配上。检查匹配器写法：
  `domain:example.com` 会匹配子域，光写 `example.com` 不会。
- **期望是策略规则却命中了全局规则**——`routing.rules` 在任何策略之前求值，且不可
  被覆盖。这正是它适合放"必须对所有人成立的规则"、而不适合放别的东西的原因。
- **用户不对**——没写 `policy` 的用户走 `routing.default`，不走任何策略。`explain`
  会列出每条策略被多少用户选用；零用户的策略是个错误。

### geo 规则从来不命中

`explain` 是离线的，求值不了它们，而且它明说：

```
note: geo conditions were not evaluated: `explain` is offline, so a rule
naming geoip: or geosite: was treated as not matching. Use `doctor` to load
the data.
```

对运行中的服务端来说，问题是数据到底加载了没有：

```shell
rust-reality doctor -c /etc/rust-reality/config.json
```

```json
{ "assets": { "domainLabels": 0, "domainSources": 0, "ipLabels": 0, "ipSources": 0 } }
```

没有规则引用数据文件时，标签数为零是正常现象。如果规则引用了
`geoip:private` 等标签，请在 journal 中查看数据加载错误。核对
[配置或默认的 URL](../configuration/reference.md#assets) 是否可达、文件里是否
包含该标签，以及服务账号是否能写入 `cacheDirectory`。

## 线路与落地节点的问题

### 连接在第一次转移时失败

两份文件各自都合法——`check` 只读一个文件，看不见另一个。核对跨越两者的三个值：

| 线路节点 | 落地节点 |
| --- | --- |
| `outbounds.<名字>.port` | `listeners[].port` |
| `outbounds.<名字>.psk` | `landing.psk` |
| `outbounds.<名字>.address` | 必须从线路节点可达 |

在线路节点上：

```shell
nc -vz 10.0.0.2 7443
```

这一步不通的话，是防火墙或地址的问题，不是配置的问题。

### Handoff 专有的

除上面之外，线路节点的 `landingPublicKey` 必须是落地节点 `privateKey` 的公钥那半。
配错的一对会产生一个落地节点打不开的转移——表现为认证成功之后连接才失败，这和 `psk`
写错的表现不一样。

确认不了这一对的话就重新生成：在落地节点上跑 `rust-reality generate x25519`，私钥那半
写进 `landing.privateKey`，公钥那半写进线路节点的 `landingPublicKey`。

### 启用 QUIC 后 Handoff 仍走 TCP

上面的 TCP 探测只能检查 TCP 监听。查看 LANDING 启动日志中是否有 `landing/quic`，
核对两端 `quicPort` 和当前 PSK，检查该端口的 UDP 防火墙规则。XUDP 使用独立端口，
即使 XUDP 可用，也需要单独验证 QUIC 的连通性。

在 LINE 临时把 `log.level` 设为 `debug` 并重载。先完成一次超过 128 KiB 的下载，
留出后台握手时间，在 30 秒内向同一出站再次建立并关闭会话。查看对应的
`connection_completed` 事件。只有小流量请求时，所有会话都可能使用 TCP 预连接。
`handoff_transport` 标明实际使用的
传输方式，值为 `tcp` 或 `quic`。其他会话省略该字段。`relay_backend` 描述数据
复制方式。测试后恢复原日志级别并重载。

QUIC 握手期间或没有可用的健康流时，LINE 会选 TCP。
已建立的 QUIC 流如果失败，需要客户端重连。LINE 不会在 TCP 上重放已经写完的转移消息。
详见 [Handoff](../configuration/handoff.md#通过-quic-流承载-tcp-会话)。

### 轮换密钥之后

查窗口是不是还开着：

```shell
sudo journalctl -u rust-reality | grep handoff_rotation_window_open
```

只要还列着退役密钥，它每一代都会记一次。如果你看到它而轮换其实已经做完了，就删掉
`previousPsks` 和 `previousPrivateKeys` 再重载——在你删掉之前，退役密钥仍然能打开一次
转移。

## 热更新

### 重载被拒绝

```shell
sudo journalctl -u rust-reality -n 20 --no-pager
```

```
configuration configuration reload rejected:
runtime profile, tuning, or resource-mode changes require a process restart
```

旧配置还在服务，什么都没丢。要么把冷改动撤回去，要么重启：

| 报错 | 它点名的改动 |
| --- | --- |
| `listener addresses and Handoff UDP ports require a process restart` | `listeners`、落地协议或实际 `landing.udpPort` |
| `changing the Handoff QUIC port or its active PSK requires a process restart` | `landing.quicPort` 或启用 QUIC 时的 `landing.psk` |
| `network dial policy requires a process restart` | `network` |
| `DNS resolver policy requires a process restart` | `dns` |
| `runtime profile, tuning, or resource-mode changes require a process restart` | `runtime` 的任意字段 |

重载前一定先 `check`。校验不过的重载会以同样方式被拒绝，而 journal 是个比你的终端更
糟糕的、用来得知自己打错字的地方。

### 重载成功了但什么都没变

已建立的连接按设计保留接纳它们的那一代——重载绝不给活着的会话改道。新连接才用新配置。
确认代号有没有前进：

```shell
sudo journalctl -u rust-reality | grep configuration_published
```

```json
{"event":"configuration_published","generation":3}
```

## 性能

在调任何东西之前，先搞清楚时间花在哪。

### 建立阶段慢

伪装目标的时延就在每一个连接的建立过程里：

```shell
rust-reality check-cover --cover www.microsoft.com:443
```

几百毫秒的 `totalMillis` 意味着这个伪装目标让每个连接都慢。换一个更近的——见
[伪装目标](../configuration/cover-targets.md)。

### 吞吐低

```shell
rust-reality explain -c /etc/rust-reality/config.json
```

看末尾的 advisory。主机的 `net.ipv4.tcp_rmem` / `tcp_wmem` 上限低于转发缓冲区档位会
限制大传输，而这个进程不会替你去改 sysctl。

然后看 `profile`。在这个进程独占的机器上，`dedicated` 会抬高描述符上限、按真实 CPU
视图给线程池定尺寸，并启用内存压力监控。没有 cgroup 边界可观察时，`auto` 判断不出
一台 VPS 是独占的。

### 服务内存峰值高

在 cgroup v2 系统上，分别在内存升高时和流量回落后采样。按实际安装情况替换服务名。

```shell
unit=rust-reality.service
group=$(systemctl show "$unit" -p ControlGroup --value)
if [ -n "$group" ] && [ "$group" != / ]; then
    dir=/sys/fs/cgroup$group
    grep -H . "$dir/memory.current" "$dir/memory.peak" "$dir/memory.events"
    grep -E '^(anon|file|sock|kernel) ' "$dir/memory.stat"
fi
```

服务峰值记录历史最高用量。当前分项无法还原当时的构成。如果 `sock` 很高且在客户端
恢复读取后回落，可能是网络数据排队。如果 `anon` 随 Geo 刷新持续增长，检查跨刷新
存活的会话和发生变化的标签。长连接保留各自的路由快照，相邻快照共享未变化的索引。
查看 `memory.events` 中的 `high`、`oom` 和 `oom_kill`，判断是否出现过内存压力。

## 读日志

事件是 JSON，一行一条，所以 `jq` 能直接用：

```shell
sudo journalctl -u rust-reality -o cat | jq -c 'select(.level != "info")'
```

常用的几个：

| 事件 | 含义 |
| --- | --- |
| `server_starting` | 进程开始启动 |
| `machine_report` | `dedicated` 下检测到了什么 |
| `descriptor_budget_report` | 描述符规划；`fd_clamped` 值得看 |
| `listener_started` | 某个 socket 开始接受连接 |
| `configuration_published` | 某一代上线了 |
| `configuration_rejected` | 一次重载被拒；完整诊断在 stderr |
| `connection_rejected` | 一个连接失败了；`reason` 给出分类 |
| `admission_limited` | 顶到了某个上限；`resource` 点名是哪个 |
| `handoff_rotation_window_open` | 退役的落地密钥仍被接受 |

`connection_rejected` 的 reason 有：`authentication`、`resource_limit`、`timeout`、
`outbound`、`protocol`、`socket_configuration`。公网节点上的 `authentication` 属于
正常背景噪声——那是扫描器产生的。

认证后的出站失败还可以包含 `failure` 对象，提供固定词表的 `stage`、`cause`
和可选的数字 `errno`。例如，`landing_destination` + `connection_refused` 表示
LANDING 连接目标时被拒绝；`handoff_transfer` / `outbound_connect` +
`connection_refused`（含 errno）表示 LINE 冷拨号被操作系统拒绝（常见于 LANDING
未监听或重启窗口——已有长连接仍可能正常）；`landing_pre_auth` 覆盖 LANDING
准入、回收、描述符预算以及认证前的 pre-auth idle 超时；`landing_authenticate`
覆盖 Handoff/NXR 传输协议、重放、时钟、分配以及认证报文读失败；
`handoff_first_downlink` + `landing_rejected` 表示 LINE 未收到有效的恢复会话 TLS
首字节。仅凭后者**无法**区分静默认证拒绝、目标连接失败或网络丢包。应结合两端
时间戳排查，不要把两条不相关的 `outbound` 日志当成同一根因。这些字段不包含目标
域名、出站标签、凭据、载荷或操作系统错误原文。

LANDING 内嵌的 egress 准入/描述符失败仍归类为 `resource_limit`，会话/连接超时
归类为 `timeout`。配置的 egress 发生准入拒绝时，还会输出已有的
`admission_limited` 事件。这些分类用于区分本地限额和网络拒绝，不改变准入策略。

已建立的 Vision/NXR 会话发生套接字故障（例如 LANDING 退出后出现 broken pipe）时，
归类为 `outbound`，并带有 `failure.stage: "session_relay"`；有类型信息的超时和
资源故障仍保留各自分类。这些故障不属于 `protocol` 拒绝：该类别表示协议输入格式
错误，而不是已建立的连接断开。

唯一仍归类为 `protocol` 的情况：Vision 目标在嵌套 TLS record 中途结束数据流（FIN），
此时拒绝事件带有 `failure.stage: "session_relay"` 和 `failure.cause: "unexpected_eof"`。
同样的关闭若以重置（RST）发生，则属于套接字故障，记为 `outbound`，
并带有 `failure.cause: "connection_reset"`。

把 `log.level` 设成 `debug` 可以看到每连接事件。它很吵，但那是能把一个连接的一生从头
跟到尾的级别。

## 还是卡住

提问之前先收集这些：

```shell
rust-reality --version
rust-reality explain -c /etc/rust-reality/config.json --json
sudo journalctl -u rust-reality -n 200 --no-pager
```

`explain --json` 不含任何密钥材料，可以放心分享。配置文件不行——它里面有私钥。

## 目标端的短首响应

当首批目标端数据已不可能构成 TLS 记录头时，会立即通过 Vision End/Outer
转发，包括 `ack`、`pong` 等一至四字节 ASCII 响应，无需等待目标端关闭写入方向。
仍可能是 TLS 的不完整头部或记录体继续等待分类，因此此修复不代表所有歧义
二进制前缀均具有即时转发保证。TLS Direct 转换仍绑定到经过认证的记录边界。
`nested_tls_prefix` 模糊测试覆盖前缀判定；套接字测试覆盖响应进展、半关闭及
分片头部读取的取消安全。
