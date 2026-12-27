# 架构

[English](../en/architecture.md) | 简体中文

本文描述生产数据平面的结构：连接生命周期、raw relay 内核后端、文件描述符
admission 架构和运行时可观测性。设计背后的实测证据见
[performance.zh-CN.md](performance.md)；基准方法与规范样本见
[benchmarks.zh-CN.md](benchmarks.md)。

已认证的 SSE、WebSocket 等非对称长连接不会仅因一个方向空闲而被终止。
此生命周期修复无需修改配置或客户端；现有 LANDING.json、LINE.json 和
STANDALONE.json 保持有效。`fallbackTimeoutMs` 仍控制 fallback 生命周期，
不控制已认证连接的空闲期限。观察机制与资源取舍见
[ADR 0030](../adr/0030-shared-authenticated-session-activity.md)。

## 连接生命周期

1. **Accept。** listener 在 `accept(2)` *之前*获取 FD 预算许可，并对 accept
   错误分类；描述符压力下使用应急保留描述符释放容量。每个连接一个任务。
   所有数据套接字（accept 与出站）都带内核活性兜底：`SO_KEEPALIVE`，30 秒
   空闲 / 10 秒间隔 / 3 次探测，用于限制对端静默死亡，而不限制健康传输的
   时长。
2. **REALITY。** ClientHello 在有界时限内读取，要么认证成功，要么进入
   fallback。fallback 逐字节精确：已从客户端读取的前缀原样转发到伪装目标，
   已检查的目标前缀回写给客户端，剩余 raw 连接对交给统一 relay
   （`TcpRelay::relay_owned`）——支持 splice、计入 FD 预算，绝不借用用户态
   拷贝。认证 short ID 通过按基数自适应的不可变索引解析，并把其唯一 owner
   UUID 带入 established 会话。

   每个不可变 listener generation 还可以持有一个有界、自适应的伪装目标裸 TCP
   连接池。这些 socket 只完成 TCP 建连：idle 时不发送 ClientHello 或任何 TLS
   字节，checkout 后只使用一次。只有 REALITY 认证与重放预留成功后才会查询
   连接池；miss 立即回到原始冷连接。畸形、认证拒绝与重放 ClientHello 从不查询
   连接池，因此仍完整观察真实伪装目标。reload 会停止旧 generation 的 refill
   并关闭其 idle socket，不影响已经 checkout 的事务。

   有效 ClientFinished 提交重放状态后，该精确、保守的 ClientHello class 才可提名
   有界后台收集。四个全新受控探针会改变 random、session ID、key share、
   ECH/GREASE 材料和扩展顺序；只有目标协商、ALPN、ServerHello 骨架、CCS 选择与
   record plan 全部一致，才发布不可变 profile。命中只重建这些稳定语义，现有 flight
   builder 仍生成全新的逐会话密码状态。cache 最多 16 个 class，使用带抖动的十分钟
   生命周期、封闭状态集合、不落盘，也不以用户观测训练。一个 controller 以最多四个
   并发受控观测和快速失败的资源准入完成收集。

   profile 查询只发生在认证与重放预留之后。未知、过期、不稳定、generation 不同或
   无法表达的 class 先降级到 warm live cover，再降级到普通 cold live cover。
   认证失败无法观察、消费、提名或训练任一已认证优化。

   v1.5 通过有界增量读取器消费伪装目标响应。计划可以包含可选 CCS、四条位置化
   加密握手记录和可选的第五条 Finished 后记录；最多保留 66,642 字节。第五条
   记录优先从已缓冲数据判断，否则只做一次非阻塞探测。存在第五条记录时，会
   发出一条空的加密 ApplicationData 假 NST，占用服务端应用序号 0。因此
   established 服务端记录层按已认证计划从序号 0 或 1 开始；fallback 会收到
   每一个已检查字节。
3. **VLESS + Vision。** 请求从外层 TLS 流解码；自适应 UUID 索引先定位用户并
   要求头中用户与 short-ID owner 完全相等；随后路由选择出站，会话拆成两个
   独立的方向任务（上行、下行）。
4. **Framed 阶段。** 两个方向都运行带 Vision padding 的外层 TLS 记录 I/O。
   热路径属性（已测量并有回归门禁）：
   - 每条记录零稳态堆分配（`tls13/allocation_gate.rs` 的计数分配器门禁）；
   - socket 读取每次最多向连接自有、只增不减的缓冲区补充 ≤64 KiB，完整记录
     在缓冲区中原地解析和解密（每次补充一次系统调用，而不是每条记录两次）；
     越过 raw 边界的每个缓冲字节在任何 raw relay 开始前按顺序排空到对端；
   - 两个方向成功的读写共用一个活动标记，由一个连接级协调器每五分钟采样；
     完全空闲的 framed 会话在两个采样窗口内回收，绝不只因一个方向安静而终止；
   - 等待 raw 转发缓冲区最多 120 秒，待写数据另有独立的 120 秒期限。
     每次实际写入推进后重置写入期限。即使首字节还没写出，超时也会中止会话。
     安静的已认证读取不会触发该期限。
     已认证读取不会重置或轮询定时器；
   - 外层下行把目标字节直接读入 AEAD 明文区域并原地 seal（只有一次拷贝：
     socket 读取）；
   - raw 模式的 Vision 记录以借用切片透传（没有每条记录 16 KiB 的 memcpy）；
   - 多条 Vision 帧打包进同一条外层 TLS 记录（更少的 AEAD seal 和写入；
     与 Xray 的流解码器线兼容）。
5. **Direct 转换。** 当某个方向到达其已认证的 Direct 边界（上行：客户端
   Direct 命令完整解码且此前全部明文字节已写出；下行：检测到 ServerHello
   之后第一条 TLS 1.3 应用记录，且携带 Direct 的 Vision 帧已完整 seal 并
   写出），该方向**只决策一次**：
   - 对端已在自己的 raw 边界（`RawReady`）或已提交（`PairPending`）→ 本方向
     存放下自己的两半；最后存放的一方把两个完整 socket 重新合并，运行
     **双向** raw relay；
   - 否则 → 本方向认领自己的两半（`Relaying`），立即启动**单向** raw
     relay。

   没有等待对端的 sleep、定时器或 watch channel。对配对唯一的让步是一个有界
   的两次调度让出窗口，让边界报文已在队列中的对端先提交（微秒级；以
   `*_handoff_delay_us` 上报）。方向状态单调（`Framed → DirectPending →
   RawReady → {PairPending, Relaying} → {Closed, Failed}`），从结构上排除了
   分裂脑：观察到 `RawReady`/`PairPending` 的对端不可能再走单向，观察到
   `Relaying` 的对端不可能再加入配对。

   边界不变量（由测试固定）：
   - 未认证或仍在 framed 的字节永远不会到达内核后端；
   - 两个方向都要按线上的字节顺序写完边界之后预读的数据，才能声明 raw 就绪。
   - 在首次轮询前和等待两端套接字重新合并时，各方向仍持有套接字。
     取消时抑制隐式 FIN，关闭时发送复位。正常 EOF 仍允许单向半关闭。
     详见 [ADR 0098](../adr/0098-own-pending-relay-sockets.md)。
   - 下行 raw relay 只在最后一次 framed 写入完成后启动；
   - 一旦某方向通过某后端移动过任何 raw 字节，就绝不会再经另一个后端重放
     （`TransferLedger`）。
6. **Raw 阶段后端。** 选择是诚实且基于证据的：

   | 场景 | 顺序 |
   |---|---|
   | 双向配对、socket 完整、未移动任何字节 | splice → buffered |
   | 单个 raw 方向 | 单向 splice → 单向 buffered |

   - **splice**：每个方向一对管道（双向 = 两对），每方向恰好 2 个 FD 单元，
     在 `pipe2` 之前预留。管道请求 512 KiB 容量（尽力而为，不超过无特权 1 MiB
     上限），relay 块大小取管道实际容量；内核管道内存按最坏情况记账：启用管道池
     （默认，池涵盖逐会话创建）时为 `maxPooledPipes × 2 × 512 KiB`，未启用时
     为 `maxSpliceRelays × 4 × 512 KiB`。管道由 `PipePool` 池化，稳态会话不再有
     pipe2/fcntl/close 抖动，池化管道绝不会带着未读数据复用。源端 EOF →
     对目标写端优雅 shutdown（每方向保留 half-close）。拒绝（池/FD 预算/
     pipe2 失败）只发生在第一个字节之前。
   - **buffered**：有界池，每方向一个缓冲区，只在分配时清零。

   每个后端只在移动第一个字节之前拒绝，并按上述顺序顺延。传输开始后发生的
   后端错误会终止 relay，绝不重放。
   任一方向进入 Direct/raw 都会关闭整个连接的 framed 空闲期限，包括仍处于
   framed 的对向。buffered 与 splice relay 均无读空闲期限；现有 TCP keepalive
   检测死亡对端，admission/FD 预算限制资源占用。健康、安静的 raw 连接没有用户态
   生命周期上限；待写操作仍受阻塞期限约束。
7. **拆除。** 源端 EOF 按同方向关闭目标写端；对端方向不受影响。raw 阶段的
   `BrokenPipe` 或 `ConnectionReset`（良性的对端拆除竞态）会带着累计统计
   干净地关闭该方向，而不是把会话作为协议拒绝处理。

## 自治双栈建连路径

```text
StartupNetworkSnapshot（本地路由/源地址能力 + 稳定顺序）
        ↓
RuntimeFamilyHealth（两个固定原子地址族记录 + 滞后/恢复）
        ↓
ConnectionPlanner（过滤、去重、交错；最多两个活动候选）
        ↓
DestinationConnector（一个截止时间 + 每候选 FD permit；回收落败者）
```

Direct、REALITY target/fallback、SOCKS5/NXR/Handoff 服务器拨号、landing 直接
egress，以及 `doctor` 和 `check-cover` 执行的检查，共享同一进程生命周期环境。
Direct 复用已有的路由 DNS 快照。对于 NXR 和 Handoff，即使 LINE 需要解析地址来
选择路由，也会把已授权的原始域名传给 LANDING，由后者直接出站时使用自己的解析器。
IP 字面量直接进入 planner。

[纳入文件描述符预算的 TCP 拨号](../adr/0092-stagger-accounted-tcp-candidates.md)
即使只有一个地址族，也可以错开启动第二个候选。候选遵循规划顺序，共用一个截止时间。
前一个地址连接失败或等到回退延迟（默认 250 毫秒）后，只要还有套接字预算，就能尝试
下一个地址。只有胜出的连接会接收应用数据。

启动路由/源地址选择只计算并缓存一次。运行期工作只发生在连接建立阶段：普通计划执行
固定原子读取，周期执行仅限内核的刷新，并在 connect 完成后按错误类别被动更新。强地址
族失败需通过滞后门槛；拒绝、重置、单目标超时和被取消的竞速落败者不会产生硬惩罚。
relay 读写、framing、crypto 和 splice 都不会触碰它。每个入站的监听拓扑独立并在启动后
固定；双族模式分别绑定 IPv4 套接字和 bind 前设置 `IPV6_V6ONLY` 的 IPv6 套接字。

## 共享 DNS 解析

每个节点的路由策略（`routing.strategy`）、TCP 和 UDP 直接出站、REALITY 伪装目标
和 SOCKS5/NXR/Handoff 服务器名查询，共用进程级解析器（`src/server/dns.rs`）。
路由阶段只有在 IP 条件可能影响判定时才查询。详见
[ADR 0081](../adr/0081-resolve-destinations-at-egress.md)。

- **system**（默认，`dns.servers: ["system"]`）：操作系统解析器（getaddrinfo），
  运行在有界阻塞池上。getaddrinfo 不提供 TTL，因此已完成的动态查询结果仅能
  在 `systemReuseMs` 时间窗口内复用。
- **上游列表**：内置 DNS 协议解析器（hickory，UDP 加 TCP 回退）面向配置的服务器；
  主机名条目在启动时经系统解析器引导解析一次。缓存的阳性和阴性应答携带按
  `dns.cache` 钳制后的真实上游 TTL（`minTtlSeconds`/`maxTtlSeconds`；阴性应答只有
  在 SOA TTL 支持时才缓存，上限 `negativeTtlSeconds`）。`system` 与上游服务器混用
  会在校验时拒绝。

已配置的静态对端——REALITY 伪装目标和固定的 SOCKS5/NXR/Handoff 端点——在
**任意**模式（包括 system）下都按 `staticTtlSeconds` 缓存；该过期风险由运维者
承担，静态阴性结果绝不缓存。阳性、阴性和在途条目共用 `maxEntries` 配额。
当所有槽位都被在途查询占用时，额外查询仍可在治理器的 DNS 并发上限内合并。
条目总数超过 `maxEntries` 期间，查询完成后将结果交给等待方并释放槽位，不缓存结果。

完全相同的并发查询合并为一次上游请求，等待方共享结果；每次请求持有资源治理器
的一个 `DnsLookup` 准入许可，因此 connector 侧解析与其他资源一样有界。指标只是
普通原子计数器。解析器在启动时安装一次（first-wins）；热更新生成继续使用已安装
的解析器，所以任何 `dns` 修改都需要重启。验证主机上的实测效果：128 个并发相同
查询只产生 2 次上游请求（原为 315 次），热路径 p50 从 12.9 ms 降到微秒以下；
见 [performance.zh-CN.md](performance.md)。

## 路由决策结构

路由在任何规模下都保持精确的有序 first-match 语义。当规则列表（全局或按用户组）
达到 64 条——`benches/routing.rs` 实测的交叉点——编译后的策略会构建自适应候选
索引，每条约 53 字节：精确和后缀域名匹配器把归一化值映射到规则位置，一次
Aho-Corasick 扫描覆盖目标域名的全部 keyword 匹配器。域名组无法完全索引的规则
（没有域名条件，或含 regex/资产/空 keyword 匹配器）保留在每次都评估的列表中，
索引命中仍按规则顺序检查，因此决策与线性扫描逐字节一致；规模不足的规则列表继续
使用普通线性路径。实测时延效果见
[performance.zh-CN.md](performance.md)。

## 热路径拓扑

每连接稳态成本：2 个任务，每条记录零分配，每个进度步一次定时器注册，热路径
无日志。

| 阶段 | 所有者 | 分配 | 原子操作/锁 | 系统调用 | 拷贝 |
|---|---|---|---|---|---|
| accept | 1 任务/listener | 稳态无 | FD 许可 CAS + governor CAS | accept4、setsockopt×5 | 0 |
| REALITY 认证 | 连接任务 | ClientHello + 目标缓冲；一个连续 server-flight wire 缓冲区 | 握手/密码学 CAS 许可、重放缓存分片锁 | 1–3 次读，flight 写 | hello/ALPN 借用解析；直接密封 transcript 尾部 |
| fallback | 连接任务 | 前缀 vec（有界） | fallback CAS、FD CAS ×2、connect | connect、前缀写，然后 relay | 仅前缀写 |
| VLESS 请求 | 连接任务 | 初始 533 B；仅为同记录载荷增长；接受后域名拥有一次 | 0 | TLS 记录 | Addons/域名/预取均借用解析 |
| 路由 | 连接任务 | 无 DNS 命中路径 0 | 一次 UUID 查找；组策略由 Arc 共享 | 必要时通过共享解析器做有界查询 | 0 |
| 出站连接 | 连接任务 | 地址计划有界，IP 字面量跳过 DNS，拨号不创建子任务 | 一次 tag 查找；warm checkout 或每候选一次 FD CAS；无锁速率 + 并发 CAS | checkout 或 connect | 0 |
| Vision framed 上行 | 方向任务 | socket 缓冲区一次（只增） | 循环内 0 | 每次补充 1 读（≤64 KiB）、每记录 1 写 | AEAD 原地 open；Vision 借用解码（0） |
| Vision framed 下行 | 方向任务 | socket 缓冲区一次 | 循环内 0 | 每次补充 1 读、每组打包记录 1 写 | AEAD 原地 seal；Vision 帧打包 |
| Direct 转换 | 两个任务 | 0 | 2 个原子量 + 1 个互斥锁（一次） | 0 | 待排空数据写入 |
| raw relay（splice） | 方向任务 | 0 | 池互斥锁每次取/还（每会话 2 次） | 每块 splice×2；管道系统调用约 0（池化） | 0（内核） |
| raw relay（buffered） | 方向任务 | 池化 32 KiB 缓冲区 | 每会话池互斥锁 + 信号量 | 每块 read+write | 每块 1 次用户态拷贝 |
| 拆除 | 方向任务 | 0 | 状态 CAS | shutdown/close；abort→SO_LINGER+close | 0 |

## LINE→LANDING warm transport

固定 Handoff、NXR 与 SOCKS5 对端复用
[ADR 0007](../adr/0007-adaptive-line-to-landing-warm-connections.md) 的自适应
TCP pool。它只预付 TCP 建连。READY socket 不含用户、目标、协议凭据、重放或
会话状态：

```text
CONNECTING -> READY -> CHECKED_OUT -> SESSION_OWNED -> CLOSED
                  \-> STALE/STOPPED -> CLOSED
```

checkout 只转移一次 socket 及其 descriptor/authority permit；relay 不再接触 pool
同步，socket 绝不返回 READY。miss 立即冷连接并唤醒有界 refill。目标容量综合需求
速率、实测 connect latency、recent burst 与现有 ready/connecting 工作；压力和不可变
generation 替换会先清理未用的推测状态。

控制器会在最低储备即将到期时提前补拨。旧连接在被取用、被新连接替换或到期之前
仍可使用。补拨时机和并发限制见 [ADR 0083](../adr/0083-renew-the-warm-tcp-reserve-before-expiry.md)。

Handoff/NXR LANDING 用独立有界阶段容纳这些安静 socket：

```text
ACCEPTED -> PRE_AUTH_IDLE --首字节--> AUTHENTICATING -> AUTHENTICATED
```

`PRE_AUTH_IDLE` 只持有一字节 read 状态与独立 admission permit，不做 crypto、重放
预留、DNS 或目标连接。首字节锚定原有短认证截止时间，避免单字节 slowloris 借用
较长 idle 寿命。压力或 reload 可回收未用 idle socket，不影响已认证会话。
Handoff/NXR 对写入进度计数：完整写入前至多重试一次且重新生成全部认证字节；
完整写入是不可逆边界，因为 LANDING 可能已有外部副作用。

## Handoff 会话转移

当路由把已认证的会话解析到 handoff 出站时，会话更换属主，而不是在本地
服务。边界是精确的：路由已解析、尚未向客户端写入 Vision 响应、服务器方向的
记录序号按可选假 NST 为 0 或 1、尚不存在任何 Vision 状态。属主规则是**任意时刻一个会话
只有一个协议属主**：

```text
LINE_OWNED -> HANDOFF_IN_PROGRESS -> LANDING_OWNED | ABORTED
```

- **LINE_OWNED** —— 线路机持有完整会话：两个方向的 TLS 1.3 记录层、
  VLESS 请求、客户端 socket。
- **HANDOFF_IN_PROGRESS** —— LINE 导出续接状态并密封成一次单程转移
  （用 fresh ephemeral X25519 对落地机静态密钥交换，与成对 PSK 混合，以
  完整 transcript 做 ChaCha20-Poly1305）。穿越信道的内容按类划分：两个方向
  当前的应用流量秘密值、记录序号、密码套件及任何待发送的 KeyUpdate 响应；
  路由决策（VLESS 用户 id 与目标）；以及在途缓冲（client random、读取器已
  消费的预读密文及预取的请求负载）。转移写入完成后，LINE 立即丢弃自己的
  续接状态副本，此后不再持有该会话的任何 TLS 或 Vision 状态。
- **LANDING_OWNED** —— LANDING 依序验证转移（头部、时间戳、重放缓存、
  密钥协商、AEAD、一致性检查），重建记录层，先喂入转移来的待处理字节，
  直接连接目标，然后运行标准的 Vision relay。它的首个密封记录（VLESS
  响应头和起始 Vision 帧）同时就是转移成功的信号。
- **ABORTED** —— LANDING 侧的任何失败都是零响应字节的静默关闭。LINE 以
  有界截止时间（`firstByteTimeoutMs`）等待首个下行字节；其缺失——关闭、
  停滞或非 TLS 字节——就是拒绝信号，LINE 用 `SO_LINGER{on,0}` 重置客户端
  socket（RST，绝不是 FIN），而不会带着已消费的状态在本地继续服务。

[启用 QUIC](../adr/0084-handoff-over-quic-streams.md) 后，一条已建立的连接可承载多个独立的
TCP 会话。每条流都遵守相同的属主转移规则。LINE 用有界缓冲区复制客户端密文，
LANDING 借用流的收发两端处理 Vision。切换到 Direct 时每个方向单独获取一次
原始转发权限。共享 UDP 套接字始终归 Quinn 管理。只有新会话可以另选传输方式。

使用独立 TCP 连接时，LINE 负责原始转发。它在两个方向上对客户端密文与 handoff
socket 做 splice，不再触碰任何 TLS 记录——会话的逐字节密码学属主已移到
LANDING。拆除时重置的客户端（最终 close_notify 未读就关闭）只让受影响的
splice 方向按 EOF 结束，因为两个 socket 承载的都是 TLS 记录，其关闭语义由
端点自己保证；其余 raw relay 保持 abort-on-reset 语义。

## 描述符预算

启动时、绑定任何 listener 之前推导：

```text
effective_dynamic_fd_budget = soft_rlimit - fixed_fd_reserve - safety_headroom
```

固定预留刻意取悲观值：

| 组成部分 | 预留 |
|---|---|
| 监听 socket | 每个配置的入站一个 |
| 标准流与日志 sink | 4 |
| 运行时 epoll、eventfd 与 waker | 16 |
| 不可取消的解析器描述符 | 32 |
| 应急保留 | 1 |

解析器描述符按预留而非准入处理，因为被取消的 `TcpStream::connect` 无法取消
其底层阻塞的 `getaddrinfo`；这些描述符的存活期会超过发起它的连接。安全余量在
标准模式下为 `max(soft_limit / 16, 64)`；专用资源模式使用更大的自有余量
（见[配置参考](configuration/runtime-and-resources.md#profile)）。

策略：

- 当软限制无法覆盖固定预留加最小可用动态预算 64 单元时**拒绝启动**；错误信息
  给出实测限制和所需值。
- 当配置的峰值超出限制允许范围时**向下钳制并告警一次**。启动时的
  `descriptor_budget_report` 同时给出两个数字以及避免钳制所需的软限制。

任何策略下进程都不会带着无法兑现的配置启动，然后在 `accept4` 里才发现问题。
`maxConnections` 仍是协议层限制；描述符预算更紧时先生效。

Server/runtime adapter 推导并持有唯一的进程预算，而 Transport 定义具体的计数器
和 RAII 许可机制。每个许可随已准入的 socket 或管道转移，并由该资源的属主释放。
这样依赖方向保持为 Runtime Adapter → Transport：Transport 不会仅为了核算自己
持有的描述符而反向导入 Runtime。

relay 构造遵循同一方向。Configuration 持有可序列化的 `RelayPolicy` 及只用于
校验的总内存上限；server/runtime 组合层在启动时把该策略一次性转换为
`TcpRelayConfig`，即 Transport 实际消费的六个 pool/backend 数值。因此 Transport
不会导入 Configuration，也不会在每条连接或 relay 循环中执行策略转换。

`FdBudget` 是严格上界许可计数器：快路径一次 relaxed load 加一次
`compare_exchange_weak`，无互斥锁；许可经 `Drop` 单路径释放；释放使用受检
减法，双重释放会被记录而不是被悄悄吞掉；压力下的等待是有界 `Notify` 唤醒，
绝不是轮询。保守单元成本：入站 socket 1、每个存活出站候选 1（获胜者建立后继续
持有同一单位）、双向 splice relay 4。因此每会话 setup 峰值为 3 FD，建连完成后
TCP 峰值为 2。

压力在容量的 15/16 进入、13/16 退出；迟滞间隙避免一批释放后下一次 accept 又
重新进入压力。压力日志按跳变记录。进程绝不为准入轮询 `/proc/self/fd`。

## Listener 恢复

接受连接分三个阶段，失败语义各不相同：`accept → configure → admit`。单连接的
socket 选项失败会关闭该流、释放其许可、发出一条
`connection_rejected{reason:socketConfiguration}` 并继续接受。

accept 错误按原始 `errno` 分类：

| 类别 | errno | 响应 |
|---|---|---|
| `wouldBlock` | `EAGAIN` | 重试，不记日志 |
| `transient` | `EINTR`、`ECONNABORTED`、`EPROTO`、`ECONNRESET`、`ENETDOWN`、`ENETUNREACH`、`EHOSTDOWN`、`EHOSTUNREACH`、`ENONET`、`ETIMEDOUT`、`EPERM` | 立即重试，有界日志 |
| `descriptorPressure` | `EMFILE`、`ENFILE` | 应急 FD 恢复，退避，绝不终止 |
| `memoryPressure` | `ENOBUFS`、`ENOMEM` | 有界指数退避 |
| `fatal` | `EBADF`、`ENOTSOCK`、`EOPNOTSUPP`、`EINVAL`、`EFAULT` | 仅终止该 listener，附带 errno |
| `unknown` | 其他 | 退避重试 |

退避从 5 ms 开始翻倍，上限 500 ms；第一次成功 accept 后重置。

进程生命周期内会在 `/dev/null` 上常驻打开一个描述符作为应急保留。准入只约束
本进程记账的部分；库、解析器线程或其他进程仍可能对着共享的 `ENFILE` 限制消耗
描述符。发生意外 `EMFILE` 时：释放保留描述符，在 1 ms 限时内尝试一次 accept，
立即关闭接受的 socket，然后重新获取保留。对端观察到的是关闭而不是挂起。这是
最后手段，不能替代正确的准入。

## splice 描述符

双向 splice relay 创建两对管道；4 个 FD 单元在 `pipe2` *之前*获取，许可与管道
由同一对象持有。单元不可用时后端拒绝——这是安全的，因为拒绝发生在任何字节
传输之前，调用方可以顺延到 buffered 后端而不重放连接。第二对管道失败时，第一
对会被关闭并释放全部 4 个单元。

## 已移除的内核 relay 后端

- **sockhash**：已移除。它在所有生产基准矩阵中从未 arm，特权 A/B 测试显示与
  splice 持平，无特权生产部署模型永远无法 arm。仍然设置 `sockhash`、
  `maxSockhashRelays` 或 `maxPinnedMemoryBytes` 配置键会作为未知字段校验失败。
- **io_uring**：已移除，未实现。理由见
  [decisions/0002-io-uring-removed.md](../adr/0002-io-uring-removed.md)。
  仍然设置 `ioUring` 或 `maxIoUringRelays` 配置键会作为未知字段校验失败。

自动后端顺序为 splice → buffered；可移植的 buffered relay 和 Linux `splice`
不需要额外权限。

## 资源治理

每种类别的静态准入信号量（连接、握手、密码学、fallback）加上带压力迟滞的
无锁 FD 预算在所有模式下都存在。`runtime.profile: "dedicated"` 增加
机器感知预算和二维（FD + 内存）压力模型；见
[配置参考](configuration/runtime-and-resources.md#profile)。

## 可观测性

| 事件 | 时机 |
|---|---|
| `relay_backend_report` | 启动一次：每个后端一行（已配置/受支持/运行时就绪/拒绝原因） |
| `descriptor_budget_report` | 启动一次；打印推荐软限制 |
| `machine_report` | 启动一次，仅专用资源模式 |
| `descriptor_pressure_changed` | 描述符压力跳变时，绝不按 accept 记录 |
| `resource_pressure_changed` | 组合状态跳变时，绝不按采样记录 |
| `accept_error_recovered` | 可恢复的 accept 错误，附原始 errno |
| `connection_rejected` | 每个被拒绝连接，原因来自封闭词表 |
| `admission_limited` | 每个被限制或压力状态拒绝的类别 |
| `connection_completed`（debug） | 每连接：字节数、按方向的 Direct 标志、选中的后端、交接延迟 |

未使用的 Handoff/NXR warm socket 在发送第一字节前关闭，或 reload
退役旧 pre-auth generation，都属于正常 lifecycle，不是认证拒绝；除非启用
debug 日志，否则保持静默。压力回收仍作为 resource-limit 信号。
第一字节到达后，后续失败仍使用原有封闭原因词表和短认证截止时间。

任何事件都不携带目标地址、SNI 值、UUID、密钥或载荷。

## 共享的客户端线格式边界

VLESS 模块提供客户端侧的 `encode_vision_tcp_request` 与 `decode_response`，
复用服务端的 `UserId`、`Destination` 和 Addons 模型。它们是不分配堆内存的
线格式操作：调用方负责缓冲区、连接建立、截止时间与取消。请求校验失败时
输出缓冲区保持不变；响应解析借用输入并保留响应头之后的全部应用数据。

VLESS 响应由版本和带长度前缀的 Addons protobuf 构成，第二个字节不是错误码。
仅有合法响应头不能证明任意对端已连通目标。路由选择和应用数据提交策略
仍由线格式层之上的逻辑负责。

`role: "client"` 将这些编解码接到 REALITY 客户端握手、Vision 成帧（含 Continue）
以及回环 SOCKS5 / HTTP CONNECT 入站。多 LINE 组使用 sticky 主选 + hedge。
客户端候选所有权由 `rr-session::ClientRace` 定义，并由
`runtime::client::select_client_transport` / 客户端 `LineGroup` 路径驱动：最多两个
认证尝试、一个总截止时间、唯一被选中的传输，落选任务不在后台继续运行。
两个候选都必须停在目标请求之前。不存在会话中途迁移，也不重放请求。参见
[ADR 0032](../adr/0032-client-candidates-stop-before-destination-open.md) 与
[客户端配置](configuration/client.md)。

XUDP 支持 Direct、NXR 和 Handoff 出站。LINE 保留 REALITY/Vision/XUDP，
负责路由并对每次目标变更重新授权。[NXR](../adr/0060-xudp-over-nxr-and-handoff.md)
在 LANDING 的关联内解析域名。[Handoff](../adr/0069-native-udp-channel-for-handoff-xudp.md)
分别限制每个监听器和每个会话等待 DNS 的数据报数量，使共享 UDP 监听器能继续服务
其他会话。两条路径都不会回退到 Direct。通配监听的 UDP 通道固定回包源地址，内核接口边界见
[ADR 0074](../adr/0074-handoff-udp-local-reply-address.md)。
对符合条件的 Handoff TCP 下载，rr-linux 还会设置未发送数据阈值，详见
[ADR 0091](../adr/0091-limit-unsent-handoff-download-data.md)。

XUDP 关联从建立过程到销毁始终拥有自己的 GlobalID 租约。失败和取消会自动释放
租约；同一认证用户的并发关联分别持有租约，最后一个所有者释放后才开始既有宽限期。
这项所有权记账不进入数据报转发路径，参见
[ADR 0067](../adr/0067-xudp-global-id-leases-follow-association-lifetime.md)。
