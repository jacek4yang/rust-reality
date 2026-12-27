# 性能

[English](../en/performance.md) | 简体中文

本文记录 v1.0.0 数据平面的实测性能属性以及每项设计决策背后的证据。除非另有
说明，数字均在验证主机上测得：Intel Core i3-8100（4C/4T @ 3.60 GHz）、
16 GiB 内存、Debian 13、**Linux 6.12.94+deb13-amd64**、rustc 1.96.0、loopback
对编译的 Go 源站、未经修改的 Xray 26.7.28 客户端。loopback 让服务端、客户端
和源站共享主机 CPU；这些数字描述的是实现成本，绝不是互联网吞吐。冻结的
v1.0.0 发布对比矩阵见
[benchmarks.zh-CN.md](benchmarks.md)。v1.6.0、v1.5.1 与 v1.5.0 的证据在下面紧随的
章节中，v1.0.0 表格作为该版本的历史发布测量保持不变。

## 上传缓冲所有权实验

双记录上传实验 `b436d294` 降低了观测到的上传 CPU 成本，却分别保留了扩大的本地与 TLS 缓冲。
[匹配诊断](../../benchmarks/evidence/releases/v2.3.0/client-paired-upload-b436d29/archive-manifest.json)
完成 14,040 个成功请求；三个对照块不能建立置信区间。
[上传后驻留内存对照](../../benchmarks/evidence/releases/v2.3.0/client-paired-upload-memory-b436d29/assessment.json)
显示，128 个连接的匿名内存为 15,648-15,724 KiB，`1c1930f` 为 10,328-10,480 KiB。
九轮测试的文件描述符均恢复，但这不能抵消额外保留的缓冲。
[ADR 0066](../adr/0066-reject-duplicated-upload-storage.md) 拒绝该布局。
当前 TCP 上传复用连接所有的一份缓冲，依次用于本地输入、Vision 原位装配与既有 TLS 加密。
字节一致性和取消测试验证所有权；最终源码仍须重新测量性能与驻留内存。
被拒绝的实验不构成发布资格。

## 原生浏览器客户端：开发版本性能验证

以下对比绑定候选 `2fb3076`，二进制 SHA-256 为
`801c4d8d3a9de87277e6f9c2d1055733ea70c092c09ee99c6473ccaf29d0e862`，
采集器为 `38abe32`。环境为 Rust 1.99.1、i5-1240P 逻辑 CPU 0,2,4,6、
不变的 governor 与资源限制，以及独立 loopback 网络命名空间。这些是开发版本
测量，不是最终发布资格或 WAN 吞吐证明。比值均为候选/基线，区间为采集器的
95% block bootstrap；早期失败和取消的实验仍保留。

### 预留上传缓冲区的完整定频比较

候选 `0c5b1dc` 与可工作的 Chrome 基线 `d72abc2` 完成 20 组 ABBA（80 个槽位），
每单元 5 个样本，并发度 1/8/32/64，覆盖全部五种 16-MiB 流量形态。
固定采集器为 `38abe32`，共用服务端为 `c02e488`，两组均在 CPU 0/2/4/6
使用相同的 2.4-GHz 策略。8,000 个数据批次（252,000 个完整性验证请求）和
1,600 个建连批次均无失败。周期主机观测未检测到编译器，采样后所有修改的
频率策略均精确恢复。

40 项数据 CPU/速率区间及 16 项建连 CPU/速率/p50/p99 区间全部满足原有界限：
CPU 与 p50 不超过 1.01，速率不低于 0.99，建连 p99 不超过 1.02。
下表为候选/基线比值，括号内为已验证采集器给出的 95% 分组自举区间。

| 形态与并发度 | CPU/GiB 比值 | 吞吐率比值 |
| --- | --- | --- |
| direct-upload, c1 | 0.9872 (0.9748, 0.9935) | 6.2562 (6.2300, 6.2763) |
| direct-download, c1 | 0.9162 (0.9094, 0.9230) | 4.9782 (4.9750, 4.9820) |
| framed-upload, c1 | 0.8057 (0.7941, 0.8097) | 6.9135 (6.9069, 6.9365) |
| framed-download, c1 | 0.9848 (0.9765, 0.9925) | 4.9376 (4.9309, 4.9431) |
| bidi, c1 | 0.7498 (0.7418, 0.7541) | 4.2705 (3.9762, 4.6528) |
| direct-upload, c64 | 0.7293 (0.7263, 0.7327) | 1.0860 (1.0824, 1.0888) |
| direct-download, c64 | 0.8287 (0.8243, 0.8337) | 1.0712 (1.0653, 1.0750) |
| framed-upload, c64 | 0.8204 (0.8103, 0.8249) | 1.0885 (1.0831, 1.0948) |
| framed-download, c64 | 0.9756 (0.9656, 0.9843) | 1.0702 (1.0664, 1.0788) |
| bidi, c64 | 0.7732 (0.7718, 0.7756) | 1.0780 (1.0752, 1.0806) |

[全部单元、原始样本、逐文件哈希与二进制身份](../../benchmarks/evidence/releases/v2.3.0/client-data-fixed-frequency-0c5b1dc/archive-manifest.json)
均已保留，包括中间并发度。数据工作负载包含连接建立；低并发速率的大幅变化
也包含基线套接字/握手延迟，并非仅为批量记录处理收益。这些结果仅证明对应源码
在本地定频条件下的比较，不代表 WAN、任意硬件、数据传输 p99，或后续 XUDP
修改的资格验证。早期失败证据独立保留，未合并样本或放宽阈值。最终 main 的
Native/Frozen 与安装包验证仍为必要条件。

### 相同 Chrome 指纹的数据传输

基线 `d72abc2` 与候选 `2fb3076` 均使用 Chrome 156.0.8078.74，固定服务端
为 `c02e488`。12 个平衡 ABBA 区块包含 48 个槽位、960 个成功负载批次
（30,240 次请求，每次 16 MiB），覆盖并发 1、8、32、64，以及 Direct 上传/下载、分帧上传/下载和双向
流量。全部 40 项 CPU/GiB 与吞吐置信区间通过预先声明的 1% 非回退门槛。
并发 64 的结果如下：

| 场景 | CPU/GiB 比值（95% 区间） | 吞吐比值（95% 区间） |
| --- | --- | --- |
| Direct 上传 | 0.8473 (0.8364, 0.8588) | 1.0496 (1.0439, 1.0643) |
| Direct 下载 | 0.9934 (0.9863, 0.9978) | 1.0554 (1.0334, 1.0614) |
| 分帧上传 | 0.9775 (0.9128, 1.0087) | 1.0605 (1.0280, 1.0735) |
| 分帧下载 | 0.9762 (0.9728, 0.9797) | 1.0781 (1.0739, 1.0848) |
| 双向 | 0.9471 (0.9298, 0.9562) | 1.0181 (1.0093, 1.0265) |

分帧上传通过非回退，但区间不能证明 CPU 改善。测量包含建连，不能单独证明
AEAD 成本或数据 p99 验收。修正后的源站在两端均响应 HTTP 100 Continue；
早期上传吞吐包含 curl 等待时间，不能直接横向比较。
[全部场景、原始样本及验证过的归档成员](../../benchmarks/evidence/releases/v2.3.0/client-data-ab-d72-2fb3076/archive-manifest.json)
保留成功对比。原始 `eb91df6` 客户端在 Direct HTTPS 预检中出现 unexpected
EOF，其[失败证据](../../benchmarks/evidence/releases/v2.3.0/client-data-ab-d72-acbe/original-baseline-preflight/failure.json)
保持原样；`d72abc2` 是具有正确统一 TLS I/O 与半关闭行为的工作基线。

### 原始客户端及服务端基线

原始固定指纹客户端 `eb91df6` 与当前 Chrome 在 12 个 ABBA 区块中完成
73,728 次连接，零失败。四档并发均通过 CPU/吞吐/p50 的 1% 与 p99 的 2%
非回退门槛。吞吐比值从并发 64 的 4.069 到并发 1 的 94.955；CPU 比值范围
为 0.1497 至 0.8888。低并发的大幅变化来自旧 socket 策略，不能解释为密码
算法加速。在持有 128 条连接时，每连接额外匿名驻留内存中位数为 30.52 与
38.27 KiB。当前统一 TLS 读取器保留取消安全的缓冲区，旧读取器则逐记录分配
和复制。全部 48 个槽位在两秒回收检查点恢复初始 FD 数。驻留内存不是分配次数，
也不是长期无泄漏证明。
[原始客户端证据](../../benchmarks/evidence/releases/v2.3.0/client-original-setup-2fb3076/archive-manifest.json)
与相同指纹的中间实现基线对比分开保存。

上述持有阶段的绝对匿名内存为 10,012 与 9,790 KiB。原始实现在该阶段开始时
已有更多分配器驻留，因此仅凭增量比值不能认定总内存回退。

后续 `119b37d` 实验将初始输出容量缩小到 8 KiB。
[建连及资源对照](../../benchmarks/evidence/releases/v2.3.0/client-original-setup-119b37d/archive-manifest.json)
通过建连门槛；持有阶段绝对匿名内存为 10,164 与 8,744 KiB，回收后为 9,764
与 8,692 KiB。相对建连压力后静置基线的每连接增量为 31.06 与 32.91 KiB，
这些数据不是分配器字节数或分配次数。
其[数据对照失败](../../benchmarks/evidence/releases/v2.3.0/client-data-ab-d72-119b37d/archive-manifest.json)：
7 项失败、2 项未解决。Direct 切换后仍保留较小的 socket 读取容量，导致高并发
下载 CPU 增加约 25–30%；分帧下载没有同样回退。

后续 `6455589` 在 Direct 切换时一次性提升容量。
其[16 区块、每单元三个样本的对照](../../benchmarks/evidence/releases/v2.3.0/client-data-ab-d72-6455589/archive-manifest.json)
完成 3,840 个批次、120,960 次请求，零错误。Direct 下载 CPU 通过，但并发 64
的双向吞吐失败：比值为 0.9754，95% 区间为 [0.9592, 0.9885]，低于 0.99
下限。其余 39 项通过。两种缩小容量方案均被否决；客户端依据
[ADR 0064](../adr/0064-retain-full-client-delivery-capacity.md) 保留完整的 16 KiB 初始交付容量。

恢复完整容量的 [`7e4d89d` 对照](../../benchmarks/evidence/releases/v2.3.0/client-data-ab-d72-7e4d89d/archive-manifest.json)
同样完成 3,840 个批次、120,960 次请求，零功能错误，但并发 64 双向吞吐仍失败：
比值 0.9732，区间 [0.9659, 0.9872]。37 项通过；并发 32 双向吞吐与并发 64
分帧上传 CPU 的区间未决。其完整可执行代码段与 `2fb3076` 相同，但较早的成功
对照不能覆盖本次失败。仅恢复容量不足以证明数据路径无回退。

独立的[三组 PMU 诊断](../../benchmarks/evidence/releases/v2.3.0/client-bidi-hotspot-7e4d89d/archive-manifest.json)
观察并发 64 双向预热及三个 64 MiB 样本期间已有的客户端和服务端线程。
客户端发送调用降至基线的 0.502、指令数为 0.973、周期数为 0.938，上下文切换
则升至 1.129。这些区块比值中位数支持进一步检查合并写入减少的调度工作，但
不能证明因果关系。带探针的计时不作为验收；原始计数、帧指针采样以及被否决的
首次控制器调用均保留，不采集负载内容或原始用户栈。

[`234c38d` 的协作预算实验](../../benchmarks/evidence/releases/v2.3.0/client-budget-diagnostic-234c38d/archive-manifest.json)
为合并的第二个帧补计一次调度预算。三个区块的并发 64 诊断完成 180 个批次、
13,824 次请求，但相对 `7e4d89d` 的双向吞吐比值分别为 0.9975、0.9087、0.9702。
区块数量不足以形成验收级区间；目标场景没有重复收益，因此删除额外预算计数。
这些诊断点估计不作为统计上已确定的回退结论。

[`04a1dc5` 的 32 KiB Direct 窗口诊断](../../benchmarks/evidence/releases/v2.3.0/client-direct-window-diagnostic-04a1dc5/archive-manifest.json)
保留 16 KiB 初始交付容量，仅在认证后的 Direct 切换时预留两条记录的交付窗口。
相对 `7e4d89d`，三个双向吞吐区块比值为 1.0203、1.0719、1.0198，CPU/GiB
中位比值为 0.8658；Direct 下载吞吐与 CPU 中位比值为 1.0370、0.8625。
这些是值得继续验证的诊断观察，不是相对 `d72abc2` 的完整资格或验收级区间。

[预先声明的高并发补测](../../benchmarks/evidence/releases/v2.3.0/client-data-precision-c64-1c1930f/archive-manifest.json)
采用 20 个 ABBA 区块，每个单元 9 个样本，保留并发 64 的全部五种负载。
276,480 次数据请求全部成功。10 项指标中 9 项通过，但双向吞吐仍无法判定：
比值 1.0850，95% 区间 0.9764-1.1642。分帧上传 CPU 比值为 0.9180
（0.8182-1.0061），本次通过。补测不与此前不同并发安排的样本合并，
也不构成发布通过证据。最初请求的 32 区块运行在开始测量前被采集器拒绝；
该调用失败已保留，随后才预先声明并执行修正后的 20 区块方案。
未修改采集器限制或验收阈值。

[带主机监测的空闲环境复测](../../benchmarks/evidence/releases/v2.3.0/client-data-idle-c64-1c1930f/archive-manifest.json)
完整保留另一轮 20 区块、每单元 9 样本的 c64 对照，不与此前样本合并。
276,480 次数据请求全部成功，周期监测没有发现编译进程。九项指标通过。
双向吞吐本次通过，比值为 1.0554（1.0200-1.0785），但分帧上传 CPU
仍无法判定，为 1.0140（0.9978-1.0500）。此前通过的分帧上传区间不能
替换本次未定结果，因此仍不构成发布验收。主机观测已保留；周期编译检测
不证明物理 CPU 独占，也不证明历史波动的原因。

[分帧上传诊断](../../benchmarks/evidence/releases/v2.3.0/client-framed-upload-hotspot-1c1930f/archive-manifest.json)
使用三个平衡 ABBA 区块、c64 和 64 MiB 负载。客户端周期、指令、发送调用
比值中位数分别为 0.9683、0.9165 和 0.3413；服务器周期与指令比值为
0.9580 和 0.8957。客户端 task-clock 区块比值为 1.0553、0.9495、0.9631。
各槽客户端周期/task-clock 的有效频率估计从 2.53 到 3.42 GHz 变化。
这些观测支持下一轮匹配测量控制频率，但不证明历史波动的原因，也不构成
验收通过。带剖析开销的时间只用于诊断。原始计数器与剖析文件已保留；
选取的常规报告正常解码且无丢失样本，但一次仅输出文件头的命令报告事件
元数据警告。不根据已剥离符号的可执行文件声称应用函数热点结论。

[固定频率完整对照](../../benchmarks/evidence/releases/v2.3.0/client-data-fixed-frequency-1c1930f/archive-manifest.json)
采用 20 个 ABBA 区块、每单元五个样本，覆盖全部五种 16 MiB 负载以及
1/8/32/64 并发。两侧使用相同的 2.4 GHz P 核策略，结束后全部 CPU
策略字段精确恢复。252,000 次数据请求全部成功。结果为 38 项通过、
一项失败、一项未定，不构成验收。Direct 上传 c1 CPU 为 1.0197
（1.0116-1.0371），超过 1% 上限；分帧上传 c1 CPU 为 1.0104
（1.0046-1.0162），仍未定。c64 的十项指标全部通过，包括分帧上传
CPU 0.9630（0.9537-0.9728）与双向吞吐 1.0444（1.0421-1.0486）。
此前通过的 c1 结果不覆盖本次失败。失败的预检与全部原始样本均已保留。

[叶采样映射](../../benchmarks/evidence/releases/v2.3.0/client-framed-upload-hotspot-1c1930f/candidate-symbol-leaves.json)
使用记录的精确 mmap 与代码段字节、段地址一致的符号副本。在该单个 c64
诊断客户端槽中，74.25% 的采样周期位于内核，13.46% 位于 AES-GCM 汇编。
这支持调查本地读取系统调用的摊销，但不证明低并发回退的根因，也不构成
性能验收。

[`1c1930f` 的完整对照](../../benchmarks/evidence/releases/v2.3.0/client-data-ab-d72-1c1930f/archive-manifest.json)
使用同一 32 KiB Direct 窗口实现与 `d72abc2` 比较：16 个 ABBA 区块、每格三个
样本，共 3,840 个批次、120,960 次请求，零负载错误。38 项通过，两项未决。
并发 64 双向吞吐为 0.9865 [0.9535, 1.0009]，不能证明满足 0.99 下限；分帧上传
CPU/GiB 为 0.9918 [0.9736, 1.0271]，不能证明满足 1.01 上限。双向 CPU 通过，
比值为 0.9062 [0.9022, 0.9513]；Direct 下载 CPU 为 0.8628 [0.8598, 0.8659]，
吞吐为 1.0665 [1.0598, 1.0715]。CPU 节省不能豁免吞吐不确定性。此处双向指
分别并发运行上传和下载连接，不是同一 socket 的两个方向。两项未决阻止性能
验收，须依据现有契约增加测量精度。
[本地检查与机器代码核验](../../benchmarks/evidence/releases/v2.3.0/client-qualification-1c1930f/scope.json)
保留完整 19 阶段通过结果、此前的瞬态执行失败，以及三个 stock Xray 26.10.29
UDP 入站补测的通过结果和精确身份。

独立的[驻留内存诊断](../../benchmarks/evidence/releases/v2.3.0/client-direct-memory-04a1dc5/summary.json)
对每个二进制轮换运行三次，持有 128 条验证过证书的 TLS 1.3 HTTPS 长连接，
每条连接两次校验精确的 1 MiB 响应。全部 2,304 次响应正确，九次进程均恢复
初始 FD 数。持有阶段匿名驻留内存中位数为：`d72abc2` 11,248 KiB、
`7e4d89d` 6,060 KiB、`04a1dc5` 8,236 KiB；关闭后分别为 9,164、5,836、
7,328 KiB。较大的 Direct 窗口相对 `7e4d89d` 有真实容量成本，但本负载仍低于
工作基线 `d72abc2`，初始分帧容量不变。这些是驻留观察，不是分配次数、长期
无泄漏证明或计时验收。

针对 `6455589` 的 [Heaptrack 诊断](../../benchmarks/evidence/releases/v2.3.0/client-allocations-6455589/archive-manifest.json)
使用三轮零连接及 128 连接对照，全部 1,152 次已认证负载连接成功。扣除启动基线后，
每连接分配调用次数为原始客户端 91.16–91.33、Chrome 88、Firefox 87–87.01。
十秒启动至停止间隔包含分析器启动时间，实际插桩运行时长保留在报告中。插桩耗时、
RSS 和退出时仍存活的分配不构成性能或泄漏结论，也不能据此认定被否决候选或
恢复容量后的策略已通过资格验证。

固定未经修改的 Xray 26.10.29 后，原始与当前服务端在 20 个 ABBA 区块中
完成 860,160 次连接，零失败。各并发吞吐区间及汇总服务端每连接 CPU 通过
1% 非回退；CPU 比值为 0.9994 (0.9987, 1.0027)。采集器保留原始服务端
延迟样本，但不汇总其 p99 区间，因此此结果不证明服务端尾延迟验收。
[服务端证据](../../benchmarks/evidence/releases/v2.3.0/server-original-setup-2fb3076/archive-manifest.json)
不能替代 Native 或 Frozen 资格检查。

### Firefox 指纹成本

在同一 `2fb3076` 二进制上，Chrome 与 Firefox 在 12 个 ABBA 区块中完成
73,728 次连接，零失败。并发 1、8、32、64 的 Firefox/Chrome CPU 比值分别
为 1.437、1.450、1.448、1.441；吞吐比值为 0.792、0.858、0.874、0.876。
这是当前实现的实测指纹成本，不是实现回退，也不表示全部差异都不可避免。
Firefox 所需的有效 P-256 份额没有为了改善数字而省略。
[指纹成本证据](../../benchmarks/evidence/releases/v2.3.0/client-profile-cost-2fb3076/archive-manifest.json)
保留全部区间与二进制身份。

## 原生浏览器客户端：中间版本连接建立实测变化

同指纹实现对比的两端均使用 Chrome 156.0.8078.74：基线 `d72abc2`、候选
`acbe49c`，固定服务端为 `c02e488`。测量对象是 socket、缓冲区及连接生命周期
变更，不是原始发布版本对比或最终发布验收。冻结采集器为 `7163414`，工具链为
Rust 1.99.1。在 Intel i5-1240P 上，各进程共享四个物理 P 核（逻辑 CPU
0,2,4,6），不修改 CPU governor 和资源限制。独立 loopback 网络命名空间将连接
周转与宿主 conntrack 表隔离；采集器和产品进程均以 UID 1000 运行。

20 组平衡 ABBA 包含 80 个槽位、960 个样本，每个样本建立 128 条连接，没有失败。
下表为候选/基线比值中位数及 95% block-bootstrap 区间，各并发档位独立评估。
CPU 为归属于客户端的每连接调度器执行时间。

| 并发 | 建连速率比值（95% 区间） | CPU 比值（95% 区间） | p99 比值（95% 区间） |
| --- | --- | --- | --- |
| 1 | 95.597 (94.975, 95.947) | 0.1341 (0.1325, 0.1345) | 0.0121 (0.0119, 0.0125) |
| 8 | 27.280 (27.170, 27.366) | 0.2940 (0.2910, 0.2960) | 0.0548 (0.0542, 0.0555) |
| 32 | 7.722 (7.606, 7.868) | 0.5119 (0.5031, 0.5158) | 0.1842 (0.1815, 0.1898) |
| 64 | 4.094 (4.002, 4.115) | 0.7910 (0.7825, 0.7942) | 0.3216 (0.3104, 0.3372) |

并发一时，建连延迟中位数从约 45.4 ms 降至 0.466 ms。该负载暴露了早期客户端
的 socket 策略成本，不能解释为密码学原语或互联网吞吐提升。保持 128 条连接时，
每连接匿名驻留内存增量中位数从 92.59 KiB 降至 38.13 KiB。所有槽位在观测到的
关闭两秒检查点恢复初始 FD 数量。驻留内存不是分配次数，也不能证明长期无泄漏。

[原始样本、二进制身份、命令与校验和](../../benchmarks/evidence/releases/v2.3.0/client-setup-ab-d72-acbe-isolated/archive-manifest.json)
保留了全部槽位。此前隔离 A/A 控制完成 860,160 条连接且无失败，CPU 和建连速率
区间落在 1% 内，但两项 p99 区间未能判定 2% 等价性，其
[保留评估](../../benchmarks/evidence/releases/v2.3.0/client-setup-isolated-acbe49c/archive-manifest.json)
仍明确标记未解决。这些结果仅构成中间实现的建连对比，不能证明 Firefox 成本、
数据吞吐、WAN 行为或最终源码验收。

## v2 的密码学实现与小型 KVM 运行时

v2 的生产密码学实现见[实现清单](development/crypto-providers.md)。自有协议的
X25519 已归入 `rr-crypto`；AWS-LC 和 x25519-dalek 只保留为开发期 oracle。
历史 AWS-LC 测量的二进制增量不代表最终 v2 产物。

[Issue #219](https://github.com/jacek4yang/rust-reality/issues/219) 的本地 KVM
测量表明，自动使用两个 Tokio worker 会增加建立连接的 CPU 成本，但在并发八时
提升吞吐量。v2 保持自动选择，不增加未经独立验证的 worker 数量配置项。
[ADR 0029](../adr/0029-retain-automatic-runtime-worker-selection.md) 记录了这个取舍；
Intel 虚拟机数据不代表 AMD Zen 生产性能。

## v1.7 开发证据：已认证 cover TCP 预热

第一阶段的 cover 时延优化仍以真实 TLS cover 为权威，只把 TCP 三次握手移入有界
后台池。受控单边 veth/netem 运行对 cover 链路施加实测 50 ms RTT，而客户端与
服务端 loopback 路径保持不变。三组平衡 ABBA block 将不可变的功能前 main
二进制（`6cff6b7`，SHA-256 `e92ac308…ffd94`）与候选 `aaf6a25`
（SHA-256 `be02eb84…096e46`）比较，保留 24 个原始样本且零失败。候选/基线
setup-rate 中位比值在 c1 为 1.9297（95% block-bootstrap 1.9288–1.9299），
c8 为 1.8402（1.7676–1.8943）。因此 warm hit 消除一个 cover TCP RTT；当前
cover ClientHello 到 flight 的 RTT 仍然存在。

每个被测连接的服务端 task-clock 为基线的 0.9929×（95% 区间
0.9926–1.0027），指令数中位约低 0.44%。由于 speculative replacement connect
与当前 cover transaction 重叠，context switch 仍约高 5.4%，但已从被否决的
10 Hz controller 约 +18.5% 大幅下降。聚焦 `strace` ABBA 只跟踪 `read`、
`recvfrom`、`recvmsg`，没有发现候选 syscall 数膨胀（每个 slot 约
2,775–2,790 次），因此排除了被动 stale-socket 检查是 CPU 根因的假设。

聚合池计数包含刻意不阻塞启动的 warmup 与 c1 到 c8 的 burst 转换：864 次
checkout 中 834 次命中（96.53%）；每个候选 slot 有 4–7 次 cold fallback，
没有 stale discard 或失败样本。这不是 99.9% 稳态声明。池没有排队用户流并能
恢复，但数学意义上的瞬时负载跃迁仍可超过当前 ready 存量。全部原始证据及失败
controller 实验保存在仓库外的
`artifacts/release-train/v1.7.0/cover-warm-pool/`。本阶段尚未启用 prebuilt
cover profile；已认证 cache miss 仍取得真实 cover TLS flight。

## v1.7 开发证据：已认证 prebuilt cover profile

第二阶段把第一阶段保留为精确回退路径，但允许已经通过 REALITY 认证和 replay
reservation 的连接使用由四次一致的受控 probe 生成的不可变 profile。profile
不含 server random、临时私钥、traffic secret、证书、Finished 消息或 record
sequence。未知、过期、不稳定或无法精确表示的 ClientHello class 均使用真实
cover；未认证流量和 replay 从不查询 cache。

受控本地 Go/OpenSSL cover 位于单边 veth/netem 后，client/server 路径不施加
损伤。每个 cell 保留三组平衡 ABBA block、精确载荷校验、原始样本、二进制身份、
主机独占锁和服务端 `perf stat` 计数。下表在并发一时比较 cold live cover 与已
验证 prebuilt profile：

| cover RTT | cold p50 | prebuilt p50 | cold/prebuilt setup rate | prebuilt/cold 每连接 CPU |
|---:|---:|---:|---:|---:|
| 1 ms | 5.765 ms | 1.740 ms | 3.2352（95% bootstrap 3.2342–3.2594） | 0.8629（0.8584–0.8769） |
| 10 ms | 24.015 ms | 1.752 ms | 13.0246（12.9824–13.0270） | 0.8432（0.8373–0.8688） |
| 50 ms | 104.081 ms | 1.754 ms | 56.3245（56.2386–57.1053） | 0.8845（0.8605–0.8930） |
| 100 ms | 204.114 ms | 1.766 ms | 107.3951（107.3693–108.0402） | 0.8130（0.7954–0.8166） |
| 200 ms | 404.171 ms | 1.767 ms | 212.5548（211.3442–213.1219） | 0.8021（0.8010–0.8127） |

prebuilt p50 在 1.74–1.77 ms 内基本不随 RTT 变化，而 cold p50 约随两个 cover
RTT 增长，这是消除 RTT 的核心证据。在 50 ms、c8 时 setup rate 为 cold 的
18.5491×（95% 区间 17.7258–19.2288）。另一次 warm-live 对 prebuilt 运行把
第二个 RTT 单独隔离出来：prebuilt 在 c1 为 28.9731×，c8 为 9.9656×，每连接
CPU 为 warm-live 的 0.8551×。所有样本的载荷完整性均通过。

聚合计数刻意包含非阻塞启动和 profile 预处理，因此实测 profile hit ratio 为
81.67%–97.92%；这里不把它表述成 99.9% 稳态结论。每个候选 slot 都恰好发布
四个保守的 Chrome class profile，没有 profile disagreement 或 collection
failure。顺序 collector 和会重复排队正在收集 class 的 controller 均被否决：
前者串行暴露网络时延，后者造成多余 refresh。保留实现由一个 controller task
并发执行四个有界 probe，并合并正在收集 class 的重复需求。

不可变 Phase-A 基线为提交 `2e09e6e`，二进制 SHA-256
`f541b02684d7a2fa4a9c97423a30b9651af458dcec3fbd30e53c6e76fbf45787`。
实测运行时候选为提交 `8464371`，SHA-256
`c893fbc7a94de996346aa5e22691f14385ea3064312f7cadad2d4cd6b0a23c13`；
50/200 ms 复测使用源码 `5540152`，SHA-256
`84d6c317c16bfb00cc186c2b649aa9b6df776120a9ec34ff1b5911e9075d934c`，
其唯一新增改动是 benchmark harness 中按 RTT 推导的 readiness timeout。资源
优先级自审修复后，50 ms 以源码 `a1c5aec`、二进制 SHA-256
`dcef737d0445f0a8c5190bc67a02d2e62a5cf0fcd1771a308a298b40b4516134`
重新测量；上述 c1/c8 和 CPU 收益保持，24/24 个样本有效。原始数据和被否决实验
保存在仓库外的
`artifacts/release-train/v1.7.0/cover-profiles/`。这些三组 block 的聚焦运行
证明了幅度大且无歧义的机制收益；仓库更长的正式发布评估器仍保留为 release
门禁，本文不把它改称为已通过。

证据覆盖稳定、单模式的本地 cover 和 Xray Chrome 133 ClientHello family。
多模式 cover、无法识别的 encrypted extension、PSK/resumption 和罕见的未收集
ClientHello class 会有意留在 warm-live 路径。这是保守的已验证 class 优化，
不是对所有 TLS 行为都完全相同的声明。

## TCP 下载启动阶段

Linux 公共 Vision 入口可在 BBR 下载积压时[短暂调节发送速度](../adr/0100-bound-bbr-download-startup.md)。
发送端依据本连接的确认速率和交付速率作出判断。套接字已有发送速率上限、
使用其他拥塞控制算法，或中继已管理 Handoff 落地下载队列时，均不启用该策略。
私有链路沿用原有的队列策略。

[本地对照测试](../../benchmarks/evidence/vision-download-startup.json)使用原版 Xray 26.12.22 客户端、
40 ms RTT 和 100 Mbit/s 带宽。每个服务端各测三轮。忙时 WSS P95 的中位数从
117 ms 降到 76 ms。在下载 64 MiB 文件时并发发出八个短请求，首个正文字节的
中位等待时间从 243 ms 降到 212 ms。两版下载速度均约为 10.73 MiB/s。
短请求结果在各轮之间有波动。

在 LANDING 上试用同一策略时，固定带宽下的 WSS 延迟有所下降，但带宽短暂上升
后回落时，五组对照中有四组的并发网页变慢。带宽骤降时，共享队列仍可能带来
明显延迟。

## v2.6.0 发布证据

[本地对照测试](benchmarks.md#v260-发布对比证据)使用原版 Xray、TCP Handoff
和 100 ms 私跳往返时延。下表箭头从 v2.5.1 指向 v2.6.0 功能构建。
末列为下载期间 140 条 WebSocket 回声中超过 200 ms 的数量。

| Mbit/s | MiB/s | 网页正文首字节中位数，ms | WSS 中位数，ms | WSS p95，ms | 超过 200 ms |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 25 | 2.50 → 2.46 | 552.64 → 321.19 | 136.61 → 142.21 | 298.69 → 298.38 | 25 → 25 |
| 50 | 4.94 → 5.05 | 512.15 → 293.99 | 120.95 → 125.56 | 300.57 → 300.19 | 20 → 20 |
| 100 | 9.94 → 10.06 | 865.44 → 272.39 | 259.52 → 113.90 | 299.01 → 300.33 | 123 → 25 |
| 150 | 14.88 → 14.97 | 630.84 → 357.07 | 176.55 → 140.94 | 203.78 → 171.86 | 20 → 4 |
| 200 | 19.71 → 19.84 | 565.26 → 320.56 | 135.68 → 127.60 | 152.92 → 149.22 | 0 → 0 |
| 300 | 23.53 → 29.49 | 455.71 → 301.00 | 109.64 → 124.50 | 123.95 → 141.53 | 0 → 0 |

下表为独立的 64 MiB 下载，依次列出 v2.4.2、v2.5.1 和本次功能构建。
每个数值汇总六轮测试，三版轮换顺序。

| 链路 | MiB/s | 两端代理 CPU 合计，ms/MiB |
| --- | ---: | ---: |
| 100 Mbit/s | 10.07 → 10.08 → 10.08 | 5.37 → 5.26 → 4.35 |
| 不限速 | 20.15 → 20.33 → 31.82 | 2.74 → 3.20 → 2.15 |

在 25 Mbit/s 下每版另测 12 轮，结果为 2.50 → 2.54 MiB/s，
两组测试的微小差异方向相反。100 Mbit/s 下，回声中位数下降，
但第 95 百分位延迟仍约为 300 ms。150 Mbit/s 下，最慢的一次回声耗时增加
（207.0 ms → 222.5 ms）。300 Mbit/s 下，下载吞吐提高 25.3%，
WSS 的第 95 百分位延迟增加 17.6 ms。

[发送端调整](../adr/0096-adjust-handoff-download-queues.md)在提高下载吞吐时，
可能增加交互延迟或 CPU 开销。下载启动阶段仍可能拖慢并发请求。
本地测试无法预测真实广域网、无中断切换或整月运行的表现。

## v2.5.1 发布证据

在[本地 Handoff 对照测试](benchmarks.md#v251-发布对比证据)中，恰好在空闲连接
到期时发出的 48 次请求在 v2.5.1 中全部命中预连接，v2.5.0 在同一时段命中 0 次。
RTT 为 100 ms 时，收到首个正文字节的时间中位数从 205 ms 降至 105 ms。
RTT 为 200 ms 时，从 405 ms 降至 205 ms。到期前、到期后及关闭预连接时，
各组中位数差异都小于 1 ms。[提前续接](../adr/0083-renew-the-warm-tcp-reserve-before-expiry.md)
需要短暂容纳新旧连接。命中已验证的预建握手配置时，会跳过实时伪装站连接。

当 ClientFinished 前有兼容用的 ChangeCipherSpec 时，服务端复用记录缓冲区和计时器。
这一段读取与验证的内存分配从 4 次降至 2 次。没有 ChangeCipherSpec 时仍为 2 次。

## v2.5.0 发布证据

v2.5.0 的 Handoff 将等待相同 DNS 结果的数据报分组，并限制[每个会话和监听器的排队量](../adr/0082-bound-handoff-dns-by-target-and-bytes.md)。
客户端复用握手缓冲区，收到 Vision End 后一次最多交付四条已就绪的 TCP 记录。
服务端的大流量上行缓冲区现在可以容纳四条完整记录。
[PR #551](https://github.com/jacek4yang/rust-reality/pull/551) 记录了同一台主机上开发版本的回环对比结果，
包括 Handoff 下载时 LINE 的 CPU 开销增加，以及高并发建连的尾延迟上升。
下方 Xray 对比表保留历史数据。

## v2.4.2 发布证据

v2.4.2 复用 NXR UDP 帧缓冲区。Handoff UDP 的每个出口接收缓冲区比
XUDP 载荷上限多留一个字节，用于识别超长回包。LANDING 检查空闲会话时无需复制会话表。
使用 glibc 的构建在突发连接回落后，由资源监控器请求分配器释放空闲堆页，
详见 [ADR 0072](../adr/0072-glibc-malloc-trim-after-connection-burst.md)。
下方历史测量结果仅适用于各节注明的构建和主机。
本补丁未对吞吐量、延迟或 CPU 用量提出新的性能结论。

## v2.4.1 发布证据

v2.4.1 修复双栈 LINE 上 Direct XUDP 在首个域名目标后丢失全部数据报的问题。本次发布
不保留新的性能测量，也不提出吞吐、延迟或 CPU 主张。功能证据为精确源码上的 Native
资格验证（包括 stock Xray 用例
`stock_xray_dual_stack_domain_udp_after_ip_literals_direct_and_handoff`），以及发布说明
中记录的 Frozen 安装包/虚机结论。回环与隔离虚机结果不代表生产 WAN 行为。

## v2.4.0 发布证据

v2.4.0 将 Handoff XUDP 的 TLS 转交替换为原生加密的 LINE→LANDING UDP 通道，并自动
探测路径 MTU（[ADR 0069](../adr/0069-native-udp-channel-for-handoff-xudp.md)）。本次
发布不保留新的性能测量，也不对该通道提出吞吐、延迟或 CPU 主张。功能证据为精确源码
上的 Native 资格验证（包括经 stock Xray 与 Handoff 的真实 HTTP/3，以及 1280 字节链路
MTU 的网络命名空间用例），以及发布说明中记录的 Frozen 安装包/虚机结论。下方 v2.3.0
测量仍绑定其各自的源码与可执行文件。回环与隔离虚机结果不代表生产 WAN 行为。

## v2.3.0 发布证据

保留的比较明确绑定源码、可执行文件、工作负载和统计范围。
[`76dd5448` 官方安装包比较](../../benchmarks/evidence/releases/v2.3.0/client-data-combined-official-76dd544/performance-assessment.json)
相对固定的官方 `d72abc25` 基线通过全部 56 项受保护客户端指标：20 组 ABBA，
并发度 1/8/32/64，以及五种 16 MiB 流量形态。该候选早于 NXR 帧写入器优化，
不能替代后续源码或最终发布可执行文件的结果。相对 `d72abc25` 的大幅吞吐提升
在 vectored upload 改动之前已存在，不能全部归因于该改动。

[`37391f86` 合并候选官方包](../../benchmarks/evidence/releases/v2.3.0/client-data-official-37391f8/README.md)
在独立的 20 组 ABBA 测量中也通过全部 56 项受保护指标，使用相同基线和阈值。
该候选包含 NXR 帧写入器改动。80 个 slot 全部完成，没有与旧测量合并统计区间。
这仍是指定候选的证据，不替代最终 main 资格验证。

[`76dd5448` 分配与资源诊断](../../benchmarks/evidence/releases/v2.3.0/client-allocation-combined-76dd544/README.md)
保留了测得的取舍：完整生命周期的分配调用次数增加约 1.08%，而跟踪的峰值堆
从 17.88 MB 降至 9.29 MB。插桩内存和时间不作为生产验收指标。独立的非插桩
观测中，80 个 slot 的描述符均恢复；在规定流量之后，每个 slot 按持有连接数
计算的匿名驻留增量中位数为每连接 39 KiB，基线为 82.44 KiB。这是特定负载的
观测，不是冷对象大小，也不能证明长期无泄漏。

[`37391f86` NXR 帧写入器诊断](../../benchmarks/evidence/releases/v2.3.0/nxr-frame-single-buffer/after-37391f8/README.md)
消除了无地址帧每次一次、带地址帧每次两次的临时分配。调用方缓冲区已预留时，
15 种地址和报文大小组合的编码器增量分配均为零。独立的 20 组 ABBA CPU 比较
测得编码器 CPU 降低 1.9%–10.4%。这不表示整个 UDP 会话零分配，也不表示网络
吞吐有同等幅度的提升。帧字节和 MAC 语义保持不变，NXR UDP 仍通过 TCP 承载。

原生浏览器指纹自身的成本与实现回退分开评估。当前 stock Xray 兼容性使用
`tools/fixtures/stock-xray.json` 中的官方固定参考；旧 Xray 表格仍为历史比较。
最终发布要求精确 main 资格验证和实际安装包执行。回环与隔离虚机结果不代表
生产 WAN 行为，也不构成完整浏览器网络行为的等价性证明。

## v2.2.0 发布证据

v2.2.0 保留[生产密码学实现](development/crypto-providers.md)，并将下面的测量保持为
历史证据，不作新的全矩阵 Xray 性能对比主张。Intel LOCAL_KVM 数据支持 ADR 0029
中的小型部署决策，不代表 Zen 生产性能。发布流程将正确性、资源恢复和 canary
结果绑定到实际部署的精确二进制字节。

## v1.9.0 发布证据

对比对象：Xray-core 26.7.28（commit `5ca6f4b`、go1.26.0、二进制 SHA-256
`23d228d7…04c5268`）。 v1.9.0 是配置与文档发布。它的性能主张是**中性**，而这个主张的依据是
"改了什么"，不是一次新的测量活动。

没有数据路径被修改。本次发布中的模块拆分挪动的是冷控制面——启动、代次发布、热更新、
监听器监管，以及策略推导——全部发生在同一个 crate 内部；没有函数跨越 crate 边界，
没有派发变成动态派发，也没有任何连接会经过的签名发生变化。

有两处改动触及每连接路径，而且两处都在减少工作：

- `network` 和 `inboundTag` 这两个路由条件，对这个服务端接受的任何配置来说都恒为真。
  它们连同求值守卫一起被删除，所以一次路由决策求值的谓词严格更少。
- 有效策略不再被写回配置对象，因此重载不再重新推导并重新比较它。那属于控制面而不是
  数据路径，但这正是重载比较现在变成结构性比较的原因。

被移除的基准输入在取值上是等价的：`StartupPlan::derive` 去掉了 `Probes` 参数，而每个
调用方传的都是 `Probes::default()`，它喂给的算术在那个取值下是恒等的——握手池和直连
速率上的 `.max(0)`，以及转发缓冲区的 32 KiB 常量。`runtime/plan/tests.rs` 里的黄金
向量把结果钉住了。

凡是需要测量才能成立的主张，本次一概不作。这次发布没有跑 v1.8.0 跑过的四门禁
`cargo dev perf evaluate` 活动，因为没有任何待判定的数据路径改动。

## v1.8.0 发布证据

v1.8.0 是架构发布：不改变任何 wire 字节、配置结构或部署身份，其性能主张是
**中性**而非提升。

四个独立的正式门禁将 release tier 候选二进制与不可变的已发布 v1.7.0
`linux-x86_64-generic` 资产（SHA-256 `7765a65f…c2e23c03`，解包前已针对发布
`SHA256SUMS` 校验）对比。每个门禁的判定完全交给
`cargo dev perf evaluate`：对平均定向块对数比值做精确单侧配对
符号翻转置换检验，回归族与改进族分别做全局 Holm 校正，族错误率 0.05，每个指标
至少十二个完整 ABBA 块。

| 分阶段改动 | 受保护指标数 | 结论 |
|---|---:|---|
| 会话引擎抽取（`rr-session`） | 并发 1 下 32 项，另有覆盖并发 1/8/32 的 24 项 | PASS，0 回归 |
| 用类型证明不可逆写边界 | 32 | PASS，0 回归 |
| 显式 Tokio 运行时适配层 | 32 | PASS，0 回归 |
| 传输能力边界 | 32 | PASS，0 回归 |

每连接服务端 CPU 是这些改动最可能影响的指标，四个门禁中都落在噪声范围内：
1.0051 [0.9952, 1.0122]、0.9992 [0.9936, 1.0061]、1.0018 [0.9962, 1.0042]、
1.0029 [0.9924, 1.0094]。

代码体积是机械层面的交叉验证。相同编译参数下的 release tier 构建，第一个分阶段
改动的 `.text` 为 6 089 575 字节，其余三个为 6 089 319 字节：写边界改动通过删除
四处 panic 点减少了 256 字节，之后的改动没有新增任何机器码。

本证据的两点局限明确说明而非暗示：这些 leg 覆盖 REALITY setup、fallback、
Vision framed、Vision Direct 与双向传输，**不**覆盖 Handoff 与 NXR——后者需要
独立的[多节点发布资格验证](release-process.md#分层证据)。此外先前的 Xray 对比
头条数据是在 v1.7.0 与 v1.6.1 二进制上测得，这里沿用是因为已正式确立中性，
而非在此重新测量。

[docs/en/operations/memory-audit-v1.8.md](../en/operations/memory-audit-v1.8.md) 记录所有权映射、拷贝台账、分配台账与异步 future
尺寸，包括一处仍存在于 v1.8 的实测重复——因为它的修复未通过受保护路径门禁。

## v1.7.0 发布证据

v1.7.0 组合了已认证 cover TCP 预热、已验证 prebuilt REALITY cover
profile，以及自适应、单次使用的固定对端 TCP 预热。

Handoff、NXR 与 SOCKS5 现在从同一有界自适应 pool 使用单次 checkout 的已建立
TCP。有效命中会从用户流中移除固定对端 TCP 握手，但不会移除协议认证、协议响应
依赖、目标建连或物理传播。Handoff/NXR 每次尝试都生成 fresh authentication
state；LANDING 把零字节 warm socket 保存在独立、有界的 pre-auth idle 阶段，
首字节会启动原有短认证截止时间。

受保护的 Xray-core 26.7.28 对比沿用 v1.6.1 测量基础
（`5ca6f4b`、go1.26.0、二进制 SHA-256 `23d228d7…04c5268`）。下文的
warm transport 受控机制证据是增量证据：unit/loopback integration test
只证明所有权与安全机制，延迟声明只来自优化生产构建。

feature HEAD `90539d3` 的生产构建（二进制 SHA-256
`3e096423…e0800c`、Build ID `12b42d63…153b`）通过了聚焦、fail-closed 的
机制评估。每个 cell 使用 3 个平衡 ABBA block，每条 leg 6 个样本，
每样本 32 条连接，并发 1，丢包 0，以实测 veth/netem RTT 归一化，
并对本地 origin 做逐字节校验。该二进制仍报告发布前 package version
1.6.1，因此这是精确 PR 证据，不是已打标签的 v1.7.0 二进制。数值为
block p50 中位数：

| transport | 实测 RTT | warm p50 | cold p50 | cold − warm | delta / RTT |
|---|---:|---:|---:|---:|---:|
| Handoff | 50.203 ms | 52.458 ms | 102.640 ms | 50.182 ms | 0.9996 |
| NXR | 50.203 ms | 52.328 ms | 102.574 ms | 50.248 ms | 1.0009 |
| SOCKS5 | 50.203 ms | 153.148 ms | 203.287 ms | 50.139 ms | 0.9987 |
| Handoff | 100.200 ms | 102.458 ms | 202.647 ms | 100.190 ms | 0.9999 |
| NXR | 100.200 ms | 102.309 ms | 202.677 ms | 100.368 ms | 1.0017 |
| SOCKS5 | 100.200 ms | 303.155 ms | 403.320 ms | 100.155 ms | 0.9995 |
| Handoff | 200.219 ms | 202.513 ms | 402.644 ms | 200.149 ms | 0.9996 |
| NXR | 200.219 ms | 202.356 ms | 402.640 ms | 200.286 ms | 1.0003 |
| SOCKS5 | 200.219 ms | 603.172 ms | 803.288 ms | 200.111 ms | 0.9995 |

9 个机制 cell、108 条预期 raw record、run contract 和数据质量门禁全部通过；
所有测量流均完成。该结论边界很窄：它证明有效 warm hit 会从关键路径
移除一次固定对端 TCP 握手 RTT。Handoff/NXR 认证、SOCKS5 negotiation 与
CONNECT、目标建连和物理传播仍然存在。原始证据在仓库外的
`artifacts/v1.7.0/mechanism-90539d3/`。

同一个精确二进制还完成了 1 与 10 ms 的补充零丢包 cell：2/2 个 profile、
72/72 条 raw record，且无 flow failure。实测 RTT 为 1.175 ms 时，
cold-minus-warm 中位数为 RTT 的 0.9633--1.0570；实测 10.196 ms 时为
0.9939--1.0036。1 ms 下固定本地处理与 timer 噪声占比明显，因此这些 cell
保留为 data-quality 证据，不纳入正式 performance verdict。原始证据在仓库外的
`artifacts/v1.7.0/low-rtt-diagnostic-90539d3-r1/`。

## v1.6.1 发布证据

v1.6.1 头条保留 v1.6.0 与已发布的 v1.5.1 二进制对比测量，因为 v1.6.1
加固列车不改变生产数据路径；精确 v1.6.1 候选另以已发布 v1.6.0 为门禁基线。
原正式评估器 40 项受保护指标全部
通过、零回归。保留的改动是 512 KiB splice pipe（fallback CPU/GiB 比值
0.953，bootstrap95 [0.925, 0.974]）和 framed 上行批量写入（c32 +5.5%，
源站 write 减少 3.5×）。公开对比对象仍为 Xray-core 26.7.28（`5ca6f4b`，
go1.26.0，二进制 SHA-256 `23d228d7…04c5268`）。完整建连、吞吐、DNS、路由、
RSS、限制、身份与证据路径见
[benchmarks.zh-CN.md](benchmarks.md#v161-发布对比证据)。

## v1.5.1 发布证据

v1.5.1 不含数据平面重设计；它是一次有针对性的成本削减与正确性修复发布，
在同一台主机上与已发布的 v1.5.0 发布二进制（`eda773b`）对比测量，每次
运行都在主机独占锁下串行。正式评估器 40 项受保护指标全部通过、零回归
（`artifacts/v1.5.1/gates/evaluator-report.json`）。

- **增量式握手 transcript 哈希。** REALITY 服务端 flight 现在对 TLS 1.3
  握手 transcript 做增量哈希，不再对不断增长的完整 transcript 重复哈希
  四次；transcript 值与线上输出不变。在发布门禁主机上测得：SHA-256
  compress 自时间从 setup CPU 的 22.0% 降至 13.8%，每建连服务端 CPU 下降
  6.7%（setup ABBA 中位比值 0.933，bootstrap95 [0.930, 0.934]；聚合
  task-clock 602 µs 对 646 µs；被发布评估器判定为统计显著的改进）。
- **惰性逐连接 debug 事件与 `log.output: "none"`。** 逐连接 debug 事件
  （`connection_accepted`、`connection_completed`、`connection_closed`）
  仅在 debug 输出能真正到达所配 sink 时才构造；在 `info` 或更高级别、或
  `log.output: "none"` 时，逐连接日志路径完全不做工作。warn 级的拒绝与
  准入事件保持即时构造，作为运维信号。因此 v1.5.1 对 Xray 的对比能让两侧
  服务器都在 warn 级运行，不存在日志不对称。
- **DNS 缓存标识包含查询类别。** 此前同名的静态配置对端与动态逐会话
  目的地共享一个缓存槽，静态查询可能命中动态条目（反之亦然），静态 TTL
  也可能延长动态答案。现在同一名字的静态与动态条目拥有相互独立的生命
  周期，都计入 `dns.cache.maxEntries`；静态否定结果仍不缓存。
- **DNS 缓存分片经证据否决。** 对单个有界缓存互斥锁重新测量了 1–1024
  并发的同名与异名查询：同名与异名墙钟时间基本相同，CPU 随核数扩展而
  非随自旋增长。该锁不是瓶颈，因此有意保留不分片。
- **对 Xray 的对比。** v1.5.1 对 Xray 26.7.28 的建连速率、吞吐、DNS、
  路由规模与 RSS 测量汇总于
  [benchmarks.zh-CN.md](benchmarks.md#v151-发布对比证据)。

## v1.5 cover flight 与发布证据

v1.5 候选在同一台四核验证主机上与不可变 v1.4 发布二进制比较。setup 测试架
使用两侧对称 warn 日志、三组预热后的平衡 ABBA block、精确二进制哈希，并分别
测量 c1/c8/c32。候选/基线 setup-rate 中位变化及 95% block-bootstrap 区间为：

| 并发 | 中位变化 | 95% 区间 |
|---:|---:|---:|
| 1 | -0.38% | -0.465% 至 +0.170% |
| 8 | +0.26% | -3.368% 至 +2.497% |
| 32 | +0.53% | -1.257% 至 +1.557% |

三个区间都跨越“无差异”。归一化计数器变化为 task-clock -0.768%、instructions
-0.190%、context switches +1.042%；最后一项约为每个 setup 连接 +0.058 次。
单独的当前 `strace` 回合测得候选每连接少 4.0013 次 `recvfrom`。trace 只用作
机制证据，其插桩时间不与未插桩 ABBA 对比。

两轮完整平衡矩阵覆盖双向、Direct 下行/上行、fallback、framed 下行/上行；
每轮均保留 219 个样本且无无效样本。载荷哈希全部通过，且每条 workload 的吞吐
与时延 95% block-bootstrap 区间都跨越“无差异”。Direct 上行的中位比值从首轮
0.9511 反转为次轮 1.1390，证实顺序/主机噪声。因此证据既未发现统计显著的受
保护路径回退，也不支持吞吐胜利声明。同一源码发布 portable 与 x86-64-v3
制品，但 CPU 档位身份本身不作为性能证据。

正式 x86-64-v3 对 portable 运行
`20260812T130000Z-matrix-v3-04285e63-r01` 使用同一源码提交和 feature、不可变
的分档二进制、六组平衡 ABBA block 与 warn 日志。共保留 219 个样本、无无效
样本；portable、v3 和 Xray 护栏分别通过一次精确 64 MiB SHA-256 传输。下表
比值均为 **v3 / portable**（吞吐越高越好；最差请求时延越低越好）：

| 路径 | 吞吐中位比（95% bootstrap） | 最差时延中位比（95% bootstrap） |
|---|---:|---:|
| 双向 | 1.0306（0.9240–1.1118） | 0.9935（0.8477–1.0862） |
| Direct 下行 | 1.0145（0.9820–1.0498） | 0.9906（0.9417–1.0372） |
| Direct 上行 | 0.9682（0.8462–1.1066） | 0.9970（0.8829–1.1871） |
| fallback | 0.9981（0.9280–1.0613） | 0.9795（0.8752–1.0169） |
| framed 下行 | 1.0091（0.9826–1.0278） | 1.0150（0.9996–1.0162） |
| framed 上行 | 1.0058（0.9865–1.0229） | 0.9751（0.9556–1.0074） |

所有吞吐与最差请求时延区间都包含 1，因此本轮没有证明该主机上的 v3 存在统计
可靠优势。可选档仍是面向兼容 CPU 的独立标识构建；它不是放宽 portable 回归
门禁的理由，未来任何 v3 结果也绝不能掩盖 portable 回退。

Xray 26.7.28 互操作门禁在 Microsoft、Google、Fastly 三个公开 cover 以及一个
不发送 CCS 的本地 OpenSSL 3.5.6 cover 上通过；每种情况都验证了精确 1 MiB
SHA-256 传输和 ML-DSA-65 key 兼容。这些门禁证明线正确性，不代表吞吐。

## v1.5.0 DNS、路由与 IPv6 证据

验证主机与方法学注意事项同上（Intel i3-8100、Linux 6.12、loopback/同机；
数字描述实现成本，绝不是互联网吞吐）。

- **共享 DNS 解析器。** 使用上游服务器列表时，128 个并发相同查询合并为
  2 次上游请求（原为 315 次），热路径 p50 从 12.9 ms 降到微秒以下；冷路径
  成本 +2.1%。system 模式（`dns.servers: ["system"]`）同样应用 singleflight
  合并和 `DnsLookup` 准入治理，但不缓存动态应答，因为 getaddrinfo 不提供
  TTL。
- **路由候选索引。** 64 条及以上的规则列表会编译自适应索引（实测占用约每条
  53 字节），first-match 语义不变。实测 P95 决策时延在 1,000 条规则时下降
  31–57%，在 10,000 条时下降 31–55%；小规模规则集保持原有线性路径不变。
- **真实 IPv6 验证。** 原生 `cargo dev bench run --suite ipv6` 门禁在真实全球 IPv6 与真实
  IPv6 互联网出方向上端到端运行：29 通过、0 失败、1 跳过。跳过项是外部
  入方向用例——验证主机上没有可用的外部 IPv6 来源，因此来自公网 IPv6 的
  入方向只由监听绑定和同机证据支撑，没有外部客户端验证。覆盖范围包括所有
  监听模式、全部地址族组合的 Xray 客户端会话（混合 A/AAAA、DNS 选择的
  地址族、IPv6 字面量、带方括号的伪装目标）、逐字节精确的 64 MiB 上行/
  下行/全双工传输、100 ms/1% netem 损伤、路由丢失与恢复，以及快速地址族
  拒绝回退（0.086 s）。
- **v3 对通用档。** 上面的正式分档 A/B（全部十二个区间都包含 1）就是完整的
  v3 证据：可选档没有实测优势，因为 ring 在每个档位都自己做 AES 运行时
  调度。它存在的意义是让本就要求 x86-64-v3 的运维者得到一个明确标识的
  构建，而不是一个更快的构建。

## v1.3 控制面与建连路径结构

v1.3 审计按用途区分哈希结构，而不是全局替换 `HashMap`：

- 攻击者可影响的可变重放状态和大型 Geo 资产集合保留带随机种子的标准哈希器，
  维持抗碰撞能力；
- 校验/reload 中的 map 只在启动路径使用，不值得引入自定义哈希器；
- 不可变 UUID 与出站 tag 索引只在实测的小基数边界内使用连续排序布局，超过
  边界自动使用标准哈希表。

发布主机 Criterion 选择 64 作为 UUID 边界：64 项时排序命中/未命中为
19.95/16.32 ns，同尺寸 value 的 SipHash map 为 20.26/20.76 ns；到 128 项，
排序命中升至 23.59 ns，切换后的哈希表示为 22.01 ns。出站 tag 在 4 项以内
使用排序存储（4 项命中 11.58 ns，对哈希 20.40 ns），超过后用哈希（16 项时
排序 27.02 ns，对哈希 25.85 ns）。

强化后的 short-ID/UUID 配对本身也是查找结构：一个解码 short ID 直接解析为
owner UUID，随后 VLESS 校验只做一次相等比较，不再二次搜索 short ID。owner
索引在 256 项以内保持排序表示（命中/未命中 17.41/16.87 ns，哈希为
19.60/18.17 ns），超过该实测边界后切换 SipHash；512 项时哈希以
19.59/18.18 ns 胜过排序的 20.23/19.84 ns。常见的两个 short ID 排序命中为
3.50 ns，比被替换的 owner-selecting 常量时间线性扫描 35.04 ns 低 10.0 倍。
对外失败策略没有被弱化：Finished 之前的所有认证失败仍进入同一条有界、逐字节
精确的 fallback。

short-ID owner 索引已经认证了相同身份，因此 REALITY 不再额外构建第二份每
listener UUID registry。owner UUID 直接随已建立会话传递，VLESS UUID 校验就是
一次相等比较。路由同样每次决策只查一次 UUID，同组全部 UUID 共享一个
`Arc<CompiledUserPolicy>`；空 DNS 结果有 allocation-counter 门禁证明堆分配为
零。Handoff 与普通连接也共用一次出站 tag 解析，不再分层各查一次。

VLESS 解析现在有两条明确专用路径：公共 API 直接构造 owned header；生产
Vision 路径从有界请求缓冲区借用 Addons、域名和预取载荷，只在请求被接受时把
域名拥有一次。allocation-counter 测得连续 1024 次 borrowed domain 解析为零
分配。完整 Criterion 重复测得 owned API：IPv4 27.23 ns、domain 53.67 ns、
IPv6 27.46 ns、最大头 425.01 ns；四项相对紧邻基线都在 Criterion 噪声门槛内。
请求缓冲区现在以协议最大头部 533 B 起步，只有 TLS 记录同时带入预取载荷时才
增长，不再预先保留整条记录。

重放缓存用哈希表做精确重复检测，用 deadline 最小堆做过期。REALITY 只清理目标
分片；NXR/Handoff 的常态 reserve 也只处理目标分片，只有真正触及全局容量才
扫描全部 16 个分片。数据路径之外的维护任务还会每秒回收闲置的过期条目，
不改变预留路径算法或认证期限。已有 4096 个存活 nonce 时，连续预留 64 个 nonce 从旧版
全量 retain 的 593.18 µs 降到 17.43 µs（**34.0×**）；对无过期存活集合做 purge
约为与基数无关的 282 ns，而不是 10.54 µs。REALITY key 本来就是服务端计算的
SHA-256 digest，因此该表直接使用另一个独立的 64-bit digest word，不再对全部
32 字节跑 SipHash：4096 项时命中/未命中从 25.25/24.99 ns 降到
2.18/1.11 ns（**11.6×/22.4×**）。Handoff 与 NXR 的 nonce 仍由对端影响，继续
使用随机化哈希。

direct 拨号速率门从 `Mutex<f64 token bucket>` 改为原子 GCRA；它使用保守的整数
纳秒间隔，保留相同的一秒 burst 容量，既不排队也不会超过配置速率。连同未变的
Tokio 并发信号量，Criterion 测得单线程 68.34 vs 84.90 ns，四线程争用
145.60 vs 181.75 ns（耗时约低 **19.5%/19.9%**）。

常见 X25519 握手把固定 32 字节服务端 share 留在栈上。server flight 只构建一次
连续 wire 缓冲区，并直接密封现有 transcript 尾部；原来的外层 record vector、
重复 flight-plaintext vector，以及发送时组装分配/拷贝均已删除。

依赖 feature 已收紧到实际使用面，直接 `base64` 版本完成统一，Criterion 默认的
绘图/并行依赖图被移除，lockfile 共减少 10 个 package。全部源码变化后的剥离版
release 二进制为 6,309,616 字节，比审计前 6,332,536 字节少 22,920 字节
（0.36%）。规范值保存在
`benchmarks/evidence/releases/v1.3-hot-structures/summary.json`。

随后以每个 cell 3 轮、每轮 96 条连接、零失败，对完整 setup 路径（accept 到
首个 Vision 载荷）与 Xray 26.7.28 做了复测。rust-reality 在 c1/c8/c32 的中位数
为 190/793/892 conn/s，Xray 为 177/721/833。按 864 条被测连接归一后的服务端
perf 成本为每连接 0.757 ms、4.00 M 指令，Xray 为 1.239 ms、5.69 M 指令。
这是组合路径的同机验证，不是 WAN 容量承诺；原始和汇总证据保存在
`benchmarks/evidence/releases/v1.3-setup-refactor/`。

VLESS Encryption 的 REALITY + Vision 精确叠加 A/B 及不在该档位发布它的结论见
[ADR 0003](../adr/0003-do-not-stack-vless-encryption-on-reality.md)：p50 吞吐
为 0.696×，服务端 CPU/GiB 为 5.50×，且 Vision splice 被禁用。

## 鲁棒性门禁

每个有界解析器都有 libFuzzer 目标。v1.3 门禁对 `wire_parsers`（包含生产借用式
VLESS 解码器）、Vision framing、Handoff 头、Handoff blob 和完整 Handoff 开封各跑
20,000 个 ASan 插桩用例。受限验证 shell 在 ptrace 下无法初始化 LeakSanitizer，因而
本地 fuzz smoke 设置 `ASAN_OPTIONS=detect_leaks=0`；定时 CI 在普通 runner 上执行
完整 ASan + LSan 套件。

解析属性门禁对一个 533 字节最大请求的每个前缀，以及每个字节替换为 0/1/255 的情况，
比较 owned 与 borrowed VLESS 解码结果，要求错误或字段完全一致。重放、准入、FD 和
relay 测试覆盖取消、锁 poison 恢复、容量回收与并发争用。定时 CI 还会在
AddressSanitizer/LeakSanitizer 下跑完整测试。REALITY 重放并发测试保留在常规套件；
ThreadSanitizer 仍为规则集要求的 Security 门禁（ADR 0057 覆盖 ADR 0035 的移除决定）。单调 deadline 和计数器使用 checked 算术；时间域耗尽会返回明确的
unavailable，而不会饱和后错误放行。

## framed 路径成本分解

对 ring 之前构建的稳态 framed profile（仅已建立连接，不含 setup）中服务端
CPU 的分解：

| 类别 | 下行占比 | 上行占比 |
|---|---:|---:|
| AEAD（AES-128-GCM seal/open，RustCrypto 基线） | ≈51% | ≈39% |
| 内核边界（read/write/copy_user、页面清零、TCP 栈） | ≈47% | ≈57% |
| tokio 调度/定时器、Vision framing、记录解析、libc memcpy | 合计 <2% | 合计 <2% |

内核边界数字——包括 `clear_page` 首次触碰清零的占比（约占下行 CPU 的
3.9%）——特定于上述验证主机与内核（启用 `init_on_alloc` 的 Linux 6.12，因此
已释放页面的清零以内联方式出现）。它们描述的是该内核在该负载下的行为，不能
推广到其他内核、主机或 `init_on_alloc` 配置。

两个结论均由测量固定：

- **消除拷贝不是 framed 的机会。** 拷贝拓扑审计（源码 + profile）表明所有稳态
  路径上每载荷字节都没有可避免的用户态拷贝；framed 路径只剩两次不可约的
  系统调用边界拷贝，splice 路径完全不触碰用户态字节。libc memcpy 约占
  framed CPU 的 0.15%。
- **AEAD 是唯一的大用户态杠杆。** 按实测比例做 Amdahl 上限：AEAD 快 2.5 倍
  时端到端 framed 增益上限约为下行 1.44× / 上行 1.31×（服务端 CPU 受限
  模型）；AEAD 无限快时上限为 2.04×/1.63×。内核边界是限制一切 AEAD 收益的
  下限。

## 记录 AEAD 提供者：默认 ring

默认构建中，TLS 1.3 `TLS_AES_128_GCM_SHA256` 记录保护由 **ring**（源自
BoringSSL 的 C/汇编，静态链接）提供。使用 `--no-default-features` 构建则选择
纯 Rust 的 RustCrypto aes-gcm 提供者，没有其他行为差异；逐字节跨提供者等价性
和 RFC 8448 向量由两种配置下都会运行的测试保证。安全取舍（扩展密钥调度清
零）记录在 [安全策略](security.md)。

实测证据（上述验证主机）：

- 生产 16 KiB 记录下的独立 AES-128-GCM：ring seal 5.16 GiB/s，RustCrypto
  2.03 GiB/s——**约 2.5×**，且从 64 B 到 32 KiB 的每个记录尺寸都领先。
- 端到端 framed loopback（219 个有效样本、0 个无效、完整性校验一致）：ring
  在全部 16 个 cell 中 ≥ RustCrypto；512 MiB cell 提升 **1.05–1.16×**。低于
  Amdahl 上限是因为 loopback 吞吐受主机 CPU 共享限制；下面的每 GiB 服务端
  成本才是可迁移的测量。
- 每 GiB framed 下行的服务端成本：task-clock **−33%**（631 vs 940 ms/GiB），
  指令数 −30%，上下文切换 −39%；RSS +3%（噪声）。
- 同一矩阵下对比 Xray 26.7.28，ring 让 framed 512 MiB cell 达到 1.04–1.12×
  （RustCrypto 时为 0.95–1.12× 不等）：Xray 的记录 AEAD 是 Go 的缝合
  AES-NI+PCLMULQDQ 汇编，16 KiB 下约 4.8 GiB/s，因此这次提供者更换弥补的是
  实现质量差距，而不是特性探测缺失。
- 供应链：零新增依赖 crate（ring 已经由 ureq/rustls 存在于发布依赖图），完全
  静态链接，二进制体积还略小。

## raw relay 与 fallback

- 在 raw relay 测试面上（方向 × 载荷 × 并发），splice 在每个实测并发度上同时
  在吞吐和 CPU/GiB 上胜过 buffered 后端；64 KiB 缓冲比 32 KiB 好 2–12%，但仍
  全面低于 splice。因此 splice 全面优先，buffered 保留为拒绝时的回退。
- 对 Xray 26.7.28/Go 的机制审计解释了对比形态：Xray 的 REALITY **fallback**
  路径使用 readv/writev 64 KiB 用户态拷贝——完全不用 splice——而其 Vision
  下行通过 Go 运行时的 `sync.Pool`（1 MiB 管道池）做 splice（池热后每会话
  约 0 次管道系统调用）。rust-reality 的 `PipePool` 为其 512 KiB 管道消除了
  等价的每会话 pipe2/fcntl/close 抖动。
- 最终 v1.0.0 干净同源 fallback A/B（两侧 warn 级日志；
  `benchmarks/evidence/releases/v1-fallback-ab/`）：c1–c32 时 splice fallback 为 Xray 的
  1.00–1.03×，task-clock 持平或更低。更早的 fallback 劣势读数被追溯
  到矩阵 harness 的 debug 级逐连接日志，而不是 relay 路径（见
  [benchmarks.zh-CN.md](benchmarks.md) 的方法一节）。D8 时期的历史
  机制测量在同主机上曾录得 1.04–1.05×；作为头条数值已被最终发布对比取代。

## 连接 setup

最终 v1.0.0 数字（accept → REALITY 握手 → VLESS 解析 → 路由 → 出站连接 →
第一次 Vision 转换；不含稳态；上述验证主机，本地 TLS 源站，裸 socket 客户
端；证据：`benchmarks/evidence/releases/v1-setup-rate/`）：

| cell | rust-reality | Xray | 比值 |
|---|---:|---:|---:|
| c1 conn/s | 270 | 123 | 2.20× |
| c8 conn/s | 806 | 688 | 1.17× |
| c32 conn/s | 895 | 812 | 1.10× |
| c32 p99 setup 延迟 | 59.3 ms | 59.3 ms | 持平 |

测量窗口内（864 个连接）每连接服务端成本：CPU 0.65 vs 1.53 ms（**−58%**），
指令数 −29%，上下文切换 −77%。c32 时速率差距收窄是因为 4 CPU 主机同时限制了两端；
每连接成本列才是更干净的信号。CPU 优势能否在更大主机上转化为速率优势尚未
验证。

## 决策登记（D1–D11）

塑造 v1.0.0 的各项性能决策的一行结论：

- **D1——保留。** reload/资产刷新曾经放大进程级上限；共享 authority 提升为进程
  生命周期所有权。
- **D2——保留。** 让中止的传输可与正常完成区分：abort 路径设置
  `SO_LINGER{on,0}`，使对端观察到复位（RST/`ECONNRESET`）而非干净的短
  EOF；正常关闭保持 FIN 语义（`PendingSocket`）。
- **D3——保留。** DNS 工作有界化：查找池、许可持有覆盖阻塞操作、快速失败、无
  队列。
- **D4——保留。** 内核活性兜底：所有数据 socket 设置 `SO_KEEPALIVE` 30/10/3；
  `TCP_USER_TIMEOUT` 经评估后带理由拒绝。
- **D5——保留。** 内存采样来源显式化；管道容量降级在 relay 结果与连接日志中
  可见。
- **D6——作为原因被证伪，带取舍保留。** PipePool 消除了每会话管道系统调用/FD
  抖动（机制经 strace A/B 确认），但没有改变端到端 fallback 吞吐——splice 调
  用成本不是差距的来源。作为零成本机制保留，不作任何吞吐声明。
- **D7——以删除解决。** sockhash 后端在生产矩阵中从未 arm，特权 A/B 与 splice
  持平，且部署模型永远不具备其所需权限；已移除（约 5400 行）。
- **D8——证伪。** 表面上的 fallback c32 差距来自 harness 的 debug 日志而非
  splice 调用成本；当时的干净 A/B 录得 fallback splice 为 Xray 的 1.04–1.05× 且
  CPU 明显更低；最终 v1.0.0 对比（1.00–1.03×）取代其成为头条数值。
- **D9——证实，作为默认发布。** framed 路径受 AEAD 限制，ring 在生产记录尺寸
  下约为 RustCrypto 的 2.5×；作为默认记录 AEAD 提供者发布，RustCrypto 回退
  保留并持续测试。
- **D10——已分类，无需行动。** framed 稳态的 `clear_page` 份额是内核 TCP 发送
  路径的页清零（受验内核启用 `init_on_alloc`），按传输字节数伸缩，而非
  按连接的用户态缓冲成本（churn 实测每连接 28 次 minor fault，约占 churn
  CPU 的 2%）。未构建任何缓冲池或惰性增长。
- **D11——证实，已发布。** framed 下行记录批处理（一次 `readv` 读入 4 个记录
  槽 + 每 ≤64 KiB 一次写）使发送系统调用减少 4×、服务端 CPU/GiB 降低
  18.5%，并在 512 MiB c32 的 gated A/B 中使 framed 下载提升 7.6%。

## 最终发布矩阵（v1.0.0）

数字冻结自精确的发布候选生产二进制（git `d2fbb0c`，二进制 SHA-256
`a77fe34a…`，ring 默认），对比对象 Xray-core 26.7.28（`5ca6f4b`，go1.26.0，
二进制 SHA-256 `23d228d7…`）。543 个有效样本，0 个无效，每个实现的 SHA-256
完整性均匹配。矩阵单元中 rust-reality 使用 debug 日志（防绕过护栏要求），
Xray 使用 warning——对 rust-reality 不利；fallback 与建连速率行使用 warn
级别对称测试架。代表性行见 README 性能小节；原始样本在发布证据档案中。
说明：`direct-upload:32MiB:c1` 对两个实现都呈双峰（78–237 MiB/s），作为
不可判别单元剔除；矩阵 fallback 单元因日志级别不对称而低估
rust-reality——以干净 fallback A/B（1.00–1.03×）为准。

## 部署特性（v1.0.0）

- **路由正确性：通过**——26/26 个 (uuid, destination) 用例，覆盖 2 个用户组、
  direct/block/SOCKS5 出站及 domain/GeoSite/IP/GeoIP/port/迟到/默认规则；
  每个 UUID 只到达其指定出站，均经字节校验。
- **路由决策开销：不可测**——simple（1 用户）、medium（100 UUID/16 规则）、
  complex（1000 UUID/72 规则）配置均为 896 conn/s、每连接 0.60 ms CPU；
  含 DNS 的变体经本地解析器增加 0.12 ms/连接。
- **NXR 两跳开销（对直连）：** 吞吐约 3–5%，每连接 CPU +0.15 ms。
- **NXR 对 SOCKS5（相同端点）：** 建连速率 +18%（880 对 748 conn/s），
  32/512 MiB c32 吞吐 +11–13%；在 100 ms netem RTT 下为 36 对 19 conn/s
  （p50 218 ms 对 413 ms）——每连接少一个往返。
- **rust+NXR 对 Xray+SOCKS5**（系统级，非协议隔离）：880 对 696 conn/s，
  每连接 CPU 0.77 对 1.02 ms。
- **完整性：** 所有单元经字节校验；无传输错误。

## Handoff 线路机卸载（实测，单机）

Handoff 拓扑把会话的逐字节 TLS/Vision 工作从线路机移到落地机：一次性的
转移完成后，线路机就是原始密文 splice relay。下面的实测 A/B 对比该拓扑与
NXR 两跳链路，工作负载相同（经未修改 Xray 客户端的 512 MiB 传输），主机
相同。

**证据标注：** 验证主机（Intel Core i3-8100，4C/4T）上的单机 loopback，
无 cgroup 隔离；loopback 由客户端、两个服务器节点和 origin 共享主机 CPU。
数字是 1.5 GiB 统计窗口内每 GiB 的 task-clock CPU 毫秒数——实现成本，
绝不是互联网吞吐，也不能跨主机搬用。

| 指标（ms CPU/GiB） | NXR 链路 | Handoff 链路 | Δ |
|---|---:|---:|---:|
| LINE 下载 | 549 | **98.1** | **−82.1%**（5.6×） |
| LINE 上传 | 1 043 | **415.0** | **−60.2%**（2.5×） |
| LANDING 下载 | 103 | 517.3 | 5.0×（按设计吸收了 TLS 工作） |
| **系统下载总计** | 652 | **615.4** | **−5.6%** |

profile 证实了机制：线路机稳态在任何百分比阈值下都没有 AEAD、记录层或
Vision 符号（用户态只剩 splice 泵和调度器粘合；转移路径——每会话一次
X25519 交换加一次有界密封——累计约 0.25%），而落地机的 profile 正是被
移植过来的 TLS 工作负载。线路机上上传比下载贵，是因为客户端记录以
≤16 KiB 分块到达，残余开销是系统调用速率决定的，而非密码学。

用运维语言解读：Handoff 是边缘算力迁移，不是免费午餐——线路机卸下逐字节
TLS，落地机吸收它，系统总 CPU 大致持平（此处略优）。公网线路机 CPU 受限
且有更强的私网落地机时选 **Handoff**；要求会话密钥绝不离开公网节点时选
**NXR**——NXR 不转移任何密钥材料，代价是载荷在一次性认证之后以明文穿越
私网链路。

## 热路径取证审计（v1.0.0）

在归因构建（同一源码树、DWARF、帧指针）上对六类工作负载采样并抽查反汇编：
所有重要用户态区域都是第三方加密原语（稳态为 ring 拼接 AES-GCM 汇编；握手
为 sha2/X25519/ML-KEM），或根本不存在——raw relay 用户态峰值仅 1.5%
（`splice_pump`），复杂 churn 配置下没有任何路由符号达到 1%。没有任何发现
达到保留门槛（≥2% 用户态且 ≥5% 现实端到端余量）；未做任何生产代码修改。
已知内核成本（copy_user、页清零）按 D10 分类。

## 已否决的方向（基于证据）

- io_uring：生命周期审计后移除——设计上并非零拷贝、无取消、无会话层；补完它
  等于重写，收益不如 splice。见
  [decisions/0002-io-uring-removed.md](../adr/0002-io-uring-removed.md)。
- 调度器/运行时重设计：Tokio 多线程运行时约占 framed CPU 的 1%；无争用证据。
- Vision framing / 记录解析工作：合计 <1%。
- 短流自适应分类器：没有新证据不做；一直没有找到证据。
