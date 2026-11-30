# PCAP-SD-003《Flow & Session Engine 详细技术设计》

- **规范编号**：PCAP-SD-003
- **规范名称**：Flow & Session Engine 详细技术设计
- **所属系列**：PCAP-SD 系统排错功能技术架构设计
- **版本**：1.0
- **状态**：设计基线
- **技术语言**：Rust
- **上游依赖**：PCAP-SD-001、PCAP-SD-002
- **下游依赖**：PCAP-SD-004《Protocol Exchange Engine 详细技术设计》

---

## 1. 设计目标

### 1.1 建设目标

Flow & Session Engine 是网络行为重建流水线的核心组件，负责将 Packet Analysis Engine 输出的离散报文观察记录，组织为具有通信语义的网络流和会话。

主要目标：

1. 识别双向网络流，统一正反方向的流标识。
2. 识别流量的原始方向、规范方向和通信发起方。
3. 重建 TCP 连接生命周期及关键状态变化。
4. 识别 TCP 重传、重复 ACK、乱序、窗口异常和 RTT 样本。
5. 计算双向流量统计与 TCP 传输行为指标。
6. 区分 Flow、TransportSession 和 ApplicationSession。
7. 支持 UDP 等无连接协议的伪会话识别。
8. 在离线 PCAP 分析中处理乱序、截断、单向抓包和不完整捕获。
9. 对大规模报文提供有界内存、流式处理和状态淘汰能力。
10. 为后续协议交互分析提供可追溯的报文引用和行为事件。

### 1.2 非目标

本规范不负责：

- TCP、UDP、DNS、TLS、HTTP 的完整协议字段解析。
- HTTP/2 Stream 的完整协议语义重建。
- DNS Query/Response 关联。
- TLS Handshake 消息关联。
- HTTP Request/Response 关联。
- 网络拓扑发现。
- 实时流量监控和在线网络探测。
- 根据 TCP 重传直接判定网络丢包。
- 根据连接失败直接判定服务器故障。
- 对网络设备或操作系统实施自动修复。

上述协议交互能力由 PCAP-SD-004 及后续诊断组件承担。

---

## 2. 核心概念与领域边界

### 2.1 三层模型

Flow & Session Engine 必须建立三个相互关联但不可混淆的对象层次。

| 对象 | 语义 | 主要职责 |
|---|---|---|
| Flow | 双向网络流量聚合对象 | 识别同一组通信端点之间的报文 |
| TransportSession | 传输层通信会话 | 重建 TCP 连接或 UDP 伪会话 |
| ApplicationSession | 应用层通信会话 | 组织应用协议的逻辑交互 |

关系示意：

```mermaid
flowchart TD
    P[PacketObservation Stream]
    F[Flow]
    TS[TransportSession]
    AS[ApplicationSession]
    PE[ProtocolExchange]

    P --> F
    F --> TS
    TS --> AS
    AS --> PE

    TS -.承载多个应用会话.-> AS
    AS -.产生多个协议交互.-> PE
```

说明：

- 一个 Flow 可以对应一个或多个 TransportSession。
- 一个 TransportSession 可以承载多个 ApplicationSession。
- 一个 ApplicationSession 可以包含多个 ProtocolExchange。
- 不同协议的会话识别规则可能不同。
- 以上关系是领域关联关系，不意味着所有协议都能建立完整的会话识别结果。

### 2.2 Flow 与 TransportSession 的区别

Flow 是基于网络端点和传输协议建立的报文聚合边界。

TransportSession 是基于传输层行为建立的通信生命周期边界。

例如，同一组 TCP 四元组可能在不同时间建立多次 TCP 连接。它们可以拥有相同的 Flow Key，但必须拥有不同的 TransportSession。

因此：

```text
Flow
 ├── TransportSession A
 ├── TransportSession B
 └── TransportSession C
```

不能直接将五元组作为 TransportSession 的唯一标识。

### 2.3 ApplicationSession 的独立性

ApplicationSession 代表应用协议层面的逻辑通信边界。

例如：

- HTTP/1.1：同一个 TCP TransportSession 可以承载多个 Request/Response。
- HTTP/2：同一个 TCP TransportSession 可以承载多个并发 Stream。
- TLS：一个 TCP TransportSession 通常承载一个 TLS 连接，但应用层协议仍需独立识别。
- DNS：通常以请求事务为主要关联单位，而不是将整个 UDP Flow 当作一个应用会话。

ApplicationSession 的识别必须依赖协议专用解析和关联逻辑，不能仅根据 TCP 四元组创建。

---

## 3. 总体技术架构

### 3.1 模块结构

```mermaid
flowchart TB
    A[PacketObservation Stream]

    subgraph FE[Flow & Session Engine]
        B[Endpoint Normalizer]
        C[Flow Key Resolver]
        D[Flow Registry]
        E[Direction Resolver]

        F[TCP State Tracker]
        G[TCP Sequence Analyzer]
        H[TCP ACK Analyzer]
        I[TCP Window Analyzer]
        J[RTT Analyzer]

        K[UDP Pseudo Session Tracker]
        L[Transport Session Manager]
        M[Application Session Registry]

        N[Flow Statistics Aggregator]
        O[Lifecycle Manager]
        P[Evidence Reference Manager]
    end

    Q[Flow / Session Events]
    R[Flow & Session Snapshots]
    S[Diagnostic Evidence]

    A --> B --> C --> D
    D --> E
    D --> F
    F --> G
    F --> H
    F --> I
    F --> J
    D --> K
    F --> L
    K --> L
    L --> M
    D --> N
    L --> O
    M --> O
    F --> P
    G --> P
    H --> P

    M --> Q
    O --> R
    N --> R
    P --> S
```

### 3.2 模块职责

| 模块 | 职责 |
|---|---|
| Endpoint Normalizer | 端点标准化 |
| Flow Key Resolver | 双向 Flow Key 生成 |
| Flow Registry | Flow 索引与生命周期管理 |
| Direction Resolver | 通信方向识别 |
| TCP State Tracker | TCP 连接状态机 |
| TCP Sequence Analyzer | TCP 序列空间与报文行为分析 |
| TCP ACK Analyzer | ACK 进展与重复 ACK 分析 |
| TCP Window Analyzer | TCP 接收窗口与零窗口分析 |
| RTT Analyzer | RTT 样本计算 |
| UDP Pseudo Session Tracker | UDP 伪会话管理 |
| Transport Session Manager | 传输会话管理 |
| Application Session Registry | 应用会话注册与关联 |
| Statistics Aggregator | 流量和性能统计 |
| Lifecycle Manager | 会话关闭、淘汰与资源回收 |
| Evidence Reference Manager | 事件与原始报文证据关联 |

### 3.3 数据处理原则

1. 输入统一使用 `PacketObservation`。
2. 不依赖 TShark 原始 JSON 结构。
3. 不在 MCP Handler 中执行 Flow 重建。
4. 同一 Flow 的状态更新必须具有确定性。
5. 不允许将未知信息转换为默认正常值。
6. 不允许因为数据缺失而推断通信成功。
7. 每个异常事件必须保留可定位的报文证据。
8. 所有统计指标必须有明确计算口径。

---

## 4. Flow 识别设计

### 4.1 网络端点模型

定义 `NetworkEndpoint`：

| 字段 | 类型 | 说明 |
|---|---|---|
| address_family | AddressFamily | IPv4 / IPv6 |
| address | IpAddress | IP 地址 |
| port | Option<u16> | 传输层端口 |
| interface_id | Option<u32> | 抓包接口标识 |
| vlan_context | Optional Context | VLAN 上下文，存在时保留 |

说明：

- 传输层端口仅对 TCP、UDP 等具有端口语义的协议有效。
- ICMP 等协议不能强行构造 TCP/UDP 端口。
- IPv4 和 IPv4-mapped IPv6 地址的规范化必须明确执行策略。
- 不同 VLAN 或接口上的相同端点是否属于同一 Flow，必须由 Flow Identity Policy 决定。

### 4.2 Flow Key

TCP/UDP 的基础 Flow Key 使用协议与两个端点构造：

```rust
struct FlowKey {
    protocol: TransportProtocol,
    endpoint_a: NetworkEndpoint,
    endpoint_b: NetworkEndpoint,
}
```

其中：

```text
endpoint_a <= endpoint_b
```

排序采用确定性的字典序比较：

1. 地址族。
2. IP 地址的二进制表示。
3. 端口。
4. 其他参与身份隔离的上下文。

生成过程：

```text
原始报文：
Source = 192.0.2.10:50000
Destination = 198.51.100.20:443

规范化结果：
Endpoint A = 192.0.2.10:50000
Endpoint B = 198.51.100.20:443

反向报文：
Source = 198.51.100.20:443
Destination = 192.0.2.10:50000

规范化结果：
Endpoint A = 192.0.2.10:50000
Endpoint B = 198.51.100.20:443
```

两个方向得到相同的 Flow Key。

### 4.3 Flow Key 与捕获上下文

默认情况下，Flow Key 应考虑：

- 传输协议。
- 两端网络地址。
- 两端传输端口。

接口、VLAN、隧道和网络命名空间等上下文需要根据抓包来源决定是否参与身份隔离。

推荐定义：

```rust
struct FlowIdentityPolicy {
    include_interface: bool,
    include_vlan: bool,
    include_tunnel_context: bool,
}
```

默认策略：

- 同一 Capture 内使用一致的身份策略。
- 对无法确认的上下文不擅自合并。
- 不同 Capture 的 Flow 默认不合并。
- 跨 Capture 关联属于后续分析能力。

### 4.4 Flow 标识

Flow ID 应由内部稳定标识生成。

```rust
struct Flow {
    flow_id: FlowId,
    flow_key: FlowKey,
    capture_id: CaptureId,
    first_seen: Timestamp,
    last_seen: Timestamp,
    direction_state: DirectionState,
    statistics: FlowStatistics,
    transport_sessions: Vec<TransportSessionId>,
}
```

建议：

- Flow ID 使用内部生成的 UUID 或等价唯一标识。
- Flow Key 用于索引和去重。
- 不建议直接将五元组哈希值作为唯一业务标识。
- 哈希碰撞必须通过完整 Flow Key 比较处理。

### 4.5 方向模型

必须区分四个概念：

| 概念 | 含义 |
|---|---|
| Original Direction | 当前报文在抓包中的原始方向 |
| Canonical Direction | Flow Key 规范化后的方向 |
| Initiator | 发起连接或请求的一方 |
| Responder | 响应通信的一方 |

定义：

```rust
enum FlowDirection {
    AToB,
    BToA,
    Unknown,
}

enum InitiatorState {
    Known(NetworkEndpoint),
    Inferred(NetworkEndpoint),
    Unknown,
}
```

TCP 中优先根据有效 SYN（不带 ACK）确定 Initiator。

但在以下情况下不能强行确定：

- 抓包从连接中途开始。
- 只有单向报文。
- 初始 SYN 缺失。
- 报文严重乱序。
- 存在无法消解的多个连接候选。

UDP 中不能简单把第一个出现的端点认定为应用请求发起方。可以记录 `FirstObservedEndpoint`，但必须与 `Initiator` 区分。

---

## 5. Flow 生命周期

### 5.1 状态模型

```rust
enum FlowLifecycleState {
    Active,
    Idle,
    Closed,
    Evicted,
    Incomplete,
}
```

状态含义：

| 状态 | 说明 |
|---|---|
| Active | 仍在接收属于该 Flow 的报文 |
| Idle | 在当前观察窗口内没有新报文 |
| Closed | Flow 已根据生命周期规则结束 |
| Evicted | 因资源限制被淘汰 |
| Incomplete | 捕获结束或数据不足，无法确认完整生命周期 |

### 5.2 生命周期规则

Flow 生命周期与 TCP 连接生命周期不是同一概念。

例如：

- TCP FIN 可能使 TransportSession 进入关闭过程。
- Flow 仍可能存在其他 TransportSession。
- 同一四元组可能在后续重新建立连接。
- 捕获 EOF 不代表远端发送 FIN。
- Flow 被内存淘汰不代表网络连接已关闭。

### 5.3 关闭条件

Flow 可根据以下条件进入终态：

1. 所有关联 TransportSession 已结束。
2. 超过离线分析定义的空闲阈值。
3. Capture 已结束，且相关状态已完成最终归档。
4. 达到资源上限并执行淘汰。

关闭原因必须单独记录：

```rust
enum FlowTerminationReason {
    AllSessionsClosed,
    IdleTimeout,
    CaptureEof,
    ResourceEviction,
    AnalysisLimit,
    Unknown,
}
```

`CaptureEof` 不能被解释为正常 TCP 连接关闭。

---

## 6. TransportSession 设计

### 6.1 核心模型

```rust
struct TransportSession {
    session_id: TransportSessionId,
    flow_id: FlowId,
    protocol: TransportProtocol,

    initiator: InitiatorState,

    started_at: Option<Timestamp>,
    ended_at: Option<Timestamp>,

    lifecycle_state: TransportSessionState,
    termination_reason: Option<SessionTerminationReason>,

    packet_range: PacketRange,
    tcp_state: Option<TcpConnectionState>,
    statistics: TransportStatistics,

    application_sessions: Vec<ApplicationSessionId>,
}
```

### 6.2 TCP 与 UDP 的差异

| 维度 | TCP | UDP |
|---|---|---|
| 连接建立 | 有握手 | 无连接握手 |
| 连接状态 | 有状态机 | 无 TCP 式连接状态 |
| 可靠性 | 有序可靠传输机制 | 不提供 |
| 序列号 | 有 | 无 |
| ACK | 有 | 无 |
| 关闭 | FIN/RST 等 | 没有协议级连接关闭 |
| 会话边界 | TCP 生命周期 | 观察窗口与关联策略 |

UDP 伪会话必须明确标注其推断性质。

### 6.3 会话唯一性

TransportSession ID 不应仅依赖 Flow Key。

TCP 可以通过以下信息区分同一 Flow 下的不同连接：

- SYN 初始序列号。
- 双向握手证据。
- 连接时间区间。
- FIN/RST 行为。
- 报文顺序和序列空间连续性。

如果缺乏充分信息，应允许会话边界为 `Uncertain`，不能为了获得唯一会话而强行拆分或合并。

---

## 7. TCP 连接状态机

### 7.1 状态定义

```rust
enum TcpConnectionState {
    Unknown,
    SynSent,
    SynReceived,
    Established,
    FinWait,
    Closing,
    Closed,
    Reset,
    Incomplete,
}
```

状态定义：

| 状态 | 说明 |
|---|---|
| Unknown | 无法确定当前连接状态 |
| SynSent | 已观察到连接发起 SYN |
| SynReceived | 已观察到对端 SYN-ACK |
| Established | 有足够证据确认握手完成 |
| FinWait | 已观察到一侧或两侧 FIN |
| Closing | 连接正在关闭 |
| Closed | 有足够证据确认双方关闭过程完成 |
| Reset | 观察到有效 RST 终止行为 |
| Incomplete | 捕获结束时连接仍不完整 |

该状态机是离线分析模型，不要求完整复现操作系统内核 TCP 状态机。

### 7.2 状态转换

```mermaid
stateDiagram-v2
    [*] --> Unknown

    Unknown --> SynSent: Observed SYN
    SynSent --> SynReceived: Observed SYN-ACK
    SynSent --> Incomplete: Capture EOF
    SynReceived --> Established: Observed final ACK
    SynReceived --> Incomplete: Capture EOF

    Established --> FinWait: Observed FIN
    Established --> Reset: Observed RST

    FinWait --> Closing: Observed opposite FIN
    FinWait --> Closed: Observed close completion
    Closing --> Closed: Observed close completion

    Reset --> [*]
    Closed --> [*]

    Established --> Incomplete: Capture EOF
    FinWait --> Incomplete: Capture EOF
```

### 7.3 三次握手判定

标准握手观察：

```text
Client -> Server : SYN
Server -> Client : SYN + ACK
Client -> Server : ACK
```

判定规则：

- 第一个有效 SYN（无 ACK）作为候选连接发起证据。
- SYN-ACK 必须与此前 SYN 的序列空间和端点方向匹配。
- 最终 ACK 应与握手序列空间相符。
- 只有足够证据时才能标记 `Established`。

如果仅观察到 SYN 和 SYN-ACK：

```text
HandshakeStatus = Incomplete
```

不能断言客户端一定没有发送最终 ACK，因为该 ACK 可能没有被捕获。

### 7.4 半开连接

需要识别：

- SYN 已发出，未观察到 SYN-ACK。
- SYN-ACK 已返回，未观察到最终 ACK。
- 多次 SYN 重试。
- 握手期间出现 RST。
- 握手过程中捕获中断。

输出结构：

```rust
struct TcpHandshakeObservation {
    syn_observed: bool,
    syn_ack_observed: bool,
    final_ack_observed: bool,

    handshake_status: HandshakeStatus,

    first_syn_packet: Option<PacketReference>,
    syn_ack_packet: Option<PacketReference>,
    final_ack_packet: Option<PacketReference>,
}
```

状态：

```rust
enum HandshakeStatus {
    Complete,
    SynOnly,
    SynAckWithoutFinalAck,
    ResetDuringHandshake,
    IncompleteCapture,
    Ambiguous,
}
```

### 7.5 FIN 处理

必须分别记录两个方向的 FIN：

```rust
struct TcpCloseObservation {
    fin_a_to_b: Option<PacketReference>,
    fin_b_to_a: Option<PacketReference>,
    fin_acknowledged_a_to_b: bool,
    fin_acknowledged_b_to_a: bool,
}
```

不能仅观察到一个 FIN 就将整个连接标记为 Closed。

### 7.6 RST 处理

观察到 RST 时：

- 记录 RST 方向。
- 记录报文序列号与 ACK 信息。
- 记录发生时的 TCP 状态。
- 判断是否处于握手、数据传输或关闭阶段。
- 记录相邻报文和对应证据。

不能仅凭 RST 判断是服务器主动拒绝、客户端主动取消，还是中间设备注入。

---

## 8. TCP 序列空间分析

### 8.1 序列号模型

TCP 序列号是 32 位无符号整数，存在模 \(2^{32}\) 回绕。

```rust
struct TcpSequenceNumber(u32);
```

禁止直接使用普通整数大小比较判断 TCP 序列号先后关系。

### 8.2 序列号比较

在有效比较窗口小于 \(2^{31}\) 的前提下，可以采用模序列空间比较：

```rust
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
```

类似地实现：

- `seq_le`
- `seq_gt`
- `seq_ge`

必须通过 wraparound 测试验证。

序列号比较只适用于有效序列空间范围内的比较，不能将上述方法用于任意跨度的历史序列号集合。

### 8.3 TCP Payload 区间

对每个方向维护：

```rust
struct TcpSequenceRange {
    start: TcpSequenceNumber,
    end: TcpSequenceNumber,
}
```

注意：

- SYN 消耗一个序列号。
- FIN 消耗一个序列号。
- Payload 长度参与序列空间计算。
- ACK 不消耗发送方向序列空间。
- 截断报文必须区分捕获长度与原始长度。

### 8.4 重传检测

重传检测需要综合：

- 相同方向的序列区间。
- Payload 长度。
- ACK 进展情况。
- 已观察到的数据区间。
- 时间间隔。
- TCP 控制位。

建议分类：

```rust
enum TcpRetransmissionType {
    Retransmission,
    FastRetransmission,
    SpuriousRetransmission,
    PossibleRetransmission,
    Unknown,
}
```

判定要求：

1. 同一序列区间重复出现，不足以单独证明重传。
2. 需要排除重复抓包、镜像口重复采集等情况。
3. 结合 ACK 进展和时间顺序提高判断可靠性。
4. 无法区分时输出 `PossibleRetransmission`。
5. 不得把重传数量直接等同于网络丢包数量。

### 8.5 Fast Retransmit

经典 Fast Retransmit 启发式可以参考：

- 观察到同方向数据段之后，反方向出现重复 ACK。
- 重复 ACK 指向相同的未确认序列位置。
- 随后发送方向出现相应数据重传。

经典三个 Duplicate ACK 是一种常用启发式，不是所有 TCP 实现的强制判定标准。

检测结果应记录：

```rust
struct FastRetransmitEvidence {
    retransmitted_range: TcpSequenceRange,
    duplicate_ack_count: u32,
    first_duplicate_ack: Option<PacketReference>,
    retransmission_packet: PacketReference,
}
```

### 8.6 Out-of-order

乱序判定必须考虑：

- 同一方向序列空间。
- 当前已观察的最大连续序列位置。
- 报文时间戳。
- 捕获顺序。
- 是否存在缺失的前序报文。
- 是否存在重传或重复采集。

应输出：

```rust
enum TcpOrderingObservation {
    InOrder,
    OutOfOrder,
    DuplicateSegment,
    GapObserved,
    Unknown,
}
```

`GapObserved` 表示观察到序列空间缺口，不等于已经证明网络发生丢包。

---

## 9. ACK 分析

### 9.1 ACK 观察模型

```rust
struct TcpAckObservation {
    direction: FlowDirection,
    acknowledgment_number: TcpSequenceNumber,

    previous_ack: Option<TcpSequenceNumber>,
    ack_advanced: bool,
    duplicate_ack: bool,

    packet_reference: PacketReference,
}
```

### 9.2 ACK 进展

ACK 进展应基于 TCP 模序列空间比较。

对每个方向独立维护：

- 最新 ACK。
- 已观察 ACK 集合或必要的有限窗口。
- ACK 进展时间。
- 关联的数据序列空间。
- Duplicate ACK 计数。

### 9.3 Duplicate ACK

重复 ACK 的识别不能只根据 ACK Number 相同。

还需考虑：

- ACK 是否确认相同的数据边界。
- 是否携带新的数据。
- TCP Window 是否变化。
- 是否存在 SACK 信息。
- 是否出现其他影响 ACK 语义的标志。

如果无法充分识别，应输出候选重复 ACK，而不是直接标记为确定异常。

### 9.4 ACK 异常输出

```rust
struct TcpAckAnomalyObservation {
    anomaly_type: TcpAckAnomalyType,
    direction: FlowDirection,
    acknowledgment_number: TcpSequenceNumber,
    evidence_packets: Vec<PacketReference>,
}
```

---

## 10. RTT 分析

### 10.1 计算原则

RTT 估算依赖请求方向报文与反方向 ACK 的关联。

不能将任意相邻的正反向报文时间差作为 RTT。

### 10.2 RTT 样本

```rust
struct TcpRttSample {
    sent_packet: PacketReference,
    ack_packet: PacketReference,

    sent_at: Timestamp,
    acknowledged_at: Timestamp,

    rtt: Duration,
    sample_quality: RttSampleQuality,
}
```

### 10.3 Karn 思想

对于发生重传的数据：

- 如果 ACK 无法明确对应原始发送还是重传报文，不应生成确定 RTT 样本。
- 应排除存在重传歧义的样本。
- 对无法消除歧义的样本标记 `Ambiguous`。

```rust
enum RttSampleQuality {
    Valid,
    RetransmissionAmbiguous,
    TimestampInvalid,
    CaptureIncomplete,
    Unknown,
}
```

### 10.4 RTT 统计

建议维护：

- Minimum RTT。
- Maximum RTT。
- Mean RTT。
- Median RTT。
- P95 RTT。
- 有效 RTT 样本数量。
- 被排除样本数量。

必须区分：

- 单次 RTT 样本。
- 观测 RTT 分布。
- TCP 内核 RTO。

本系统仅从抓包数据估算 RTT，不声称获得真实操作系统 RTO。

### 10.5 时间戳质量

若时间戳存在以下问题，不应生成有效 RTT：

- 时间戳缺失。
- 时间戳逆序且无法合理校正。
- 不同接口时钟未同步。
- 时间戳精度不足。
- 采集链路存在明显时间偏移。

---

## 11. TCP Window 分析

### 11.1 接收窗口

需要区分：

- TCP Window 字段。
- Window Scale 协商。
- 实际通告窗口。
- Window Update。
- Zero Window。

实际接收窗口计算必须考虑双方在握手阶段的 Window Scale 协商情况。

如果握手未被捕获，Window Scale 状态可能未知。

不能将未经确认的缩放窗口当作精确窗口值。

### 11.2 Zero Window

当接收方通告窗口为零时，记录：

- 报文方向。
- 通告窗口值。
- 发生时间。
- 发送方后续行为。
- 是否存在 Zero Window Probe。
- 是否观察到 Window Update。
- 零窗口持续时间。

### 11.3 Window Full

Window Full 表示发送方可能已经用满接收方通告的窗口。

检测时需要考虑：

- 当前已通告窗口。
- 已发送但未确认的数据范围。
- ACK 进展。
- Window Scale。
- 抓包完整性。

不能将单个 Window Full 标记直接解释为接收端性能故障。

### 11.4 输出模型

```rust
struct TcpWindowObservation {
    advertised_window: Option<u32>,
    window_scale: Option<u8>,
    effective_window: Option<u64>,

    zero_window: bool,
    window_full: bool,

    observation_quality: ObservationQuality,
}
```

---

## 12. UDP 伪会话管理

### 12.1 设计原则

UDP 不具备 TCP 式连接状态机。

因此，UDP 只能基于报文活动、端点、时间窗口和协议语义建立伪会话。

### 12.2 UDP Pseudo Session

```rust
struct UdpPseudoSession {
    session_id: TransportSessionId,
    flow_id: FlowId,

    first_seen: Timestamp,
    last_seen: Timestamp,

    packet_count: u64,
    payload_bytes: u64,

    lifecycle_state: UdpSessionState,
    boundary_confidence: ConfidenceLevel,
}
```

### 12.3 会话边界

可以采用：

1. Flow Key。
2. 双向报文活动。
3. 空闲时间阈值。
4. 应用协议事务关联。
5. Capture 边界。

例如，DNS 事务关联由 Protocol Exchange Engine 处理，不应在 UDP Flow 中实现 DNS Query/Response 语义。

### 12.4 UDP 空闲超时

UDP 空闲超时是分析策略，不是 UDP 协议规定的会话关闭时间。

配置：

```rust
struct UdpSessionPolicy {
    idle_timeout: Duration,
    maximum_session_duration: Option<Duration>,
}
```

超时后创建新伪会话时，必须记录分段依据。

### 12.5 其他无连接协议

ICMP 等不具有端口语义的协议，需要使用独立的 Flow Identity Strategy。

不能为了复用 UDP 模型而虚构源端口和目的端口。

---

## 13. ApplicationSession 注册与关联

### 13.1 设计原则

Flow & Session Engine 提供 ApplicationSession 的注册和关联基础设施，不负责完整应用协议解析。

ApplicationSession 必须由协议专用组件提供可信识别依据。

### 13.2 注册模型

```rust
struct ApplicationSession {
    session_id: ApplicationSessionId,
    protocol: ApplicationProtocol,

    transport_session_id: Option<TransportSessionId>,
    flow_id: FlowId,

    started_at: Option<Timestamp>,
    ended_at: Option<Timestamp>,

    lifecycle_state: ApplicationSessionState,

    stream_identifier: Option<ApplicationStreamId>,
    evidence: Vec<PacketReference>,
}
```

### 13.3 HTTP/1.x

首期支持 HTTP/1.x Request/Response 关联。

同一个 TCP TransportSession 可以存在多个请求：

```text
TCP TransportSession
 ├── HTTP Request 1
 │    └── HTTP Response 1
 ├── HTTP Request 2
 │    └── HTTP Response 2
 └── HTTP Request 3
      └── HTTP Response 3
```

必须避免：

- 一个 TCP 包等于一个 HTTP 请求。
- 一个 HTTP 请求只能跨一个 TCP 包。
- 一个 TCP 连接只允许一次 HTTP 交互。

### 13.4 HTTP/2 预留

HTTP/2 在 P1 阶段支持协议语义扩展。

数据模型必须支持：

```rust
struct ApplicationStreamId {
    protocol: ApplicationProtocol,
    stream_id: u64,
}
```

同一 HTTP/2 ApplicationSession 可以包含多个并发 Stream。

HTTP/2 Stream 不是 TCP TransportSession，也不是新的网络 Flow。

### 13.5 多层关联

建议使用显式关联对象：

```rust
struct SessionRelation {
    source_session_id: SessionId,
    target_session_id: SessionId,
    relation_type: SessionRelationType,
}
```

关系类型至少包括：

- `Carries`
- `Multiplexes`
- `DerivedFrom`
- `CorrelatesWith`

不应使用一个无语义的父子关系字段代替全部会话关联。

---

## 14. Flow 统计设计

### 14.1 基础统计

```rust
struct FlowStatistics {
    total_packets: u64,
    total_captured_bytes: u64,
    total_original_bytes: u64,

    a_to_b: DirectionStatistics,
    b_to_a: DirectionStatistics,

    first_seen: Timestamp,
    last_seen: Timestamp,
}
```

方向统计：

```rust
struct DirectionStatistics {
    packet_count: u64,
    captured_bytes: u64,
    original_bytes: u64,
    payload_bytes: u64,
    unique_payload_bytes: Option<u64>,
}
```

### 14.2 字节口径

必须区分：

| 指标 | 定义 |
|---|---|
| Captured Bytes | 实际捕获的报文字节数 |
| Original Bytes | 报文原始长度 |
| Payload Bytes | 根据协议层计算的载荷长度 |
| Unique Payload Bytes | 去重后的唯一 TCP Payload 字节数 |
| Wire Throughput | 基于报文字节数计算的吞吐量 |
| Unique Payload Throughput | 基于唯一 Payload 字节数计算的吞吐量 |

不同指标不能混用。

### 14.3 吞吐量

定义观察窗口：

\[
T = t_{end} - t_{start}
\]

Wire Throughput：

\[
Throughput_{wire} =
\frac{CapturedBytes \times 8}{T}
\]

Unique Payload Throughput：

\[
Throughput_{unique} =
\frac{UniquePayloadBytes \times 8}{T}
\]

需要注意：

- 计算窗口必须明确。
- 不完整捕获可能影响窗口边界。
- TCP 重传可能使 Wire Throughput 高于 Unique Payload Throughput。
- 不能用 Payload Throughput 代替物理链路实际带宽。
- `T <= 0` 时结果应为不可计算，而不是 0。

### 14.4 TCP 行为统计

建议包括：

- SYN Count。
- SYN Retransmission Count。
- Retransmission Count。
- Fast Retransmission Count。
- Duplicate ACK Count。
- Out-of-order Count。
- RST Count。
- FIN Count。
- Zero Window Count。
- Window Full Count。
- Valid RTT Sample Count。
- RTT Distribution。

统计指标应保留计算规则版本，以便不同版本结果可比较。

---

## 15. 流式处理与状态管理

### 15.1 总体原则

Flow & Session Engine 必须支持大规模 PCAP 文件的流式处理。

禁止将所有 PacketObservation、所有 Flow 状态和全部 TCP Payload 永久保留在内存中。

### 15.2 处理流水线

```mermaid
flowchart LR
    A[PacketObservation]
    B[Flow Key Resolution]
    C[Flow Registry]
    D[Session Lookup]
    E[Protocol State Update]
    F[Statistics Update]
    G[Event Generation]
    H[Snapshot / Evidence]

    A --> B --> C --> D --> E --> F --> G --> H
```

### 15.3 Flow Registry

负责：

- Flow Key 到 Flow ID 的索引。
- Flow 状态查找。
- 新 Flow 创建。
- TransportSession 关联。
- Flow 生命周期管理。

索引结构建议：

```rust
struct FlowRegistry {
    flow_index: HashMap<FlowKey, FlowId>,
    flows: HashMap<FlowId, FlowState>,
}
```

具体实现可使用分片 HashMap 或其他并发安全结构。

### 15.4 同一 Flow 的顺序处理

同一 Flow 的状态更新必须遵循确定性顺序。

推荐：

- 先按 Capture 中的观察顺序读取。
- 记录 Packet Timestamp 和 Packet Number。
- 同一 Flow 内保留输入顺序。
- 时间戳相同采用 Packet Number 稳定排序。
- 对乱序时间戳保留原始观察事实。

不能为了时间排序而无条件重排所有报文。

### 15.5 离线分析与实时超时的区别

离线 PCAP 不能直接使用实时系统中的墙钟超时。

例如：

```text
报文 A：10:00:00
报文 B：10:05:00
```

两者在文件中相邻，不代表中间只有很短的通信间隔。

空闲超时应根据报文时间戳和分析策略计算。

实时运行时才可以使用墙钟时间作为额外资源管理依据。

### 15.6 乱序窗口

定义：

```rust
struct ReorderingPolicy {
    maximum_packet_distance: usize,
    maximum_time_distance: Duration,
}
```

乱序窗口用于限制重建状态的保留范围。

需要区分：

- 文件记录顺序。
- 报文时间戳顺序。
- TCP 序列空间顺序。

这三者不保证一致。

对超出窗口的报文，应标记为迟到报文或无法可靠关联，不得静默丢弃。

### 15.7 内存限制

建议设置：

```rust
struct SessionResourcePolicy {
    max_active_flows: usize,
    max_active_sessions: usize,

    max_packets_per_flow: usize,
    max_sequence_ranges_per_direction: usize,

    max_evidence_references_per_event: usize,
    max_pending_application_sessions: usize,
}
```

这些限制应可配置，并在分析结果中记录触发情况。

### 15.8 状态淘汰

优先淘汰：

1. 已关闭且已完成结果归档的状态。
2. 长时间空闲的状态。
3. 达到资源上限时，优先淘汰低价值、可重建的状态。

淘汰前必须：

- 输出最终快照。
- 保存关键统计。
- 保留异常事件摘要。
- 保留必要证据引用。
- 记录淘汰原因。

不能因为状态被淘汰就将会话标记为正常关闭。

### 15.9 大型 TCP Payload 管理

本组件主要维护序列区间和必要的关联信息，不应无条件保存完整 Payload。

Payload 原文和完整报文详情由上游 Packet Analysis Engine 按需获取。

对于重传识别：

- 优先利用序列区间和长度。
- 必要时使用有限范围的 Payload 摘要。
- 不得为了重传识别而无限缓存完整 TCP 数据流。

---

## 16. 领域事件设计

### 16.1 事件类型

```rust
enum FlowSessionEvent {
    FlowCreated,
    FlowUpdated,
    FlowIdle,
    FlowClosed,

    TransportSessionCreated,
    TcpHandshakeObserved,
    TcpConnectionEstablished,
    TcpConnectionReset,
    TcpConnectionClosing,
    TcpConnectionClosed,

    TcpRetransmissionObserved,
    TcpFastRetransmissionObserved,
    TcpDuplicateAckObserved,
    TcpOutOfOrderObserved,
    TcpZeroWindowObserved,
    TcpWindowFullObserved,
    TcpRttSampleObserved,

    ApplicationSessionRegistered,
    ApplicationSessionClosed,

    SessionMarkedIncomplete,
    SessionEvicted,
}
```

### 16.2 事件结构

```rust
struct FlowSessionEventRecord {
    event_id: EventId,
    event_type: FlowSessionEvent,

    capture_id: CaptureId,
    flow_id: Option<FlowId>,
    transport_session_id: Option<TransportSessionId>,
    application_session_id: Option<ApplicationSessionId>,

    occurred_at: Option<Timestamp>,
    packet_references: Vec<PacketReference>,

    attributes: EventAttributes,
}
```

### 16.3 事件与异常的区别

Flow & Session Engine 输出的是行为观察事件。

例如：

```text
TcpRetransmissionObserved
```

不是最终的：

```text
NetworkPacketLossConfirmed
```

异常检测组件可基于多个行为事件生成 Anomaly。

故障诊断组件再基于多个异常及证据形成 FaultHypothesis 和 FaultFinding。

---

## 17. 证据关联设计

### 17.1 Packet Reference

```rust
struct PacketReference {
    capture_id: CaptureId,
    packet_number: u64,
    timestamp: Option<Timestamp>,
}
```

报文引用必须能够定位回原始 Capture。

### 17.2 证据类型

```rust
enum FlowEvidenceType {
    FlowFirstPacket,
    FlowLastPacket,

    TcpSyn,
    TcpSynAck,
    TcpFinalAck,

    TcpRetransmission,
    TcpDuplicateAck,
    TcpOutOfOrder,

    TcpFin,
    TcpRst,

    TcpZeroWindow,
    TcpWindowUpdate,

    TcpRttSample,
}
```

### 17.3 证据完整性

每个行为事件至少应记录：

- 事件类型。
- 关联 Flow。
- 关联 TransportSession。
- 观察时间。
- 相关 Packet Reference。
- 检测规则版本。
- 证据完整性状态。

不能只保留聚合统计，而丢失能够复核异常的原始报文引用。

---

## 18. Crate 归属与代码组织

本设计继续沿用 PCAP-SD-001 定义的九个 Crate，不创建新的 Crate。

### 18.1 Crate 职责

| Crate | 职责 |
|---|---|
| pcap-domain | Flow、Session 领域对象及纯领域算法 |
| pcap-application | Flow & Session 分析用例、执行编排 |
| pcap-ports | Packet Stream、索引和分析能力抽象 |
| pcap-adapter-tshark | 不直接承担 Flow 重建 |
| pcap-adapter-filesystem | Capture 文件访问 |
| pcap-infrastructure | 并发执行器、资源管理、必要运行时支持 |
| pcap-contracts | 对外 DTO |
| pcap-mcp | MCP 工具入口 |
| pcap-mcp-server | 应用装配与启动 |

### 18.2 推荐目录

```text
crates/
├── pcap-domain/
│   └── src/
│       ├── flow/
│       │   ├── entity.rs
│       │   ├── identity.rs
│       │   ├── direction.rs
│       │   ├── lifecycle.rs
│       │   └── statistics.rs
│       ├── session/
│       │   ├── transport.rs
│       │   ├── application.rs
│       │   ├── lifecycle.rs
│       │   └── relation.rs
│       └── tcp/
│           ├── state.rs
│           ├── sequence.rs
│           ├── retransmission.rs
│           ├── acknowledgment.rs
│           ├── window.rs
│           └── rtt.rs
│
├── pcap-application/
│   └── src/
│       └── flow_session/
│           ├── analyze.rs
│           ├── coordinator.rs
│           ├── registry.rs
│           ├── lifecycle.rs
│           └── snapshot.rs
│
├── pcap-ports/
│   └── src/
│       ├── packet_stream.rs
│       ├── flow_repository.rs
│       └── session_repository.rs
│
├── pcap-infrastructure/
│   └── src/
│       ├── flow/
│       │   ├── sharded_registry.rs
│       │   ├── resource_manager.rs
│       │   └── eviction.rs
│       └── stream/
│           └── ordered_dispatcher.rs
│
└── pcap-contracts/
    └── src/
        ├── flow.rs
        ├── transport_session.rs
        └── application_session.rs
```

以上是建议目录，不意味着每个文件都必须独立形成模块。应根据实现复杂度合并，避免过度拆分。

### 18.3 依赖约束

```mermaid
flowchart BT
    D[pcap-domain]
    P[pcap-ports]
    A[pcap-application]
    I[pcap-infrastructure]
    C[pcap-contracts]
    M[pcap-mcp]
    S[pcap-mcp-server]

    P --> D
    A --> D
    A --> P
    I --> P
    I --> D
    M --> A
    M --> C
    S --> A
    S --> I
    S --> M
```

约束：

- Domain 不依赖 Tokio。
- Domain 不依赖 MCP。
- Domain 不依赖 TShark。
- Domain 不依赖具体 HashMap 分片实现。
- Application 不直接创建 TShark 子进程。
- MCP Handler 不直接维护 Flow 状态。
- Infrastructure 实现并发和资源管理能力，不定义领域语义。

---

## 19. 配置设计

建议配置：

```toml
[flow]
include_interface = false
include_vlan = true
include_tunnel_context = true

[flow.lifecycle]
idle_timeout_seconds = 300
retain_closed_flow = true

[session.tcp]
enable_state_tracking = true
enable_retransmission_detection = true
enable_duplicate_ack_detection = true
enable_rtt_analysis = true
enable_window_analysis = true

[session.udp]
idle_timeout_seconds = 60
maximum_session_duration_seconds = 3600

[session.resource]
max_active_flows = 100000
max_active_sessions = 200000
max_sequence_ranges_per_direction = 4096
max_evidence_references_per_event = 128

[analysis.reordering]
maximum_packet_distance = 4096
maximum_time_distance_ms = 5000
```

说明：

1. 上述数值是初始建议值，不是固定性能承诺。
2. 生产配置必须经过代表性 PCAP 基准测试。
3. 离线分析的逻辑空闲超时基于报文时间戳。
4. 资源回收策略可以使用运行时墙钟。
5. 配置变更应记录到 AnalysisTask 的分析配置快照中。

---

## 20. 错误处理

### 20.1 错误分类

```rust
enum FlowSessionError {
    InvalidEndpoint,
    UnsupportedTransportProtocol,
    InvalidPacketObservation,
    FlowIdentityConflict,
    SessionBoundaryAmbiguous,
    TcpSequenceAmbiguous,
    InvalidTimestamp,
    ResourceLimitExceeded,
    StateEvicted,
    EvidenceReferenceUnavailable,
    InternalError,
}
```

### 20.2 错误处理原则

- 单个报文无法处理，不应默认终止整个 Capture 分析。
- Flow Key 冲突必须通过完整身份比较处理。
- 序列空间无法确定时，保留 Unknown。
- 时间戳异常不能被静默修正。
- 状态淘汰必须生成事件。
- 证据引用缺失必须反映到结果质量中。
- 资源上限触发后，应报告分析能力受限。

### 20.3 结果质量

```rust
enum ReconstructionQuality {
    Complete,
    Partial,
    Incomplete,
    Ambiguous,
}
```

每个 Flow 和 Session 都应具有独立的重建质量。

---

## 21. 可观测性与性能指标

### 21.1 核心指标

| 指标 | 含义 |
|---|---|
| flow_created_total | 创建 Flow 总数 |
| flow_active | 当前活动 Flow 数量 |
| transport_session_created_total | 创建传输会话总数 |
| tcp_retransmission_total | 观察到的 TCP 重传事件 |
| tcp_out_of_order_total | 观察到的 TCP 乱序事件 |
| tcp_duplicate_ack_total | 重复 ACK 事件 |
| tcp_zero_window_total | Zero Window 事件 |
| flow_eviction_total | Flow 淘汰数量 |
| session_eviction_total | Session 淘汰数量 |
| flow_registry_memory_bytes | Flow Registry 内存估算 |
| sequence_range_count | 当前序列区间数量 |
| reconstruction_incomplete_total | 不完整重建数量 |

### 21.2 性能目标

性能指标需要在真实样本集上建立基线。

建议基准测试维度：

- 报文数量。
- Flow 数量。
- TCP Session 数量。
- 单 Flow 报文数量。
- 重传密度。
- 乱序密度。
- 多接口抓包。
- 大量短连接。
- 少量长连接。
- 双向和单向抓包。
- PCAP 与 PCAPNG。

不能只以每秒处理报文数评价性能，还应关注：

- 峰值内存。
- 状态增长速度。
- 单 Flow 状态更新开销。
- 资源淘汰比例。
- 最终重建质量。

---

## 22. 测试设计

### 22.1 单元测试

| 编号 | 测试内容 | 预期结果 |
|---|---|---|
| FSE-UT-001 | 双向 Flow Key 规范化 | 两方向得到相同 Key |
| FSE-UT-002 | 不同传输协议 | 不同 Flow |
| FSE-UT-003 | IPv4/IPv6 端点处理 | 地址族区分正确 |
| FSE-UT-004 | 方向判定 | AToB/BToA 正确 |
| FSE-UT-005 | Initiator 缺失 | 输出 Unknown |
| FSE-UT-006 | TCP 序列号回绕 | 模比较正确 |
| FSE-UT-007 | SYN 消耗序列号 | 区间计算正确 |
| FSE-UT-008 | FIN 消耗序列号 | 区间计算正确 |
| FSE-UT-009 | TCP 重传 | 识别候选重传 |
| FSE-UT-010 | Duplicate ACK | 识别重复 ACK |
| FSE-UT-011 | Fast Retransmit | 关联重复 ACK 与重传 |
| FSE-UT-012 | TCP Out-of-order | 识别乱序 |
| FSE-UT-013 | ACK 进展 | 序列空间比较正确 |
| FSE-UT-014 | RTT 样本 | 关联发送与 ACK |
| FSE-UT-015 | RTT 重传歧义 | 排除或标记歧义 |
| FSE-UT-016 | Zero Window | 正确识别 |
| FSE-UT-017 | Window Scale | 缩放计算正确 |
| FSE-UT-018 | Window Full | 不完整证据时不误判 |
| FSE-UT-019 | TCP FIN | 正确识别关闭过程 |
| FSE-UT-020 | TCP RST | 正确识别重置 |
| FSE-UT-021 | UDP 空闲超时 | 正确切分伪会话 |
| FSE-UT-022 | 捕获 EOF | 不误判正常关闭 |
| FSE-UT-023 | 单向抓包 | 方向不确定时保留 Unknown |
| FSE-UT-024 | 时间戳相同 | 稳定排序 |
| FSE-UT-025 | 资源淘汰 | 输出淘汰事件 |

### 22.2 集成测试

必须准备以下 PCAP 测试样本：

1. 完整 TCP 三次握手和四次挥手。
2. SYN 无响应。
3. SYN-ACK 无最终 ACK。
4. TCP RST。
5. TCP 数据重传。
6. Fast Retransmit。
7. Duplicate ACK。
8. TCP Out-of-order。
9. TCP Sequence Number Wraparound。
10. Zero Window。
11. Window Update。
12. RTT 重传歧义。
13. 单向 TCP 抓包。
14. 捕获从连接中途开始。
15. 捕获在连接未结束时终止。
16. UDP 双向通信。
17. UDP 单向通信。
18. UDP 长时间空闲。
19. 同一四元组多次 TCP 连接。
20. 大量并发 Flow。
21. PCAPNG 多接口报文。
22. 时间戳异常和报文记录乱序。
23. 重复镜像采集报文。
24. HTTP/1.1 Keep-Alive 多请求。
25. HTTP/2 多路复用预留样本。

### 22.3 性能测试

测试至少包含：

| 场景 | 验证目标 |
|---|---|
| 百万级报文 | 基础处理能力 |
| 十万级 Flow | 索引和内存能力 |
| 大量短连接 | 会话创建和回收 |
| 少量长连接 | 长期状态维护 |
| 高重传流量 | 序列区间管理 |
| 高乱序流量 | 重建窗口管理 |
| 单个超大 Flow | 单 Flow 资源上限 |
| 内存压力 | 状态淘汰和证据保留 |

### 22.4 验收标准

- 所有 Flow Key 规范化测试通过。
- 双向报文能够归入同一个 Flow。
- 不同 TCP 连接可以在同一 Flow 下形成不同 TransportSession。
- TCP 状态机能够识别完整握手、半开连接、FIN、RST 和不完整捕获。
- TCP 序列号回绕计算正确。
- 重传、乱序、Duplicate ACK 具有独立观察结果。
- RTT 样本排除明显重传歧义。
- UDP 不使用 TCP 状态机。
- Flow 与 Session 具有可追溯 Packet Reference。
- 资源上限触发时能够输出不完整状态和淘汰原因。
- 捕获 EOF 不会自动产生正常关闭结论。
- 相同输入和相同配置能够产生确定性重建结果。

---

## 23. 关键技术决策

| 决策编号 | 决策 | 结论 |
|---|---|---|
| SD-016 | Flow Identity | 使用双向规范化端点 |
| SD-017 | Flow 与 Session | 明确分离 |
| SD-018 | TCP Session Identity | 不能只使用五元组 |
| SD-019 | TCP State Machine | 使用离线观察状态机 |
| SD-020 | TCP Sequence | 使用模 \(2^{32}\) 比较 |
| SD-021 | Retransmission | 基于序列区间、ACK 和时间等多因素判断 |
| SD-022 | Packet Loss | 不将重传直接等同于丢包 |
| SD-023 | RTT | 使用 ACK 关联并处理重传歧义 |
| SD-024 | TCP Window | 区分原始窗口和缩放后的有效窗口 |
| SD-025 | UDP Session | 使用伪会话模型 |
| SD-026 | ApplicationSession | 与 TransportSession 独立 |
| SD-027 | HTTP/2 | 预留多路复用 Stream 关联 |
| SD-028 | Flow Lifecycle | 区分协议关闭、观察超时、捕获结束和资源淘汰 |
| SD-029 | Streaming | 同一 Flow 状态更新保持确定性 |
| SD-030 | Resource Management | 有界状态与可追溯淘汰 |
| SD-031 | Evidence | 行为事件必须关联原始报文引用 |

---

## 24. 与上下游规范的关系

### 24.1 上游：PCAP-SD-002

本规范依赖：

- PacketObservation。
- PacketReference。
- CaptureMetadata。
- PacketQuality。
- Packet Stream。
- TShark 解析结果标准化。

Flow & Session Engine 不再直接读取 TShark 原始输出。

### 24.2 下游：PCAP-SD-004

下一阶段将设计：

**PCAP-SD-004《Protocol Exchange Engine 详细技术设计》**

重点解决：

1. DNS Query/Response 关联。
2. DNS Transaction 生命周期。
3. TLS Handshake 消息关联。
4. TLS Alert 和握手阶段识别。
5. HTTP/1.x Request/Response 关联。
6. HTTP Keep-Alive 与流水线场景。
7. HTTP/2 Stream 多路复用。
8. 协议交互超时与未匹配请求。
9. ProtocolExchange 与 ApplicationSession 的关联。
10. 协议交互证据及时间线生成。

### 24.3 最终数据链路

```mermaid
flowchart TD
    A[PCAP / PCAPNG]
    B[TShark]
    C[PacketObservation]
    D[Flow Engine]
    E[TransportSession]
    F[ApplicationSession]
    G[Protocol Exchange Engine]
    H[ProtocolExchange]
    I[Anomaly Detection]
    J[Fault Diagnosis]
    K[Evidence / Report]

    A --> B --> C --> D --> E
    E --> F --> G --> H
    H --> I --> J --> K
```

---

## 25. 规范完成判定

PCAP-SD-003 完成后，Flow & Session Engine 的技术设计基线应覆盖：

- 双向 Flow 识别。
- 方向和发起方判定。
- TCP 连接生命周期。
- TCP 序列空间。
- 重传、乱序和 ACK 分析。
- RTT 与 TCP Window 分析。
- UDP 伪会话。
- ApplicationSession 关联。
- Flow 统计。
- 流式处理与资源管理。
- 证据引用。
- Crate 归属。
- 测试和验收标准。

本规范不再向 Flow & Session Engine 内部无限增加独立规范。实现过程中的字段细化、规则参数和测试样本应归入对应代码模块、配置和测试资产。

**本规范的核心交付是一个确定性、可追溯、有界资源的网络通信行为重建引擎，为后续协议交互分析和系统排错诊断提供可信输入。**