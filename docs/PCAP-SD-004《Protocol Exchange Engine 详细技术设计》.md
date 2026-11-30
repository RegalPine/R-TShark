# PCAP-SD-004《Protocol Exchange Engine 详细技术设计》

- **规范编号**：PCAP-SD-004
- **规范名称**：Protocol Exchange Engine 详细技术设计
- **所属系列**：PCAP-SD 系统排错功能技术架构设计
- **版本**：1.0
- **状态**：设计基线
- **技术语言**：Rust
- **上游依赖**：PCAP-SD-001、PCAP-SD-002、PCAP-SD-003
- **下游依赖**：异常检测与故障诊断组件

---

## 1. 设计目标

### 1.1 建设目标

Protocol Exchange Engine（以下简称 PEE）负责将 PacketObservation、TransportSession、ApplicationSession 等信息组织为具有协议语义的交互记录。

核心目标：

1. 从报文中识别协议消息。
2. 根据协议语义关联请求和响应。
3. 建立协议交互生命周期。
4. 识别请求超时、响应缺失、响应异常和交互延迟。
5. 识别 TLS 握手阶段及握手异常。
6. 支持 HTTP/1.x Keep-Alive 和多请求场景。
7. 为 HTTP/2 预留 Stream 多路复用能力。
8. 为每个协议交互建立报文级证据引用。
9. 支持不完整抓包和协议解码不完整场景。
10. 向异常检测和故障诊断提供标准化协议行为数据。

### 1.2 非目标

本组件不负责：

- 实现完整 DNS Resolver。
- 实际发起 DNS 查询。
- 执行 TLS 加解密。
- 还原无法从 PCAP 中观察到的加密应用数据。
- 实现 HTTP 客户端或服务器。
- 解释所有 HTTP 业务语义。
- 判断业务接口是否符合业务需求。
- 根据单次超时直接判断服务端故障。
- 执行网络修复。

### 1.3 核心设计原则

| 原则 | 说明 |
|---|---|
| Protocol-aware | 以协议语义而不是简单五元组关联 |
| Evidence-driven | 每个交互结论必须保留原始证据 |
| Incomplete-aware | 支持未观察到完整交互的场景 |
| Encryption-aware | 尊重 TLS 加密导致的可见性限制 |
| Multiplexing-aware | 支持一个传输会话承载多个应用交互 |
| Deterministic | 相同输入与配置产生一致结果 |
| Bounded | 交互状态和缓存有明确资源上限 |

---

## 2. 领域模型

### 2.1 Protocol Message

ProtocolMessage 是协议层识别出的单条逻辑消息。

例如：

- DNS Query。
- DNS Response。
- TLS ClientHello。
- TLS ServerHello。
- TLS Alert。
- HTTP Request。
- HTTP Response。
- HTTP/2 HEADERS。
- HTTP/2 DATA。

```rust
struct ProtocolMessage {
    message_id: ProtocolMessageId,
    protocol: ApplicationProtocol,
    message_type: ProtocolMessageType,

    capture_id: CaptureId,
    flow_id: Option<FlowId>,
    transport_session_id: Option<TransportSessionId>,
    application_session_id: Option<ApplicationSessionId>,

    direction: FlowDirection,

    timestamp: Option<Timestamp>,
    packet_references: Vec<PacketReference>,

    message_attributes: ProtocolMessageAttributes,
    parsing_quality: ProtocolParsingQuality,
}
```

### 2.2 ProtocolExchange

ProtocolExchange 是一个或多个协议消息按照协议语义组成的交互单元。

例如：

```text
DNS Query
    |
    +---- DNS Response
```

HTTP：

```text
HTTP Request
    |
    +---- HTTP Response
```

TLS：

```text
ClientHello
    |
    +---- ServerHello
              |
              +---- Encrypted Handshake Messages
              |
              +---- Finished
```

TLS 交互不能简单理解为一问一答，应采用阶段式握手模型。

```rust
struct ProtocolExchange {
    exchange_id: ProtocolExchangeId,

    protocol: ApplicationProtocol,
    exchange_type: ProtocolExchangeType,

    flow_id: Option<FlowId>,
    transport_session_id: Option<TransportSessionId>,
    application_session_id: Option<ApplicationSessionId>,

    started_at: Option<Timestamp>,
    completed_at: Option<Timestamp>,

    lifecycle_state: ProtocolExchangeState,

    request_messages: Vec<ProtocolMessageId>,
    response_messages: Vec<ProtocolMessageId>,

    evidence: Vec<PacketReference>,

    metrics: ProtocolExchangeMetrics,
    quality: ProtocolExchangeQuality,
}
```

### 2.3 Exchange 状态

```rust
enum ProtocolExchangeState {
    Observed,
    Pending,
    Completed,
    Rejected,
    TimedOut,
    Incomplete,
    Ambiguous,
}
```

状态说明：

| 状态 | 说明 |
|---|---|
| Observed | 已观察到协议消息 |
| Pending | 已识别请求或交互起始消息，等待后续消息 |
| Completed | 已观察到满足完成条件的消息 |
| Rejected | 协议明确拒绝或交互被拒绝 |
| TimedOut | 根据观察窗口和规则判定超时 |
| Incomplete | 捕获结束或数据不足，无法完成关联 |
| Ambiguous | 存在多个可能关联目标 |

注意：

- `TimedOut` 是分析结论，不等于协议一定失败。
- `Incomplete` 不等于服务端没有响应。
- `Rejected` 必须有明确协议拒绝证据。

### 2.4 交互质量

```rust
enum ProtocolExchangeQuality {
    Complete,
    Partial,
    IncompleteCapture,
    EncryptedVisibilityLimited,
    AmbiguousCorrelation,
    Malformed,
}
```

交互状态与质量必须独立。例如，某个 Exchange 可以处于 `Completed`，但其质量为 `Partial`，因为请求或响应中的部分字段无法解析。

---

## 3. 总体架构

### 3.1 模块架构

```mermaid
flowchart TB
    A[PacketObservation Stream]
    B[Flow & Session Events]
    C[Protocol Message Extractor]

    subgraph PEE[Protocol Exchange Engine]
        D[Protocol Classifier]
        E[Message Normalizer]
        F[DNS Exchange Analyzer]
        G[TLS Handshake Analyzer]
        H[HTTP Exchange Analyzer]
        I[HTTP2 Stream Analyzer]
        J[Correlation Engine]
        K[Exchange Lifecycle Manager]
        L[Timeout Evaluator]
        M[Evidence Association]
    end

    N[ProtocolMessage]
    O[ProtocolExchange]
    P[Exchange Events]
    Q[Anomaly Detection]

    A --> C
    B --> C
    C --> D
    D --> E
    E --> F
    E --> G
    E --> H
    E --> I

    F --> J
    G --> J
    H --> J
    I --> J

    J --> K
    K --> L
    K --> M

    M --> N
    K --> O
    K --> P
    O --> Q
```

### 3.2 组件职责

| 组件 | 职责 |
|---|---|
| Protocol Classifier | 协议识别和分类 |
| Message Extractor | 从标准化报文中提取协议消息 |
| Message Normalizer | 统一消息字段和语义 |
| DNS Exchange Analyzer | DNS 事务重建 |
| TLS Handshake Analyzer | TLS 握手重建 |
| HTTP Exchange Analyzer | HTTP/1.x 请求响应关联 |
| HTTP2 Stream Analyzer | HTTP/2 Stream 关联 |
| Correlation Engine | 消息关联 |
| Lifecycle Manager | Exchange 状态管理 |
| Timeout Evaluator | 超时计算 |
| Evidence Association | 交互证据关联 |

### 3.3 分层原则

协议解析与协议交互关联必须分离：

```text
Packet
  |
  v
Protocol Message Extraction
  |
  v
Protocol Message Normalization
  |
  v
Protocol-specific Correlation
  |
  v
Protocol Exchange
  |
  v
Exchange Lifecycle
```

TShark 提供协议解码结果，PEE 不重新实现完整的协议解码器。

但 TShark 解码字段不能直接作为最终业务领域对象，必须经过标准化与关联处理。

---

## 4. 协议消息提取

### 4.1 输入来源

消息提取可以使用：

1. PacketObservation 中已经标准化的协议字段。
2. TShark Detailed Parsing 的扩展字段。
3. Flow & Session Engine 的方向和会话信息。
4. 协议专用的补充解析器。

### 4.2 消息提取结果

```rust
struct ExtractedProtocolMessage {
    protocol: ApplicationProtocol,
    message_type: ProtocolMessageType,

    direction: FlowDirection,

    message_sequence: Option<u64>,
    stream_identifier: Option<u64>,

    timestamp: Option<Timestamp>,

    attributes: ProtocolMessageAttributes,
    packet_references: Vec<PacketReference>,

    completeness: MessageCompleteness,
}
```

### 4.3 消息边界

必须考虑：

- 一个协议消息可能跨多个 TCP Segment。
- 一个 TCP Segment 可能承载多个协议消息。
- 一个 HTTP Request 可能跨多个报文。
- 一个 HTTP Response 可能跨多个报文。
- 一个 TLS Record 可能跨多个 TCP Segment。
- HTTP/2 一个连接可能包含多个并发 Stream。

因此，不能采用“一包一消息”的模型。

### 4.4 消息解析质量

```rust
enum MessageCompleteness {
    Complete,
    Partial,
    Truncated,
    Unknown,
}
```

消息解析失败不能直接阻断整个 Flow 的其他协议分析。

---

## 5. DNS Exchange Analyzer

### 5.1 设计目标

DNS Analyzer 负责识别 DNS Query 与 Response，建立 DNS Transaction，并计算 DNS 查询响应耗时。

支持：

- UDP DNS。
- TCP DNS。
- Query/Response 匹配。
- NXDOMAIN。
- SERVFAIL。
- REFUSED。
- 超时。
- 重复响应。
- 重试。
- 无匹配响应。

### 5.2 DNS Transaction

```rust
struct DnsTransaction {
    transaction_id: DnsTransactionId,

    flow_id: FlowId,
    transport_session_id: Option<TransportSessionId>,

    query: Option<ProtocolMessageId>,
    responses: Vec<ProtocolMessageId>,

    query_name: Option<String>,
    query_type: Option<u16>,
    query_class: Option<u16>,

    response_code: Option<u16>,

    started_at: Option<Timestamp>,
    completed_at: Option<Timestamp>,

    state: ProtocolExchangeState,
    rtt: Option<Duration>,

    quality: ProtocolExchangeQuality,
}
```

### 5.3 DNS 关联键

DNS Transaction ID 不能作为唯一关联键。

建议使用：

```text
Capture ID
+ Transport Context
+ Client Endpoint
+ Server Endpoint
+ DNS Transaction ID
+ Query Name
+ Query Type
+ Query Class
```

其中：

- UDP 必须考虑源和目的端点。
- TCP 必须考虑 TransportSession。
- 同一个 Transaction ID 可以被重复使用。
- 同一个 Query 可能产生多个响应。
- NAT 或代理环境可能改变端点观察结果。

关联键是候选筛选条件，最终还必须验证请求响应方向及消息内容。

### 5.4 DNS 状态

```rust
enum DnsTransactionState {
    QueryObserved,
    ResponseObserved,
    Completed,
    TimedOut,
    Retried,
    UnmatchedResponse,
    Ambiguous,
    Incomplete,
}
```

### 5.5 DNS 响应判定

| DNS Response Code | 语义 |
|---|---|
| NOERROR | 查询成功响应，不保证一定存在目标记录 |
| NXDOMAIN | 查询名称不存在 |
| SERVFAIL | 服务器处理失败 |
| REFUSED | 请求被拒绝 |
| FORMERR | 请求格式错误 |
| NOTIMP | 操作不受支持 |

不能将 NXDOMAIN 和 SERVFAIL 混为一类。

NOERROR 也不一定意味着查询获得了所需地址记录，需要检查 Answer Section 和相关记录。

### 5.6 DNS 重试识别

重试判定应结合：

- Query Name。
- Query Type。
- Query Class。
- Transaction ID。
- 请求方向。
- 时间间隔。
- 前序请求是否已有响应。

重复 Query 不一定就是重试，也可能是多个客户端请求或应用层重复调用。

应将判断结果分为：

```rust
enum DnsRetryClassification {
    ConfirmedRetry,
    PossibleRetry,
    IndependentQuery,
    Unknown,
}
```

### 5.7 DNS 超时

DNS Timeout 必须依赖分析配置：

```rust
struct DnsTimeoutPolicy {
    udp_timeout: Duration,
    tcp_timeout: Duration,
}
```

必须区分：

- 协议交互超时。
- 抓包观察窗口结束。
- Capture EOF。
- 分析任务超时。

当捕获文件在等待窗口结束前结束时，应优先标记为 `Incomplete`，而不是 `TimedOut`。

### 5.8 DNS 证据

每个 DNS Transaction 至少关联：

- Query Packet Reference。
- Response Packet Reference。
- 重试报文。
- DNS Response Code。
- 查询名称和类型。
- RTT。
- 匹配质量。

---

## 6. TLS Handshake Analyzer

### 6.1 设计目标

TLS Analyzer 负责从可见的 TLS 协议消息中重建握手阶段和交互状态。

支持：

- TLS ClientHello。
- TLS ServerHello。
- TLS Alert。
- TLS 版本协商。
- Cipher Suite 协商。
- SNI（可见时）。
- ALPN（可见时）。
- 握手完成观察。
- 握手超时。
- 握手中断。

### 6.2 TLS Handshake Session

```rust
struct TlsHandshakeSession {
    handshake_id: TlsHandshakeId,

    transport_session_id: TransportSessionId,
    application_session_id: Option<ApplicationSessionId>,

    client_hello: Option<ProtocolMessageId>,
    server_hello: Option<ProtocolMessageId>,

    negotiated_version: Option<String>,
    cipher_suite: Option<String>,

    server_name: Option<String>,
    alpn_protocol: Option<String>,

    handshake_started_at: Option<Timestamp>,
    handshake_completed_at: Option<Timestamp>,

    state: TlsHandshakeState,
    quality: ProtocolExchangeQuality,

    evidence: Vec<PacketReference>,
}
```

### 6.3 TLS 状态

```rust
enum TlsHandshakeState {
    Unknown,
    ClientHelloObserved,
    ServerHelloObserved,
    Handshaking,
    Completed,
    Alerted,
    TimedOut,
    Incomplete,
    Ambiguous,
}
```

### 6.4 TLS 1.2 与 TLS 1.3 差异

TLS 1.2 和 TLS 1.3 的握手消息可见性存在差异。

TLS 1.3 中，ServerHello 之后的部分握手消息受到加密保护。

因此：

- 不应要求从普通 PCAP 中解析出全部 TLS 握手消息。
- 应区分明文可见消息和加密不可见消息。
- 不能将不可见消息当作不存在。
- 无法确认 Finished 时，应保留握手完成状态的不确定性。
- TLS 1.3 的 EncryptedExtensions 等消息不能假设总能从未解密的 PCAP 中获得。

### 6.5 TLS 握手完成判定

TLS 握手完成必须区分：

1. 已观察到完整可见握手证据。
2. 根据协议状态和可见记录推断握手完成。
3. 只能观察到握手开始。
4. 握手期间观察到 Alert。
5. 抓包结束，握手状态未知。

定义：

```rust
enum TlsCompletionConfidence {
    Confirmed,
    Inferred,
    Unknown,
}
```

不能仅凭 ClientHello 和 ServerHello 就将 TLS 握手标记为 Confirmed。

### 6.6 TLS Alert

```rust
struct TlsAlertObservation {
    level: Option<u8>,
    description: Option<u8>,
    direction: FlowDirection,
    packet_reference: PacketReference,
}
```

Alert 应记录：

- 方向。
- Alert Level（可见时）。
- Alert Description（可见时）。
- TLS 版本。
- 发生的握手阶段。
- 前序消息。
- 是否为连接终止相关 Alert。

TLS 1.3 的 Alert 消息通常加密，未解密的抓包可能无法看到具体 Alert Description。

### 6.7 TLS 握手时间

建议提供：

- ClientHello 到 ServerHello 时间。
- 可见握手阶段间隔。
- 握手开始到确认完成的时间。
- 握手过程中 Alert 时间。
- 握手不完整时的观察持续时间。

指标必须注明是完整 RTT、部分握手耗时还是观察时间差。

### 6.8 TLS 加密可见性边界

以下内容可能无法从普通 PCAP 中直接获得：

- 加密后的 HTTP 请求和响应。
- TLS 1.3 加密握手消息。
- 加密 Alert 的具体内容。
- 加密应用数据的真实语义。

系统必须输出：

```rust
enum TlsVisibilityLevel {
    PlaintextVisible,
    HandshakePartiallyVisible,
    EncryptedPayloadOnly,
    DecryptionAvailable,
    Unknown,
}
```

即使具备密钥文件，也必须将解密能力作为独立能力配置，并明确记录密钥来源与解密结果质量。

---

## 7. HTTP/1.x Exchange Analyzer

### 7.1 设计目标

HTTP/1.x Analyzer 负责请求响应关联和应用层交互状态重建。

首期支持：

- HTTP Request。
- HTTP Response。
- HTTP Method。
- Request Target。
- HTTP Version。
- Status Code。
- Header 摘要。
- Content-Length。
- Transfer-Encoding。
- Keep-Alive。
- 多请求和多响应。
- 未匹配请求响应。
- 请求响应耗时。

### 7.2 HTTP Exchange

```rust
struct HttpExchange {
    exchange_id: ProtocolExchangeId,

    application_session_id: ApplicationSessionId,
    transport_session_id: TransportSessionId,

    request: Option<ProtocolMessageId>,
    response: Option<ProtocolMessageId>,

    method: Option<String>,
    request_target: Option<String>,
    status_code: Option<u16>,

    started_at: Option<Timestamp>,
    completed_at: Option<Timestamp>,

    state: ProtocolExchangeState,

    request_bytes: Option<u64>,
    response_bytes: Option<u64>,

    duration: Option<Duration>,

    quality: ProtocolExchangeQuality,
}
```

### 7.3 HTTP Request/Response 关联

HTTP/1.x 请求和响应通常通过同一连接上的协议顺序进行关联。

不能仅根据：

- TCP 包序号。
- HTTP Method。
- URL。
- 时间戳。
- 五元组。

单独建立关联。

应综合：

- TransportSession。
- 应用会话。
- HTTP 消息方向。
- 消息解析顺序。
- 请求响应队列。
- HTTP 协议语义。

### 7.4 Keep-Alive

HTTP/1.1 Keep-Alive 允许同一 TCP 连接上存在多个请求响应交互。

例如：

```text
TCP Connection
    |
    +-- Request 1
    |      |
    |      +-- Response 1
    |
    +-- Request 2
    |      |
    |      +-- Response 2
    |
    +-- Request 3
           |
           +-- Response 3
```

不能将 TCP 连接关闭作为单个 HTTP Exchange 的结束条件。

### 7.5 HTTP Pipelining

HTTP/1.1 Pipelining 允许在前序响应尚未完成时发送后续请求。

因此：

- 必须支持多个 Pending Request。
- 响应关联必须遵循 HTTP/1.1 语义。
- 不得仅凭最近一个 Request 关联 Response。
- 当响应缺失或消息边界不完整时，后续关联质量应下降。

### 7.6 HTTP 消息边界

HTTP 消息可能通过以下方式确定消息体边界：

- Content-Length。
- Transfer-Encoding: chunked。
- 无消息体的响应语义。
- 连接关闭分隔。

必须避免将一个 HTTP 消息体错误拆分为多个独立 HTTP Message。

特别需要处理：

- `HEAD` 响应。
- `1xx` Informational Response。
- `204 No Content`。
- `304 Not Modified`。
- `CONNECT` 隧道切换。
- Chunked Transfer Encoding。

### 7.7 HTTP Response 分类

HTTP 状态码应按类别进行标准化：

| 类别 | 范围 |
|---|---|
| Informational | 1xx |
| Successful | 2xx |
| Redirection | 3xx |
| Client Error | 4xx |
| Server Error | 5xx |

注意：

- 1xx 不应直接作为最终 Response。
- 101 Switching Protocols 是协议升级场景。
- 3xx 不一定表示系统异常。
- 4xx 不一定表示服务端故障。
- 5xx 是服务端响应错误的证据，但不能直接确定根因。

### 7.8 HTTP 超时

HTTP Request 超时必须区分：

- 请求报文未完整观察到。
- 请求完整，但没有观察到响应。
- 响应已经开始，但没有观察到完整响应。
- 捕获在响应前结束。
- TCP 连接已经重置。
- HTTP 消息解析失败。

状态模型：

```rust
enum HttpExchangeFailureType {
    RequestIncomplete,
    ResponseNotObserved,
    ResponseIncomplete,
    ConnectionReset,
    ProtocolMalformed,
    CaptureIncomplete,
    Unknown,
}
```

---

## 8. HTTP/2 Stream Analyzer

### 8.1 建设目标

HTTP/2 在 P1 阶段提供架构支持和基础 Stream 关联能力。

HTTP/2 不应将 TCP TransportSession 当作单一 HTTP Exchange。

### 8.2 模型

```rust
struct Http2Stream {
    stream_id: u32,

    application_session_id: ApplicationSessionId,
    transport_session_id: TransportSessionId,

    request_headers: Option<ProtocolMessageId>,
    response_headers: Option<ProtocolMessageId>,

    data_messages: Vec<ProtocolMessageId>,

    state: Http2StreamState,

    started_at: Option<Timestamp>,
    completed_at: Option<Timestamp>,
}
```

### 8.3 Stream 状态

```rust
enum Http2StreamState {
    Idle,
    Open,
    HalfClosedLocal,
    HalfClosedRemote,
    Closed,
    Reset,
    Incomplete,
}
```

### 8.4 Stream 关联

```text
HTTP/2 ApplicationSession
    |
    +-- Stream 1
    |     +-- Request
    |     +-- Response
    |
    +-- Stream 3
    |     +-- Request
    |     +-- Response
    |
    +-- Stream 5
          +-- Request
          +-- Response
```

每个 Stream 必须独立维护生命周期。

### 8.5 HTTP/2 解析限制

HTTP/2 需要考虑：

- HPACK Header Compression。
- SETTINGS 协商。
- Stream ID。
- HEADERS。
- DATA。
- RST_STREAM。
- GOAWAY。
- CONTINUATION。
- END_STREAM。
- 多路复用。

如果解码器不能还原 Header，应保留 Stream 级别的可见信息，而不是将其判定为无效流量。

### 8.6 HTTP/2 与 TLS

HTTP/2 常通过 TLS 传输。

普通加密 PCAP 中可能只能观察到：

- TLS 连接。
- ALPN 协商信息（可见时）。
- 加密数据长度。
- 数据方向。
- 时间分布。

无法解密时，不应声称已经完成 HTTP/2 Stream 重建。

---

## 9. Correlation Engine

### 9.1 职责

Correlation Engine 负责根据协议专用规则匹配消息并创建 ProtocolExchange。

它不负责完整协议解码。

### 9.2 关联策略

```rust
trait ProtocolCorrelationStrategy {
    fn correlate(
        &self,
        message: &ProtocolMessage,
        context: &CorrelationContext,
    ) -> CorrelationResult;
}
```

### 9.3 关联结果

```rust
enum CorrelationResult {
    Matched(ProtocolExchangeId),
    Created(ProtocolExchangeId),
    Pending,
    Unmatched,
    Ambiguous(Vec<ProtocolExchangeId>),
    Rejected,
}
```

### 9.4 关联规则优先级

推荐优先级：

1. 协议定义的明确关联标识。
2. TransportSession 和应用会话上下文。
3. 消息方向。
4. 协议消息顺序。
5. 协议专用字段。
6. 时间窗口。
7. 候选匹配评分。

时间接近不能替代协议语义。

### 9.5 候选匹配评分

当存在多个候选时，可以使用评分辅助选择：

```rust
struct CorrelationCandidate {
    exchange_id: ProtocolExchangeId,
    score: f64,
    reasons: Vec<String>,
}
```

但评分不应掩盖不确定性。

当多个候选的匹配质量无法区分时，结果必须为 `Ambiguous`。

---

## 10. 超时与生命周期管理

### 10.1 Timeout Policy

```rust
struct ProtocolTimeoutPolicy {
    dns_timeout: Duration,
    tls_handshake_timeout: Duration,
    http_response_timeout: Duration,
    exchange_idle_timeout: Duration,
}
```

不同协议应拥有独立超时策略。

### 10.2 时间来源

时间判断必须使用 Capture 报文时间戳，而不是程序运行时墙钟。

### 10.3 三种超时

| 超时 | 含义 |
|---|---|
| Protocol Timeout | 协议交互超过配置时间阈值 |
| Observation Timeout | 当前观察窗口内没有观察到后续消息 |
| Task Timeout | 分析任务执行时间超过限制 |

三者必须分别记录。

### 10.4 EOF 处理

Capture EOF 时：

- 已完成 Exchange 保持 Completed。
- 未完成 Exchange 标记 Incomplete。
- 不允许把所有 Pending Exchange 自动改为 TimedOut。
- 如果 EOF 前已经超过协议观察阈值，可以保留超时证据，但需要记录捕获边界和观察质量。

### 10.5 状态保留

完成的 Exchange 可以进行压缩归档。

Pending Exchange 必须受到：

- 最大 Pending 数量。
- 最大消息引用数量。
- 最大单个 Exchange 生命周期。
- 最大解析缓存。
- 最大关联候选数。

等资源约束。

---

## 11. Evidence 设计

### 11.1 证据结构

```rust
struct ProtocolExchangeEvidence {
    exchange_id: ProtocolExchangeId,

    message_id: Option<ProtocolMessageId>,

    packet_references: Vec<PacketReference>,

    evidence_type: ProtocolEvidenceType,

    timestamp: Option<Timestamp>,

    confidence: ConfidenceLevel,
}
```

### 11.2 证据类型

```rust
enum ProtocolEvidenceType {
    RequestObserved,
    ResponseObserved,

    QueryObserved,
    DnsResponseObserved,

    ClientHelloObserved,
    ServerHelloObserved,
    TlsAlertObserved,

    HttpRequestObserved,
    HttpResponseObserved,

    StreamResetObserved,
    ProtocolTimeoutObserved,
    IncompleteCaptureObserved,
}
```

### 11.3 证据追溯

任意 ProtocolExchange 必须能够追溯：

```text
ProtocolExchange
    |
    +-- ProtocolMessage
    |      |
    |      +-- PacketReference
    |
    +-- Correlation Rule
    |
    +-- Timeout Policy
    |
    +-- Reconstruction Quality
```

### 11.4 证据与推断分离

例如：

```text
Observed:
DNS Query was observed.

Observed:
No matching DNS Response was found in the capture.

Inferred:
The DNS transaction may have timed out.

Not justified:
The DNS server is down.
```

---

## 12. 标准输出模型

### 12.1 Exchange Summary

```rust
struct ProtocolExchangeSummary {
    exchange_id: ProtocolExchangeId,
    protocol: ApplicationProtocol,

    state: ProtocolExchangeState,
    quality: ProtocolExchangeQuality,

    started_at: Option<Timestamp>,
    completed_at: Option<Timestamp>,

    duration: Option<Duration>,

    request_observed: bool,
    response_observed: bool,

    evidence_count: usize,
}
```

### 12.2 协议专用属性

```rust
enum ProtocolExchangeAttributes {
    Dns(DnsExchangeAttributes),
    Tls(TlsExchangeAttributes),
    Http(HttpExchangeAttributes),
    Http2(Http2ExchangeAttributes),
}
```

协议专用属性必须保持类型安全，不能全部塞入一个无约束 JSON 字段。

### 12.3 统一结果

```rust
struct ProtocolExchangeResult {
    capture_id: CaptureId,

    exchanges: Vec<ProtocolExchangeSummary>,

    total_count: u64,
    completed_count: u64,
    pending_count: u64,
    incomplete_count: u64,
    ambiguous_count: u64,

    analysis_quality: ProtocolExchangeQuality,
}
```

---

## 13. Crate 归属

继续沿用九个既有 Crate，不增加新 Crate。

| Crate | 职责 |
|---|---|
| pcap-domain | ProtocolMessage、ProtocolExchange 领域对象及协议状态模型 |
| pcap-application | 协议交互分析用例及执行编排 |
| pcap-ports | 协议消息输入、交换结果存储抽象 |
| pcap-adapter-tshark | TShark 协议字段和解码输出适配 |
| pcap-adapter-filesystem | Capture 访问 |
| pcap-infrastructure | 交互索引、缓存、资源管理 |
| pcap-contracts | 对外 Exchange DTO |
| pcap-mcp | MCP 工具 |
| pcap-mcp-server | 依赖装配 |

### 13.1 推荐代码结构

```text
crates/
├── pcap-domain/
│   └── src/
│       └── protocol_exchange/
│           ├── entity.rs
│           ├── message.rs
│           ├── lifecycle.rs
│           ├── correlation.rs
│           ├── dns/
│           │   ├── transaction.rs
│           │   └── state.rs
│           ├── tls/
│           │   ├── handshake.rs
│           │   └── state.rs
│           ├── http/
│           │   ├── exchange.rs
│           │   ├── message.rs
│           │   └── state.rs
│           └── http2/
│               ├── stream.rs
│               └── state.rs
│
├── pcap-application/
│   └── src/
│       └── protocol_exchange/
│           ├── analyze.rs
│           ├── coordinator.rs
│           ├── extractor.rs
│           ├── correlator.rs
│           ├── lifecycle.rs
│           └── evidence.rs
│
├── pcap-infrastructure/
│   └── src/
│       └── protocol_exchange/
│           ├── exchange_registry.rs
│           ├── correlation_index.rs
│           └── resource_manager.rs
│
└── pcap-contracts/
    └── src/
        └── protocol_exchange.rs
```

### 13.2 依赖约束

- Domain 不依赖 TShark。
- Domain 不依赖 MCP。
- Domain 不依赖 Tokio。
- 协议专用领域模型不能依赖某个具体 TShark 输出格式。
- Application 负责调用解析和关联能力。
- Infrastructure 负责索引和缓存实现。
- MCP 仅暴露应用层分析能力。

---

## 14. 配置设计

建议初始配置：

```toml
[protocol_exchange]
enable_dns = true
enable_tls = true
enable_http1 = true
enable_http2 = false

[protocol_exchange.dns]
udp_timeout_ms = 3000
tcp_timeout_ms = 5000
enable_retry_detection = true

[protocol_exchange.tls]
handshake_timeout_ms = 10000
enable_alert_detection = true

[protocol_exchange.http]
response_timeout_ms = 30000
enable_keep_alive = true
enable_pipelining = true

[protocol_exchange.http2]
enable_stream_tracking = false

[protocol_exchange.resource]
max_pending_exchanges = 100000
max_messages_per_exchange = 4096
max_correlation_candidates = 32
max_evidence_references = 128
```

上述值是初始配置基线，必须根据样本和性能测试调整。

---

## 15. 异常与故障诊断接口

### 15.1 输出给异常检测组件

PEE 负责输出协议交互事实和行为观察。

例如：

```text
DNS_QUERY_OBSERVED
DNS_RESPONSE_OBSERVED
DNS_RESPONSE_CODE_NXDOMAIN
DNS_TRANSACTION_INCOMPLETE
DNS_TRANSACTION_TIMED_OUT

TLS_CLIENT_HELLO_OBSERVED
TLS_SERVER_HELLO_OBSERVED
TLS_ALERT_OBSERVED
TLS_HANDSHAKE_INCOMPLETE

HTTP_REQUEST_OBSERVED
HTTP_RESPONSE_OBSERVED
HTTP_RESPONSE_5XX
HTTP_RESPONSE_UNMATCHED
HTTP_EXCHANGE_INCOMPLETE
```

这些事件不是最终故障结论。

### 15.2 下游诊断使用

异常检测组件可以结合：

- DNS Transaction 状态。
- TLS 握手状态。
- HTTP Exchange 状态。
- TCP 重传和 RST。
- RTT 分布。
- Capture 完整性。
- 相关证据。

构建故障假设。

例如：

```text
DNS Transaction Incomplete
        +
TCP Retransmission Observed
        +
Capture Complete
        |
        v
Possible DNS Reachability Problem
```

但最终仍需考虑：

- DNS 服务器是否实际收到请求。
- 响应是否通过其他路径返回。
- 是否存在抓包点方向限制。
- 是否存在 DNS Proxy。
- 是否存在网络中间设备。

---

## 16. MCP 工具接口影响

本规范不要求立即新增 MCP Tool。

继续使用既定 MVP 工具：

- `troubleshooting_analyze`
- `anomaly_detect`
- `evidence_get`
- `flow_analyze`
- `session_analyze`

其中：

- `flow_analyze` 提供 Flow 和 TransportSession 视图。
- `session_analyze` 提供会话分析。
- `troubleshooting_analyze` 可以调用 PEE 并输出协议交互结果。
- `anomaly_detect` 消费协议交互事件。
- `evidence_get` 获取具体报文证据。

未来如果独立协议交互分析成为明确的用户场景，再评估是否增加 `protocol_analyze`。

不能为了内部模块数量而增加 MCP 工具数量。

---

## 17. 测试设计

### 17.1 DNS 测试

| 编号 | 测试内容 |
|---|---|
| PEE-DNS-001 | 正常 Query/Response |
| PEE-DNS-002 | NXDOMAIN |
| PEE-DNS-003 | SERVFAIL |
| PEE-DNS-004 | REFUSED |
| PEE-DNS-005 | DNS Query 无响应 |
| PEE-DNS-006 | DNS 重试 |
| PEE-DNS-007 | 相同 Transaction ID 的不同请求 |
| PEE-DNS-008 | 重复 Response |
| PEE-DNS-009 | UDP DNS |
| PEE-DNS-010 | TCP DNS |
| PEE-DNS-011 | Capture EOF |
| PEE-DNS-012 | DNS 消息截断 |

### 17.2 TLS 测试

| 编号 | 测试内容 |
|---|---|
| PEE-TLS-001 | TLS 1.2 正常握手 |
| PEE-TLS-002 | TLS 1.3 可见握手阶段 |
| PEE-TLS-003 | ClientHello 无响应 |
| PEE-TLS-004 | ServerHello 后捕获中断 |
| PEE-TLS-005 | TLS Alert |
| PEE-TLS-006 | TLS 版本协商失败 |
| PEE-TLS-007 | ALPN 可见性 |
| PEE-TLS-008 | SNI 可见性 |
| PEE-TLS-009 | 加密握手消息不可见 |
| PEE-TLS-010 | TLS 重传 |
| PEE-TLS-011 | TLS 握手超时 |
| PEE-TLS-012 | 加密 Payload 可见性限制 |

### 17.3 HTTP 测试

| 编号 | 测试内容 |
|---|---|
| PEE-HTTP-001 | 单 Request/Response |
| PEE-HTTP-002 | Keep-Alive 多请求 |
| PEE-HTTP-003 | HTTP Pipelining |
| PEE-HTTP-004 | HTTP 1xx |
| PEE-HTTP-005 | HTTP 2xx |
| PEE-HTTP-006 | HTTP 3xx |
| PEE-HTTP-007 | HTTP 4xx |
| PEE-HTTP-008 | HTTP 5xx |
| PEE-HTTP-009 | Chunked Response |
| PEE-HTTP-010 | Content-Length |
| PEE-HTTP-011 | HEAD 请求 |
| PEE-HTTP-012 | CONNECT |
| PEE-HTTP-013 | Request 无响应 |
| PEE-HTTP-014 | Response 不完整 |
| PEE-HTTP-015 | TCP RST 中断 HTTP |
| PEE-HTTP-016 | 多请求响应乱序输入 |

### 17.4 HTTP/2 测试

| 编号 | 测试内容 |
|---|---|
| PEE-H2-001 | 单 Stream |
| PEE-H2-002 | 多路复用 |
| PEE-H2-003 | Stream Reset |
| PEE-H2-004 | GOAWAY |
| PEE-H2-005 | HPACK 解码 |
| PEE-H2-006 | HEADERS/CONTINUATION |
| PEE-H2-007 | TLS 加密不可见 |
| PEE-H2-008 | Capture EOF |

### 17.5 综合测试

- 同一 TCP Session 上多个 HTTP Exchange。
- 同一 Flow 多个 TCP TransportSession。
- DNS Query/Response 与 TCP 异常关联。
- TLS 握手与 TCP 重传关联。
- HTTP 超时与 TCP RST 关联。
- 多协议并发分析。
- 大量 Pending Exchange。
- 大型 PCAP 下的状态回收。
- 相同输入的确定性复现。

---

## 18. 验收标准

PEE 的第一阶段验收必须满足：

1. DNS Query/Response 可以建立事务关联。
2. DNS Transaction ID 不作为唯一关联键。
3. DNS 重试和重复响应具有独立识别结果。
4. TLS 握手能够重建可见阶段。
5. TLS 加密可见性限制被明确表达。
6. TLS Alert 能够与握手上下文关联。
7. HTTP/1.x 支持 Keep-Alive 多请求。
8. HTTP Request/Response 不以 TCP 包为关联单位。
9. HTTP Pipelining 不产生错误的请求响应配对。
10. HTTP 1xx 与最终响应能够正确区分。
11. HTTP/2 数据模型支持多个并发 Stream。
12. 不完整捕获不会被自动解释为协议超时。
13. 所有 Exchange 均可追溯到原始 Packet Reference。
14. 关联不确定时支持 Ambiguous。
15. 资源达到上限时可以安全终止或降级分析。
16. 相同输入和相同配置具有确定性。

---

## 19. 关键技术决策

| 编号 | 决策 | 结论 |
|---|---|---|
| SD-032 | Protocol Message | 与 Packet 独立 |
| SD-033 | Protocol Exchange | 独立领域对象 |
| SD-034 | DNS Correlation | 不以 Transaction ID 单独关联 |
| SD-035 | DNS Retry | 独立识别重试和重复查询 |
| SD-036 | TLS Visibility | 显式区分明文可见和加密不可见 |
| SD-037 | TLS Completion | 区分确认完成与推断完成 |
| SD-038 | HTTP Correlation | 基于应用消息顺序与协议语义 |
| SD-039 | HTTP Keep-Alive | 一个 TransportSession 支持多个 Exchange |
| SD-040 | HTTP Pipelining | 支持多个 Pending Request |
| SD-041 | HTTP/2 | 采用 Stream 级交互模型 |
| SD-042 | Timeout | 区分协议超时、观察超时和任务超时 |
| SD-043 | EOF | 不将捕获结束自动视为超时 |
| SD-044 | Correlation | 不确定时允许 Ambiguous |
| SD-045 | Evidence | 每个 Exchange 关联原始报文证据 |

---

## 20. 规范完成判定

PCAP-SD-004 完成后，协议交互重建技术设计覆盖：

- DNS Transaction。
- TLS Handshake。
- HTTP/1.x Request/Response。
- HTTP Keep-Alive。
- HTTP Pipelining。
- HTTP/2 Stream。
- 协议消息提取。
- 协议语义关联。
- Exchange 生命周期。
- 超时处理。
- 加密可见性边界。
- 证据追溯。
- 资源约束。
- 测试与验收。

本规范不再为每个 DNS、TLS、HTTP 子协议单独扩展一套技术架构文档。具体协议字段映射、检测参数和测试样本归入实现配置及测试资产。

**最终交付：形成统一的 Protocol Exchange 抽象，使系统可以从离散报文重建 DNS、TLS、HTTP 等协议的真实交互过程，并为后续系统故障诊断提供可复核的数据依据。**