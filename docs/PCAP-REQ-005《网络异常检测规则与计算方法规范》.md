# PCAP-REQ-005《网络异常检测规则与计算方法规范》

- 文档编号：PCAP-REQ-005
- 版本：V1.0
- 状态：设计基线
- 所属产品：PCAP Troubleshooting MCP Server
- 上游文档：PCAP-REQ-001 至 PCAP-REQ-004

---

## 1. 设计目标

定义网络系统排错所需的基础异常检测规则、计算方法、检测条件、证据要求及误报控制机制。

本规范解决以下问题：

1. 如何从 TShark 解析结果识别网络异常？
2. 如何判断 TCP 重传、重复 ACK 和连接失败？
3. 如何计算 RTT、吞吐量和请求响应耗时？
4. 如何识别 DNS、TLS、HTTP 交互异常？
5. 如何避免因捕获不完整而产生错误判断？
6. 如何保证检测结果可以重复计算和独立验证？

## 2. 算法设计原则

### 2.1 分层检测

异常检测分为四个层次：

| 层次 | 名称 | 职责 |
|---|---|---|
| L1 | Protocol Observation | 提取协议事实 |
| L2 | Behavior Reconstruction | 重建通信行为 |
| L3 | Anomaly Detection | 识别异常行为 |
| L4 | Diagnostic Evaluation | 评估故障假设 |

处理流程：

```text
PCAP / PCAPNG
      |
      v
TShark Protocol Parsing
      |
      v
Structured Packet Records
      |
      v
Communication Reconstruction
      |
      v
Anomaly Detection Rules
      |
      v
Evidence Association
      |
      v
Fault Hypothesis Evaluation
      |
      v
Troubleshooting Findings
```

### 2.2 事实与异常分离

必须区分：

- Protocol Fact：协议解析得到的事实。
- Behavioral Observation：根据多个数据包重建的行为。
- Anomaly：检测规则发现的异常。
- Fault Hypothesis：可能的故障原因。
- Fault Finding：证据支持的故障定位结论。

例如：

| 类型 | 示例 |
|---|---|
| 事实 | 数据包包含 TCP SYN 标志 |
| 行为 | 在观察窗口内重复发送相同连接请求 |
| 异常 | TCP_SYN_RETRANSMISSION |
| 假设 | 连接请求可能未得到服务端响应 |
| 结论 | 捕获点未观察到对应 SYN-ACK，无法确定丢失位置 |

不得把事实直接提升为根因结论。

### 2.3 检测规则必须可重复

每条规则必须定义：

- Rule ID
- Rule Version
- Input Fields
- Detection Preconditions
- Detection Algorithm
- Threshold
- Evidence Requirements
- Exclusion Conditions
- Confidence Level
- Known Limitations

相同输入、相同规则版本和相同配置，应得到一致的确定性检测结果。

---

## 3. 统一检测数据模型

### 3.1 PacketObservation

每个解析数据包形成标准化观察记录。

```rust
struct PacketObservation {
    capture_id: CaptureId,
    packet_id: PacketId,
    timestamp: Timestamp,

    source_endpoint: Option<Endpoint>,
    destination_endpoint: Option<Endpoint>,

    network_protocol: Option<NetworkProtocol>,
    transport_protocol: Option<TransportProtocol>,
    application_protocol: Option<ApplicationProtocol>,

    tcp: Option<TcpObservation>,
    udp: Option<UdpObservation>,

    captured_length: u32,
    reported_length: Option<u32>,

    parse_status: ParseStatus,
    evidence_reference: EvidenceReference,
}
```

TCP 观察信息：

```rust
struct TcpObservation {
    source_port: u16,
    destination_port: u16,

    sequence_number: u32,
    acknowledgment_number: u32,

    flags: TcpFlags,

    window_size: Option<u16>,
    window_scale: Option<u8>,

    payload_length: u32,

    relative_sequence_number: Option<u32>,
    relative_acknowledgment_number: Option<u32>,
}
```

说明：

- 原始 TCP 序列号必须保留。
- 相对序列号可以用于展示，但不能取代原始序列号。
- 窗口扩大选项应结合连接协商信息解释。
- 字段缺失不能自动转换成零值。

### 3.2 DetectionContext

检测上下文：

```rust
struct DetectionContext {
    capture_id: CaptureId,
    observation_window: TimeRange,
    capture_completeness: CaptureCompleteness,
    flow_context: Option<FlowContext>,
    analysis_profile: AnalysisProfile,
    detection_config: DetectionConfig,
}
```

检测必须考虑：

- 数据包是否完整。
- 双向流量是否均被捕获。
- 是否存在截断。
- 是否存在时间戳异常。
- 是否存在采集点偏差。
- 是否存在过滤器导致的数据包缺失。

### 3.3 AnomalyFinding

```rust
struct AnomalyFinding {
    anomaly_id: AnomalyId,
    rule_id: String,
    rule_version: String,

    anomaly_type: AnomalyType,
    severity: Severity,

    first_seen: Timestamp,
    last_seen: Timestamp,

    affected_flow: Option<FlowId>,

    evidence_references: Vec<EvidenceReference>,

    confidence: ConfidenceLevel,
    limitations: Vec<String>,
}
```

---

## 4. TCP 异常检测算法

### 4.1 TCP SYN 重传

规则编号：TCP-DET-001

目标：识别 TCP 连接建立过程中 SYN 报文重复发送的行为。

检测条件：

1. 同一连接方向。
2. SYN 标志为 1。
3. ACK 标志为 0。
4. 初始序列号一致。
5. 在重传识别窗口内再次出现相同连接请求。

伪代码：

```text
for each TCP SYN packet:
    key = (
        source_endpoint,
        destination_endpoint,
        initial_sequence_number
    )

    if key exists in pending_syn:
        if elapsed_time <= retransmission_window:
            emit TCP_SYN_RETRANSMISSION
    else:
        pending_syn[key] = packet
```

注意：

- 相同五元组和序列号不是跨整个捕获文件的永久唯一标识。
- 必须处理端口复用、连接重建和时间窗口。
- SYN 和 SYN-ACK 必须区分。
- 不能把不同连接的 SYN 误认为同一次重传。

证据：

- 原始 SYN 数据包。
- 重复 SYN 数据包。
- 发送时间。
- 源和目的端点。
- 初始序列号。

限制：

捕获点可能观察到重复 SYN，但无法仅凭这一事实确认丢包发生在客户端、网络设备还是服务端。

### 4.2 TCP 数据重传

规则编号：TCP-DET-002

目标：识别 TCP 已发送数据的重复传输行为。

检测依据：

- TCP 序列号区间。
- TCP 负载长度。
- ACK 进展。
- 数据发送时间。
- 同一连接方向。

数据区间定义：

```text
segment_start = sequence_number
segment_end   = sequence_number + payload_length
```

序列号使用 TCP 32 位模运算，不能直接使用普通整数比较处理回绕。

检测过程：

1. 建立连接方向的序列号区间记录。
2. 记录已观察到的数据区间。
3. 记录对端累计确认位置。
4. 对后续发送数据计算区间重叠。
5. 结合 ACK 状态判断是否属于重传候选。
6. 使用重传识别规则分类。

必须区分：

- 原始数据传输。
- 疑似重传。
- 已确认的重传行为。
- 无法判断的重复序列号区间。

不能仅因两个 TCP 数据包序列号相同，就直接判定为重传。

需要考虑：

- 分段重组。
- 部分重传。
- 序列号回绕。
- TCP Fast Open。
- SYN/FIN 占用序列号。
- 捕获点重复采集。
- 非对称捕获。

### 4.3 TCP 快速重传

规则编号：TCP-DET-003

检测依据：

- 接收方持续确认相同的累计 ACK。
- 重复 ACK 指向相同的未确认数据边界。
- 随后出现对应数据区间重传。

经典快速重传启发式：

在符合连接状态及 ACK 条件的前提下，观察到至少三个重复 ACK 后出现对应重传。

该阈值是经典检测启发式，不应视为所有 TCP 实现的强制规则。

输出：

- 重复 ACK 数量。
- 被怀疑缺失的数据区间。
- 对应重传数据包。
- 时间间隔。
- 证据引用。

### 4.4 TCP Duplicate ACK

规则编号：TCP-DET-004

检测条件：

1. 同一连接反方向。
2. ACK 标志有效。
3. 累计确认号未前进。
4. 后续 ACK 与前序确认边界相同。
5. 根据 TCP 标志及连接状态排除无关报文。

必须区分：

- Duplicate ACK。
- Delayed ACK。
- ACK 聚合。
- SACK 信息变化。
- 捕获丢包造成的观察偏差。

重复 ACK 不是网络丢包的直接证明。

### 4.5 TCP Out of Order

规则编号：TCP-DET-005

目标：识别 TCP 数据段到达顺序与序列号顺序不一致。

检测依据：

- 相同连接方向。
- 数据段序列号区间。
- 数据包捕获时间。
- 已观察到的数据区间。

输出：

- 乱序数据包。
- 前序数据包。
- 序列号区间。
- 到达时间差。

限制：

单个捕获点观察到的乱序，不一定代表端到端网络发生了实际乱序。还需要考虑网卡卸载、采集机制和多队列处理。

### 4.6 TCP Zero Window

规则编号：TCP-DET-006

检测条件：

- TCP Window 字段为 0。
- 结合窗口扩大协商信息。
- 关联同一连接的发送方向。

必须区分：

- 零窗口通告。
- 零窗口持续时间。
- Zero Window Probe。
- Window Update。

输出：

- 通告零窗口的一方。
- 零窗口开始时间。
- 恢复时间。
- 持续时长。
- 相关数据包证据。

零窗口通常反映接收方暂时无法接收更多数据，不应直接归因于网络拥塞。

### 4.7 TCP RST

规则编号：TCP-DET-007

检测条件：

- TCP RST 标志有效。
- 关联已有 Flow 或连接尝试。
- 分析发送方向。
- 判断 RST 前后的连接行为。

输出：

- RST 发送方。
- 连接状态。
- RST 时间。
- 相关 SYN、ACK 和数据包。
- 连接终止上下文。

不能仅凭 RST 判定服务器故障。

### 4.8 TCP 握手不完整

规则编号：TCP-DET-008

正常握手：

```text
Client                  Server
   |                       |
   |-------- SYN --------->|
   |                       |
   |<----- SYN + ACK ------|
   |                       |
   |-------- ACK --------->|
   |                       |
   |     ESTABLISHED        |
```

状态：

- SYN_SENT
- SYN_ACK_RECEIVED
- ESTABLISHED
- HANDSHAKE_INCOMPLETE
- CONNECTION_RESET
- OBSERVATION_INCOMPLETE

检测必须设置观察窗口。

例如：

```text
handshake_timeout = 3 seconds
```

3 秒只是可配置的初始示例，不是协议标准规定的固定超时值。

未观察到握手完成时，应区分：

- 已观察到 SYN，未观察到 SYN-ACK。
- 已观察到 SYN-ACK，未观察到最终 ACK。
- 捕获窗口提前结束。
- 反方向流量可能未被捕获。

### 4.9 RTT 计算

规则编号：TCP-DET-009

RTT 定义：

\[
RTT = t_{ack} - t_{send}
\]

其中：

- \(t_{send}\)：数据发送时间。
- \(t_{ack}\)：确认对应数据的 ACK 时间。

计算前必须建立发送数据与 ACK 的对应关系。

对于累计 ACK：

- ACK 确认范围必须覆盖对应发送数据。
- 不能把 ACK 随意关联到最近一个数据包。
- 重传数据存在歧义时，应降低可信度或排除该样本。

建议输出：

- min_rtt
- max_rtt
- mean_rtt
- median_rtt
- p95_rtt
- sample_count
- excluded_sample_count

特别注意：

重传场景可能产生 RTT 歧义，应遵循 Karn 算法的基本思想，不将无法确定对应发送实例的 ACK 用于普通 RTT 样本。

### 4.10 TCP 吞吐量

规则编号：TCP-DET-010

指定时间窗口吞吐量：

\[
Throughput = \frac{TransferredBytes \times 8}{Duration}
\]

必须明确：

- 统计方向。
- 字节口径。
- 时间窗口。
- 是否包含重传数据。
- 是否按照唯一序列号区间统计。
- 是否包含协议头。

建议同时提供：

1. Observed Wire Throughput：观察到的传输字节速率。
2. Unique Payload Throughput：按唯一 TCP 数据序列区间计算的有效负载速率。

两种指标不得混用。

---

## 5. DNS 异常检测算法

### 5.1 DNS 请求响应关联

规则编号：DNS-DET-001

关联条件：

- DNS Transaction ID。
- 请求与响应方向。
- 查询名称。
- 查询类型。
- 查询类别。
- 传输端点。
- 时间窗口。

不能只使用 Transaction ID 关联，因为该标识可能重复使用。

### 5.2 DNS 查询超时

规则编号：DNS-DET-002

计算：

\[
DNSLatency = t_{response} - t_{query}
\]

超时条件：

```text
query exists
AND no matching response observed
AND observation_window >= timeout_threshold
```

必须考虑：

- UDP DNS。
- TCP DNS。
- 同一查询重试。
- 多个相同查询。
- 多个 DNS Server。
- 响应截断及 TCP 回退。

### 5.3 DNS NXDOMAIN

规则编号：DNS-DET-003

检测条件：

- DNS Response。
- RCODE = NXDOMAIN。

输出：

- 查询域名。
- 查询类型。
- 响应服务器。
- 响应时间。
- 事务关联证据。

NXDOMAIN 表示该响应声明查询名称不存在，不代表网络故障。

### 5.4 DNS SERVFAIL

规则编号：DNS-DET-004

检测条件：

- DNS Response。
- RCODE = SERVFAIL。

应记录查询上下文及响应服务器。

不能直接认定 DNS 服务器内部发生了某一种具体故障。

### 5.5 DNS 重复查询

规则编号：DNS-DET-005

检测：

- 同一查询上下文。
- 在设定窗口内重复发送。
- 记录是否存在对应响应。
- 识别重试时间间隔。

重复查询可能是客户端正常重试，也可能是上游响应缓慢，不能单独作为故障结论。

---

## 6. TLS 异常检测算法

### 6.1 TLS 握手重建

规则编号：TLS-DET-001

识别可观察握手消息：

- ClientHello
- ServerHello
- EncryptedExtensions（在可解析时）
- Certificate（在可解析时）
- Finished（在可解析时）
- Alert

建立握手事件序列。

TLS 1.3 中部分握手消息在 ServerHello 之后受到加密保护，普通 PCAP 不一定能够观察到完整握手内容。

### 6.2 TLS 握手耗时

规则编号：TLS-DET-002

首期统一定义：

```text
client_hello_to_server_hello =
    server_hello_time - client_hello_time
```

如能够观察到完整握手完成事件，可以另外计算：

```text
handshake_completion_time =
    handshake_finished_time - client_hello_time
```

两个指标必须分开命名。

### 6.3 TLS 握手超时

规则编号：TLS-DET-003

检测：

- ClientHello 已观察到。
- 在配置观察窗口内未观察到匹配的 ServerHello。
- 排除捕获结束和方向缺失等情况。

### 6.4 TLS Alert

规则编号：TLS-DET-004

提取：

- Alert Level（可见时）。
- Alert Description（可见时）。
- 发送方向。
- 握手阶段。
- 对应数据包。

Alert 的具体含义应依据 TLS 版本和可见协议字段解释。

不能将所有 Alert 都判定为故障。

---

## 7. HTTP 异常检测算法

### 7.1 HTTP 请求响应关联

规则编号：HTTP-DET-001

HTTP/1.x 关联条件：

- 同一连接上下文。
- 请求和响应顺序。
- HTTP 协议解析结果。
- 请求方法和响应状态。
- Keep-Alive 状态。
- 协议消息边界。

不能简单按照 TCP 数据包一一对应 HTTP 请求响应。

### 7.2 HTTP 请求耗时

规则编号：HTTP-DET-002

\[
HTTPDuration = t_{response} - t_{request}
\]

必须声明该指标代表捕获点观察到的请求开始至响应开始、响应头完成或响应结束的哪一种时间。

建议区分：

- Request To First Response Byte。
- Request To Response Headers Complete。
- Request To Response Complete。

首期优先实现 Request To First Response Byte，并在解析能力允许时增加完整响应耗时。

### 7.3 HTTP 状态异常

规则编号：HTTP-DET-003

分类：

| 状态码 | 分类 |
|---|---|
| 2xx | 成功响应 |
| 3xx | 重定向 |
| 4xx | 客户端错误响应 |
| 5xx | 服务端错误响应 |

5xx 是服务端错误响应的协议事实，但不必然意味着服务端自身就是根因。

### 7.4 HTTP 响应超时

规则编号：HTTP-DET-004

检测条件：

- 请求已观察到。
- 关联响应未在观察窗口内出现。
- 观察窗口未因捕获结束而提前终止。
- 请求与连接关联没有歧义。

输出：

- 请求证据。
- 关联连接。
- 观察窗口。
- 已观察到的后续通信。
- 未匹配响应说明。

---

## 8. 性能异常检测

### 8.1 高重传率

规则编号：PERF-DET-001

建议同时提供：

\[
RetransmissionRate_{packet}
=
\frac{RetransmittedPackets}{ObservedPackets}
\]

以及：

\[
RetransmissionRate_{byte}
=
\frac{RetransmittedBytes}{ObservedPayloadBytes}
\]

必须明确统计方向和分母口径。

阈值采用配置项，不固定为通用网络质量标准。

### 8.2 高 RTT

规则编号：PERF-DET-002

基于有效 RTT 样本计算：

- Mean
- Median
- P95
- Max

检测阈值根据用户配置或分析基线确定。

没有基线时，只能报告观察值，不能直接判定性能异常。

### 8.3 低吞吐量

规则编号：PERF-DET-003

按照指定时间窗口计算有效负载吞吐量。

需要关联：

- TCP 发送速率。
- ACK 进展。
- 重传情况。
- 接收窗口。
- 连接持续时间。

不能仅凭低吞吐量判断网络故障。

### 8.4 长时间空闲

规则编号：PERF-DET-004

计算相邻有效通信事件之间的时间间隔。

输出：

- Flow。
- 空闲开始时间。
- 空闲结束时间。
- 空闲时长。
- 前后通信状态。

长时间空闲可能是正常业务行为，只有结合用户问题和业务预期才能判定异常。

---

## 9. 统一超时检测机制

所有超时规则必须使用统一的观察窗口模型。

```rust
struct TimeoutPolicy {
    threshold_ms: u64,
    observation_window_ms: u64,
    allow_retries: bool,
    max_retries: Option<u32>,
}
```

必须区分：

1. Protocol Timeout：协议交互超时。
2. Observation Timeout：捕获观察窗口内未观察到后续事件。
3. Task Timeout：分析任务自身超时。

三者不能混用。

例如：

TCP 握手超时不等于 MCP 分析任务超时。

---

## 10. 异常严重程度和置信度

### 10.1 Severity

| 等级 | 含义 |
|---|---|
| Critical | 大范围或关键通信不可用的强证据 |
| High | 明确影响重要通信 |
| Medium | 存在明显异常，但影响范围有限或尚未确认 |
| Low | 轻微异常或需要进一步观察 |
| Info | 观察信息，不代表故障 |

严重程度与置信度是两个独立维度。

### 10.2 Confidence

| 等级 | 含义 |
|---|---|
| High | 证据直接且关联明确 |
| Medium | 有多项支持证据，但存在部分不确定性 |
| Low | 证据有限或存在较大歧义 |
| Unknown | 无法可靠评估 |

不得将 Severity 当作 Confidence 使用。

---

## 11. 检测规则配置

建议采用 TOML 配置。

示例：

```toml
[detection.tcp]
enabled = true
detect_syn_retransmission = true
detect_data_retransmission = true
detect_duplicate_ack = true
detect_out_of_order = true
detect_zero_window = true
detect_reset = true

[detection.tcp.thresholds]
syn_retransmission_window_ms = 3000
duplicate_ack_min_count = 3

[detection.dns]
enabled = true

[detection.dns.thresholds]
query_timeout_ms = 3000
slow_response_ms = 1000

[detection.tls]
enabled = true

[detection.tls.thresholds]
handshake_timeout_ms = 5000

[detection.http]
enabled = true

[detection.http.thresholds]
response_timeout_ms = 5000
slow_response_ms = 2000
```

以上均为初始示例值，不是通用协议标准或生产环境推荐阈值。

所有配置必须支持版本化和分析结果追溯。

---

## 12. TShark 与自研算法的职责划分

### 12.1 TShark 负责

- 协议解码。
- 协议字段提取。
- 协议树解析。
- Display Filter。
- 专家信息提取。
- TCP 重组相关信息。
- 支持协议的基础识别。

### 12.2 Rust 分析引擎负责

- 标准化 PacketObservation。
- Flow 和 Session 重建。
- 请求响应关联。
- 跨数据包状态跟踪。
- 异常规则执行。
- 统计指标计算。
- 证据关联。
- 故障假设评估。

### 12.3 不重复实现协议解析器

除非 TShark 输出不足以提供特定分析所需的数据，否则不自行实现完整协议解析器。

如果确实需要补充底层数据提取，应优先评估 TShark 的字段输出和协议树能力。

---

## 13. 测试要求

每条规则必须至少包含：

1. 正常样本。
2. 异常样本。
3. 边界样本。
4. 不完整捕获样本。
5. 误报控制样本。

建议建立独立的 PCAP 测试样本库。

| 规则类别 | 测试样本 |
|---|---|
| TCP | 正常握手、SYN 重传、RST、零窗口 |
| TCP | 重复 ACK、快速重传、乱序 |
| TCP | 序列号回绕、部分重传 |
| DNS | 正常响应、NXDOMAIN、SERVFAIL、超时 |
| TLS | 正常握手、Alert、握手中断 |
| HTTP | 正常请求、5xx、无响应、慢响应 |
| 性能 | 高 RTT、低吞吐量、持续重传 |

每次规则变更必须执行回归测试。

---

## 14. 性能和资源约束

- 大文件采用流式解析。
- Flow 状态必须有明确生命周期。
- 过期状态应支持清理。
- 内存缓存必须有上限。
- 检测结果支持增量生成。
- 不允许因单个超大 Flow 无限占用内存。
- 复杂分析支持任务取消。
- 统计计算应避免不必要的全量数据复制。

---

## 15. 本规范的边界

本规范只定义网络异常检测和基础性能计算方法。

以下内容不在本规范中详细定义：

- 完整故障树。
- 多故障域因果推断。
- AI 推理策略。
- 网络拓扑推断。
- 自动修复策略。
- 实时网络监控。

这些内容应以系统排错应用能力为边界，在后续应用设计中处理。

---

## 16. 完成判定

本规范落实后，应能够：

1. 从 TShark 输出构建标准化观察记录。
2. 执行确定性异常检测规则。
3. 输出异常对应的证据。
4. 区分观察事实和分析推断。
5. 识别捕获不完整造成的判断限制。
6. 通过固定 PCAP 样本进行回归验证。
7. 复现相同规则版本下的分析结果。

**核心原则：没有可复核证据的异常结论，不应作为可信排错结果输出。**