# PCAP-SD-005《Anomaly Detection Engine 详细技术设计》

- **规范编号**：PCAP-SD-005
- **规范名称**：Anomaly Detection Engine 详细技术设计
- **所属系列**：PCAP-SD 系统排错功能技术架构设计
- **版本**：1.0
- **状态**：设计基线
- **技术语言**：Rust
- **上游依赖**：PCAP-SD-001～004
- **下游依赖**：Troubleshooting Intelligence Engine

---

## 1. 设计目标

### 1.1 建设目标

Anomaly Detection Engine（以下简称 ADE）负责对 Packet、Flow、TransportSession、ApplicationSession 和 ProtocolExchange 等对象进行异常检测，生成标准化、可解释、可追溯的异常结果。

核心目标：

1. 建立统一异常检测执行框架。
2. 支持协议事实、通信行为和协议交互多层异常检测。
3. 将 PCAP-REQ-005 的规则转化为可执行规则。
4. 支持 TCP、UDP、DNS、TLS、HTTP 异常检测。
5. 支持性能和通信行为异常检测。
6. 支持跨报文、跨会话和跨协议异常关联。
7. 统一异常严重程度与置信度计算。
8. 提供异常去重、合并、聚合和抑制机制。
9. 为每个异常保留完整证据链。
10. 支持规则版本管理和可复现检测。
11. 支持增量分析和大规模 PCAP 的有界资源处理。
12. 为故障诊断引擎提供标准化异常输入。

### 1.2 非目标

ADE 不负责：

- 确定最终故障根因。
- 自动修复网络问题。
- 主动发送网络请求。
- 实时监控网络设备。
- 构建完整网络拓扑。
- 训练机器学习模型。
- 对未知流量进行通用 AI 分类。
- 将所有协议偏差直接判定为系统故障。
- 将 TCP 重传直接判定为网络丢包。
- 将 HTTP 5xx 直接判定为服务端基础设施故障。

### 1.3 核心原则

| 原则 | 说明 |
|---|---|
| Rule-based First | MVP 以确定性规则为主 |
| Layered Detection | 分层检测，不混淆协议事实与故障结论 |
| Evidence-driven | 每个异常必须具备可追溯证据 |
| Explainable | 每条规则必须能够解释触发原因 |
| Deterministic | 相同输入、规则版本和配置产生一致结果 |
| Quality-aware | 检测结果必须反映输入质量 |
| Confidence-separated | 严重程度与置信度独立 |
| Bounded Execution | 规则执行和状态保留必须有资源上限 |

---

## 2. 异常检测分层模型

### 2.1 四层检测模型

沿用 PCAP-REQ-005 确定的四层模型。

```mermaid
flowchart TD
    A[L1 Protocol Observation]
    B[L2 Behavior Reconstruction]
    C[L3 Anomaly Detection]
    D[L4 Diagnostic Evaluation]

    A --> B --> C --> D

    A1[Protocol Fields]
    A2[Protocol Facts]
    B1[Flow / Session]
    B2[Protocol Exchange]
    C1[Detection Rules]
    C2[Anomaly Findings]
    D1[Fault Hypotheses]
    D2[Fault Findings]

    A --> A1
    A --> A2
    B --> B1
    B --> B2
    C --> C1
    C --> C2
    D --> D1
    D --> D2
```

| 层级 | 输入 | 输出 | 职责 |
|---|---|---|---|
| L1 | PacketObservation | ProtocolObservation | 识别协议事实 |
| L2 | Flow、Session、Exchange | BehavioralObservation | 重建通信行为 |
| L3 | 观察结果 | AnomalyFinding | 执行异常检测 |
| L4 | AnomalyFinding、Evidence | FaultHypothesis、FaultFinding | 诊断与故障定位 |

ADE 的核心范围是 L3。

L1、L2 是上游能力，L4 是下游能力。

### 2.2 异常与故障的区别

必须明确：

```text
Protocol Fact
    |
    v
Behavioral Observation
    |
    v
Anomaly
    |
    v
Fault Hypothesis
    |
    v
Fault Finding
```

例如：

```text
事实：
观察到 TCP Retransmission。

行为：
同一 TCP Session 出现多次重传。

异常：
该 Session 的重传比例超过规则阈值。

假设：
可能存在链路质量问题、拥塞或接收端处理延迟。

故障结论：
需要结合其他证据确定故障域。
```

ADE 不得越权将异常直接提升为故障结论。

---

## 3. 总体技术架构

### 3.1 组件架构

```mermaid
flowchart TB
    A[Packet Observation]
    B[Flow / Session Events]
    C[Protocol Exchanges]

    subgraph ADE[Anomaly Detection Engine]
        D[Observation Adapter]
        E[Context Builder]
        F[Rule Registry]
        G[Rule Planner]
        H[Rule Executor]
        I[Anomaly Evaluator]
        J[Deduplication Engine]
        K[Correlation Engine]
        L[Severity Evaluator]
        M[Confidence Evaluator]
        N[Evidence Manager]
        O[Finding Aggregator]
    end

    P[AnomalyFinding Stream]
    Q[Anomaly Summary]
    R[Diagnostic Engine]

    A --> D
    B --> D
    C --> D

    D --> E
    E --> G
    F --> G
    G --> H

    H --> I
    I --> J
    J --> K

    K --> L
    K --> M
    K --> N

    L --> O
    M --> O
    N --> O

    O --> P
    O --> Q
    P --> R
```

### 3.2 组件职责

| 组件 | 职责 |
|---|---|
| Observation Adapter | 统一上游观察结果 |
| Context Builder | 构建规则执行上下文 |
| Rule Registry | 管理规则定义 |
| Rule Planner | 规划规则执行顺序 |
| Rule Executor | 执行检测规则 |
| Anomaly Evaluator | 标准化异常结果 |
| Deduplication Engine | 异常去重 |
| Correlation Engine | 关联相关异常 |
| Severity Evaluator | 严重程度评估 |
| Confidence Evaluator | 置信度评估 |
| Evidence Manager | 证据关联 |
| Finding Aggregator | 汇总异常结果 |

### 3.3 数据处理原则

1. 所有检测规则都必须有稳定的规则标识。
2. 规则执行不直接依赖 MCP 请求对象。
3. 不同协议的检测逻辑不能全部堆积在一个规则执行器中。
4. 检测结果必须统一使用 AnomalyFinding。
5. Severity 与 Confidence 必须分开计算。
6. 输入数据不完整时必须降低结果质量。
7. 相同异常不能因多个规则重复触发而无限重复输出。
8. 异常合并不得丢失原始规则触发记录。
9. 规则执行过程必须可以追溯和复现。

---

## 4. 核心领域模型

### 4.1 Anomaly

Anomaly 是检测引擎识别出的异常现象。

```rust
struct Anomaly {
    anomaly_id: AnomalyId,

    anomaly_type: AnomalyType,
    category: AnomalyCategory,

    severity: Severity,
    confidence: Confidence,

    lifecycle_state: AnomalyLifecycleState,

    first_observed_at: Option<Timestamp>,
    last_observed_at: Option<Timestamp>,

    affected_entities: Vec<AnomalyEntityReference>,

    findings: Vec<AnomalyFindingId>,
    evidence: Vec<EvidenceId>,
}
```

### 4.2 AnomalyFinding

AnomalyFinding 是某条检测规则在特定分析上下文中产生的一次检测结果。

```rust
struct AnomalyFinding {
    finding_id: AnomalyFindingId,

    rule_id: RuleId,
    rule_version: RuleVersion,

    anomaly_type: AnomalyType,

    severity: Severity,
    confidence: Confidence,

    detected_at: Timestamp,
    observed_time_range: Option<TimeRange>,

    affected_entity: AnomalyEntityReference,

    description: String,
    explanation: String,

    evidence: Vec<EvidenceReference>,

    quality: FindingQuality,
    attributes: AnomalyAttributes,
}
```

Anomaly 与 AnomalyFinding 的区别：

| 对象 | 含义 |
|---|---|
| AnomalyFinding | 单条规则的检测结果 |
| Anomaly | 一个异常事件或异常簇，可聚合多个 Finding |

例如，某个 TCP Session 的高重传率可以由多条规则和多个观察窗口共同支持。

### 4.3 AnomalyType

建议采用稳定的异常分类标识：

```rust
enum AnomalyType {
    TcpHandshakeIncomplete,
    TcpRetransmission,
    TcpFastRetransmission,
    TcpDuplicateAck,
    TcpOutOfOrder,
    TcpReset,
    TcpZeroWindow,
    TcpWindowFull,

    DnsTimeout,
    DnsNxDomain,
    DnsServFail,
    DnsRefused,
    DnsRetry,
    DnsSlowResponse,
    DnsUnmatchedResponse,

    TlsHandshakeIncomplete,
    TlsHandshakeTimeout,
    TlsAlert,
    TlsNegotiationFailure,

    HttpRequestTimeout,
    HttpResponseIncomplete,
    HttpUnmatchedResponse,
    HttpClientError,
    HttpServerError,
    HttpSlowResponse,

    HighRtt,
    HighRetransmissionRate,
    LowThroughput,
    LongIdleInterval,

    CaptureIncomplete,
    ProtocolMalformed,
    ObservationAmbiguous,
}
```

该枚举是 MVP 基线。具体协议字段和规则参数由规则定义管理，不应每增加一个阈值就增加新的 AnomalyType。

### 4.4 AnomalyCategory

```rust
enum AnomalyCategory {
    Connectivity,
    Transport,
    Protocol,
    Performance,
    CaptureQuality,
    Resource,
}
```

### 4.5 影响对象

```rust
enum AnomalyEntityReference {
    Capture(CaptureId),
    Flow(FlowId),
    TransportSession(TransportSessionId),
    ApplicationSession(ApplicationSessionId),
    ProtocolExchange(ProtocolExchangeId),
    Packet(PacketReference),
}
```

---

## 5. 规则定义模型

### 5.1 DetectionRule

```rust
struct DetectionRule {
    rule_id: RuleId,
    name: String,
    description: String,

    category: AnomalyCategory,
    anomaly_type: AnomalyType,

    version: RuleVersion,

    severity_policy: SeverityPolicy,
    confidence_policy: ConfidencePolicy,

    execution_scope: RuleExecutionScope,
    input_requirements: Vec<ObservationRequirement>,

    enabled: bool,
}
```

### 5.2 规则标识

规则标识必须稳定且可读。

建议格式：

```text
PCAP-RULE-{DOMAIN}-{NNN}
```

示例：

```text
PCAP-RULE-TCP-001
PCAP-RULE-DNS-001
PCAP-RULE-TLS-001
PCAP-RULE-HTTP-001
PCAP-RULE-PERF-001
PCAP-RULE-CAP-001
```

规则编号与 AnomalyType 分离。

一个 AnomalyType 可以被多个规则识别，一个规则也可以在不同上下文中生成不同严重程度的 Finding。

### 5.3 规则版本

```rust
struct RuleVersion {
    major: u16,
    minor: u16,
    patch: u16,
}
```

规则版本变更原则：

- 判定逻辑改变：至少增加 Minor。
- 不兼容语义改变：增加 Major。
- 不影响判定结果的描述修订：增加 Patch。
- 修改阈值默认值也必须记录规则配置版本。

### 5.4 规则执行范围

```rust
enum RuleExecutionScope {
    Packet,
    Flow,
    TransportSession,
    ApplicationSession,
    ProtocolExchange,
    Capture,
    CrossEntity,
}
```

示例：

| 规则 | Scope |
|---|---|
| TCP RST | Packet / TransportSession |
| TCP Retransmission | TransportSession |
| High Retransmission Rate | Flow / TransportSession |
| DNS Timeout | ProtocolExchange |
| TLS Handshake Incomplete | ApplicationSession |
| HTTP 5xx | ProtocolExchange |
| Capture Truncation | Capture |

### 5.5 规则输入依赖

```rust
struct ObservationRequirement {
    observation_type: ObservationType,
    required: bool,
    minimum_quality: ObservationQuality,
}
```

规则必须声明输入要求。

如果必要输入缺失：

- 不得把缺失字段当作零。
- 不得直接判定异常不存在。
- 应输出 Skipped 或 InsufficientData 结果。
- 必要时生成数据质量异常。

---

## 6. 规则执行引擎

### 6.1 规则接口

```rust
trait DetectionRuleExecutor {
    fn rule_id(&self) -> RuleId;

    fn execute(
        &self,
        context: &DetectionContext,
    ) -> Result<Vec<AnomalyCandidate>, RuleExecutionError>;
}
```

规则执行器是纯检测逻辑的承载接口。

不允许规则执行器：

- 直接读取 PCAP 文件。
- 直接启动 TShark。
- 直接调用 MCP。
- 修改上游 Flow 和 Session。
- 执行网络请求。

### 6.2 DetectionContext

```rust
struct DetectionContext {
    capture: CaptureContext,

    packets: Option<PacketObservationView>,
    flow: Option<FlowView>,
    transport_session: Option<TransportSessionView>,
    application_session: Option<ApplicationSessionView>,
    protocol_exchange: Option<ProtocolExchangeView>,

    analysis_window: Option<TimeRange>,

    configuration: DetectionConfiguration,
}
```

Context 应采用按需视图，避免将完整 PCAP 和所有报文复制到每条规则中。

### 6.3 规则执行流程

```mermaid
flowchart TD
    A[Detection Request]
    B[Load Rule Set]
    C[Validate Input]
    D[Build Context]
    E[Select Applicable Rules]
    F[Execute Rules]
    G[Normalize Candidates]
    H[Deduplicate]
    I[Correlate]
    J[Evaluate Severity]
    K[Evaluate Confidence]
    L[Attach Evidence]
    M[Persist / Emit Findings]

    A --> B --> C --> D --> E
    E --> F --> G --> H --> I
    I --> J --> K --> L --> M
```

### 6.4 执行策略

支持三类执行模式：

| 模式 | 适用场景 |
|---|---|
| Streaming | 按报文和事件增量检测 |
| Windowed | 按时间或报文窗口执行 |
| Batch | 分析完成后对聚合结果执行 |

例如：

- TCP RST：Streaming。
- TCP 重传率：Windowed。
- 全局低吞吐量：Batch 或 Windowed。
- Capture 完整性：Batch。

### 6.5 规则执行计划

Rule Planner 根据规则输入依赖、执行范围和数据可用性决定执行顺序。

不能在每个报文上执行所有规则。

推荐：

```text
Packet-level Rules
    |
    v
Flow-level Rules
    |
    v
TransportSession Rules
    |
    v
ApplicationSession Rules
    |
    v
ProtocolExchange Rules
    |
    v
Capture-level Rules
```

实际执行可以并行，但必须保持结果确定性。

---

## 7. TCP 异常规则

### 7.1 TCP SYN Retransmission

规则：`PCAP-RULE-TCP-001`

检测目标：

识别 TCP 连接建立阶段的 SYN 重传。

输入：

- TransportSession。
- TCP 序列空间。
- SYN 报文引用。
- 报文时间戳。

检测逻辑：

1. 识别初始 SYN。
2. 检查相同方向的 SYN 重复观察。
3. 验证序列号及连接上下文。
4. 排除重复抓包等已知情况。
5. 计算重试次数和时间间隔。

输出：

- SYN 重传次数。
- 首次 SYN 时间。
- 最后 SYN 时间。
- 相关报文引用。
- 观察质量。

不能将 SYN 重传直接解释为服务器不可达。

### 7.2 TCP Handshake Incomplete

规则：`PCAP-RULE-TCP-002`

检测目标：

识别未能观察到完整 TCP 三次握手的会话。

条件：

- 观察到 SYN，但没有匹配 SYN-ACK。
- 观察到 SYN-ACK，但没有匹配最终 ACK。
- 捕获结束时仍处于握手过程。

必须区分：

- 握手超时。
- 捕获不完整。
- 单向抓包。
- 握手报文缺失。

### 7.3 TCP Retransmission

规则：`PCAP-RULE-TCP-003`

检测目标：

识别 TCP 数据重传。

输入：

- TCP Sequence Range。
- ACK 进展。
- 时间顺序。
- 已观察序列区间。

输出：

- 重传报文数量。
- 重传数据范围。
- 相关 ACK。
- 观察置信度。

重传是 TCP 行为事实，不是丢包证明。

### 7.4 TCP Fast Retransmission

规则：`PCAP-RULE-TCP-004`

检测目标：

识别与重复 ACK 相关的快速重传。

应将 Duplicate ACK 数量、ACK 序列位置、重传报文和时间关系作为证据。

不能要求所有 TCP 实现都严格满足三个重复 ACK。

### 7.5 TCP Duplicate ACK

规则：`PCAP-RULE-TCP-005`

检测目标：

识别 ACK 未推进等异常行为。

必须考虑：

- ACK Number。
- Window 变化。
- SACK 信息。
- 是否携带新数据。
- 序列空间状态。

### 7.6 TCP Out-of-order

规则：`PCAP-RULE-TCP-006`

检测目标：

识别报文序列空间乱序。

必须区分：

- 文件顺序异常。
- 时间戳异常。
- TCP 序列空间乱序。
- 重复报文。

不能把文件顺序与网络发送顺序混为一谈。

### 7.7 TCP RST

规则：`PCAP-RULE-TCP-007`

检测目标：

识别 TCP Reset。

输出：

- RST 方向。
- TCP 状态。
- 发生时间。
- 前序通信阶段。
- 相关报文。

严重程度应根据上下文评估，不能所有 RST 一律标为 Critical。

### 7.8 TCP Zero Window

规则：`PCAP-RULE-TCP-008`

检测目标：

识别接收方通告零窗口。

输出：

- 通告方向。
- Zero Window 持续时间。
- Probe 行为。
- Window Update。
- 相关报文。

### 7.9 TCP Window Full

规则：`PCAP-RULE-TCP-009`

检测目标：

识别发送方可能已经耗尽接收窗口的情况。

必须有足够的窗口和 ACK 观察信息。

### 7.10 TCP 异常规则汇总

| 规则编号 | 规则 | 主要输出 |
|---|---|---|
| TCP-001 | SYN Retransmission | SYN 重试 |
| TCP-002 | Handshake Incomplete | 握手不完整 |
| TCP-003 | Retransmission | 数据重传 |
| TCP-004 | Fast Retransmission | 快速重传 |
| TCP-005 | Duplicate ACK | 重复 ACK |
| TCP-006 | Out-of-order | 乱序 |
| TCP-007 | RST | 连接重置 |
| TCP-008 | Zero Window | 零窗口 |
| TCP-009 | Window Full | 窗口耗尽 |

---

## 8. DNS 异常规则

### 8.1 DNS Timeout

规则：`PCAP-RULE-DNS-001`

检测条件：

- 存在可识别 DNS Query。
- 在指定观察窗口内没有找到匹配 Response。
- 没有更强的捕获不完整证据。

输出：

- Query 名称。
- Query Type。
- Transaction ID。
- 请求时间。
- 观察窗口。
- 匹配结果。
- 相关 Packet Reference。

如果 Capture 提前结束，应优先标记 Incomplete。

### 8.2 DNS NXDOMAIN

规则：`PCAP-RULE-DNS-002`

检测目标：

识别 DNS Response Code 为 NXDOMAIN 的事务。

这是 DNS 协议响应事实。

是否属于异常需要结合查询目的和业务预期评估。

### 8.3 DNS SERVFAIL

规则：`PCAP-RULE-DNS-003`

检测目标：

识别 DNS SERVFAIL。

不能直接判定权威 DNS 服务不可用。

### 8.4 DNS REFUSED

规则：`PCAP-RULE-DNS-004`

检测目标：

识别 DNS REFUSED。

应保留服务器响应证据。

### 8.5 DNS Retry

规则：`PCAP-RULE-DNS-005`

检测目标：

识别相同逻辑查询的重复请求。

必须排除独立客户端请求和重复抓包。

### 8.6 DNS Slow Response

规则：`PCAP-RULE-DNS-006`

检测目标：

识别 DNS 响应时间超过阈值。

建议同时保留：

- 原始 RTT。
- DNS 响应阈值。
- 样本数量。
- 观察窗口。
- 数据完整性。

不能将单次慢响应与长期 DNS 性能异常混为一谈。

---

## 9. TLS 异常规则

### 9.1 TLS Handshake Incomplete

规则：`PCAP-RULE-TLS-001`

识别 TLS 握手未能观察到完整阶段。

必须区分：

- ClientHello 无响应。
- ServerHello 后中断。
- TLS 1.3 加密阶段不可见。
- Capture EOF。
- TCP Reset。
- TLS Alert。

### 9.2 TLS Handshake Timeout

规则：`PCAP-RULE-TLS-002`

基于 TLS 握手观察时间和配置阈值判断。

不完整抓包不得直接作为握手超时的充分证据。

### 9.3 TLS Alert

规则：`PCAP-RULE-TLS-003`

识别可见 TLS Alert。

输出：

- Alert 方向。
- Alert Level。
- Alert Description。
- TLS 阶段。
- 相关报文。

### 9.4 TLS Negotiation Failure

规则：`PCAP-RULE-TLS-004`

识别有明确证据支持的协商失败，例如：

- 可见协议版本不兼容信息。
- 明确的协商失败 Alert。
- 能够确认的协商拒绝结果。

不能仅凭 ClientHello 后没有 ServerHello 就判定 TLS 协商失败。

---

## 10. HTTP 异常规则

### 10.1 HTTP Request Timeout

规则：`PCAP-RULE-HTTP-001`

识别完整 Request 在观察窗口内未匹配到 Response 的情况。

需要排除：

- Capture EOF。
- HTTP 消息不完整。
- TCP 连接中断。
- 响应通过未捕获方向返回。

### 10.2 HTTP Response Incomplete

规则：`PCAP-RULE-HTTP-002`

识别已经开始的 Response 未能观察到完整结束。

### 10.3 HTTP Unmatched Response

规则：`PCAP-RULE-HTTP-003`

识别无法匹配 Request 的 Response。

可能原因包括：

- 抓包从连接中途开始。
- 请求未被捕获。
- 消息解析失败。
- 请求响应关联歧义。

不能直接判定 HTTP 服务端行为异常。

### 10.4 HTTP Client Error

规则：`PCAP-RULE-HTTP-004`

识别 4xx 响应。

4xx 可能属于正常业务控制结果，严重程度不能默认设置为 High。

### 10.5 HTTP Server Error

规则：`PCAP-RULE-HTTP-005`

识别 5xx 响应。

需要保留：

- HTTP Status Code。
- Request Target。
- 请求方法。
- 响应时间。
- 所属应用会话。
- TCP 连接状态。

5xx 是服务端返回错误的事实，不等于根因已经确定。

### 10.6 HTTP Slow Response

规则：`PCAP-RULE-HTTP-006`

识别 Request 到 Response 的时间差超过阈值。

应分别考虑：

- Time To First Byte。
- Response Completion Time。
- 总交互耗时。

如果只能看到响应开始时间，不能将其作为完整响应耗时。

---

## 11. 性能异常规则

### 11.1 High Retransmission Rate

规则：`PCAP-RULE-PERF-001`

定义：

\[
R_{retransmission} =
\frac{N_{retransmission}}
{N_{eligible\ data\ segments}}
\]

其中：

- 分子为符合检测定义的重传数据段数量。
- 分母为适合参与统计的原始数据段数量。
- SYN 重传是否纳入必须由规则版本明确规定。
- 无法确定的报文不应进入确定性分母。

建议输出：

- 重传比例。
- 重传数量。
- 有效数据段数量。
- 观察窗口。
- 方向。
- 样本质量。

### 11.2 High RTT

规则：`PCAP-RULE-PERF-002`

检测目标：

识别 RTT 统计超过阈值。

优先使用有效 RTT 样本。

必须排除重传歧义样本。

### 11.3 Low Throughput

规则：`PCAP-RULE-PERF-003`

检测目标：

识别有效吞吐量低于配置阈值。

必须明确使用：

- Wire Throughput。
- Unique Payload Throughput。

不允许混合两个指标计算异常比例。

### 11.4 Long Idle Interval

规则：`PCAP-RULE-PERF-004`

检测目标：

识别通信期间出现异常长时间空闲。

必须结合：

- Flow 活动情况。
- ApplicationSession 状态。
- 请求响应等待情况。
- 观察窗口。
- 应用协议特性。

长时间空闲不一定是异常，可能是正常 Keep-Alive 或业务等待。

### 11.5 Zero Window Persistence

规则：`PCAP-RULE-PERF-005`

识别 Zero Window 持续时间超过配置阈值的情况。

应结合：

- 零窗口通告方向。
- 对端是否持续发送数据。
- Probe 行为。
- Window Update。
- 恢复时间。

---

## 12. 规则执行配置

### 12.1 DetectionConfiguration

```rust
struct DetectionConfiguration {
    rule_set_version: String,

    enabled_rules: Vec<RuleId>,

    tcp: TcpDetectionConfiguration,
    dns: DnsDetectionConfiguration,
    tls: TlsDetectionConfiguration,
    http: HttpDetectionConfiguration,
    performance: PerformanceDetectionConfiguration,

    resource: DetectionResourcePolicy,
}
```

### 12.2 TCP 配置

```rust
struct TcpDetectionConfiguration {
    minimum_retransmission_samples: u32,
    retransmission_rate_threshold: f64,

    duplicate_ack_threshold: u32,

    high_rtt_threshold_ms: u64,

    zero_window_persistence_ms: u64,
}
```

### 12.3 DNS 配置

```rust
struct DnsDetectionConfiguration {
    udp_timeout_ms: u64,
    tcp_timeout_ms: u64,

    slow_response_threshold_ms: u64,

    enable_retry_detection: bool,
}
```

### 12.4 TLS 配置

```rust
struct TlsDetectionConfiguration {
    handshake_timeout_ms: u64,
    enable_alert_detection: bool,
}
```

### 12.5 HTTP 配置

```rust
struct HttpDetectionConfiguration {
    response_timeout_ms: u64,
    slow_response_threshold_ms: u64,

    report_4xx: bool,
    report_5xx: bool,
}
```

### 12.6 性能配置

```rust
struct PerformanceDetectionConfiguration {
    minimum_rtt_samples: u32,
    high_rtt_threshold_ms: u64,

    low_throughput_threshold_bps: u64,

    minimum_payload_bytes: u64,
}
```

所有阈值必须支持任务级覆盖，但必须记录最终生效配置。

---

## 13. Severity 评估

### 13.1 严重程度

```rust
enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}
```

### 13.2 严重程度含义

| 等级 | 含义 |
|---|---|
| Info | 观察到的事实或提示 |
| Low | 影响较小的异常 |
| Medium | 可能影响部分通信或性能 |
| High | 可能导致明显业务通信失败 |
| Critical | 有充分证据表明存在严重系统级通信影响 |

### 13.3 Severity 评估因素

Severity 可以考虑：

- 影响范围。
- 影响持续时间。
- 异常频率。
- 失败比例。
- 是否阻断通信。
- 是否影响关键协议阶段。
- 是否存在恢复行为。

建议：

```rust
struct SeverityContext {
    affected_flow_count: u64,
    affected_session_count: u64,

    occurrence_count: u64,
    duration: Option<Duration>,

    failure_ratio: Option<f64>,
    communication_blocked: Option<bool>,
}
```

### 13.4 评估原则

- Severity 不等于 Confidence。
- 高严重程度不代表根因确定。
- 单次 HTTP 500 不应默认 Critical。
- 单个 TCP RST 不应默认 Critical。
- 长时间 Zero Window 可能比单次 Zero Window 更严重。
- 证据不完整时，应限制严重程度升级。

---

## 14. Confidence 评估

### 14.1 置信度模型

```rust
struct Confidence {
    score: f64,
    level: ConfidenceLevel,
    factors: Vec<ConfidenceFactor>,
}
```

分值范围：

\[
0 \leq ConfidenceScore \leq 1
\]

等级：

```rust
enum ConfidenceLevel {
    Low,
    Medium,
    High,
}
```

建议初始分段：

| 分数 | 等级 |
|---|---|
| 0.00～0.39 | Low |
| 0.40～0.74 | Medium |
| 0.75～1.00 | High |

这些分段属于工程配置，不代表统计学意义上的概率校准。

### 14.2 置信度因素

```rust
enum ConfidenceFactor {
    DirectProtocolEvidence,
    MultipleIndependentEvidence,
    CompleteCapture,
    CompleteHandshake,
    ReliableCorrelation,

    PartialCapture,
    MissingPackets,
    TimestampUncertainty,
    EncryptedVisibilityLimited,
    AmbiguousCorrelation,
    PossibleDuplicateCapture,
}
```

### 14.3 置信度原则

以下情况应降低置信度：

- 捕获不完整。
- 报文方向不确定。
- 时间戳质量差。
- 协议解码不完整。
- 多个候选交互无法区分。
- 仅有间接推断。
- 存在加密可见性限制。

置信度不能仅依据规则触发次数提升。

同一证据被多个规则重复引用，不属于多个独立证据。

---

## 15. Anomaly 去重与归并

### 15.1 去重目标

同一个异常可能被不同规则重复发现。

例如：

- TCP Retransmission。
- High Retransmission Rate。
- TCP Performance Degradation。

这些 Finding 可能描述同一个底层行为，但不应简单删除其中任意一条。

### 15.2 去重键

建议：

```rust
struct AnomalyDeduplicationKey {
    anomaly_type: AnomalyType,
    entity_id: String,
    time_bucket: Option<TimeBucket>,
}
```

实际实现应使用类型安全的 Entity ID，而不是依赖任意字符串。

### 15.3 归并策略

| 情况 | 处理 |
|---|---|
| 同一规则、同一对象、同一事件 | 去重 |
| 同一异常、连续时间窗口 | 聚合 |
| 不同异常、存在关联 | 建立关系 |
| 不同规则、同一底层现象 | 保留 Finding 并关联 Anomaly |
| 无法确认是否同一事件 | 保留独立结果 |

### 15.4 异常关联

```rust
struct AnomalyRelation {
    source_anomaly_id: AnomalyId,
    target_anomaly_id: AnomalyId,
    relation_type: AnomalyRelationType,
}
```

关系类型：

```rust
enum AnomalyRelationType {
    CoOccursWith,
    Precedes,
    Follows,
    CorrelatesWith,
    PotentiallyCauses,
    SharesEvidence,
}
```

`PotentiallyCauses` 只能表达关联假设，不代表已经证明因果关系。

---

## 16. Evidence 管理

### 16.1 Evidence

```rust
struct Evidence {
    evidence_id: EvidenceId,

    evidence_type: EvidenceType,

    capture_id: CaptureId,

    packet_references: Vec<PacketReference>,

    flow_id: Option<FlowId>,
    transport_session_id: Option<TransportSessionId>,
    application_session_id: Option<ApplicationSessionId>,
    protocol_exchange_id: Option<ProtocolExchangeId>,

    observed_at: Option<Timestamp>,

    source: EvidenceSource,
    quality: EvidenceQuality,
}
```

### 16.2 EvidenceSource

```rust
enum EvidenceSource {
    PacketObservation,
    FlowReconstruction,
    SessionReconstruction,
    ProtocolExchange,
    DerivedMetric,
}
```

### 16.3 EvidenceQuality

```rust
enum EvidenceQuality {
    Direct,
    Derived,
    Partial,
    Ambiguous,
}
```

### 16.4 证据链

```text
Anomaly
  |
  +-- AnomalyFinding
         |
         +-- DetectionRule
         |
         +-- DetectionConfiguration
         |
         +-- Evidence
                |
                +-- PacketReference
                +-- Flow
                +-- TransportSession
                +-- ProtocolExchange
```

任何异常都必须能够定位其来源。

### 16.5 反向证据

除了支持异常的证据，还应允许记录反向或削弱异常结论的证据。

例如：

```rust
struct CounterEvidence {
    evidence_id: EvidenceId,
    description: String,
    impact: CounterEvidenceImpact,
}
```

典型情况：

- 后续观察到正常恢复。
- 观察到请求已通过其他关联路径得到响应。
- 发现原先判断为重传的报文属于重复镜像采集。
- 发现 Capture 在关键时间段存在缺失。

反向证据不应删除原始 Finding，而应调整评估结果并保留审计记录。

---

## 17. 检测结果生命周期

### 17.1 状态

```rust
enum AnomalyLifecycleState {
    Detected,
    Active,
    Resolved,
    Superseded,
    Incomplete,
}
```

### 17.2 状态说明

| 状态 | 说明 |
|---|---|
| Detected | 首次发现 |
| Active | 异常持续存在 |
| Resolved | 后续观察到恢复 |
| Superseded | 被更准确的结果替代 |
| Incomplete | 证据不足，无法确定状态 |

### 17.3 状态转换

```mermaid
stateDiagram-v2
    [*] --> Detected
    Detected --> Active
    Detected --> Incomplete
    Active --> Resolved
    Active --> Incomplete
    Active --> Superseded
    Resolved --> [*]
    Superseded --> [*]
    Incomplete --> [*]
```

### 17.4 恢复判定

恢复必须有证据。

例如 Zero Window：

- 观察到 Window Update。
- 后续发送恢复。
- 零窗口持续状态结束。

不能因为 PCAP 文件结束就将异常标记为 Resolved。

---

## 18. 数据质量与检测覆盖率

### 18.1 检测结果质量

```rust
enum FindingQuality {
    Complete,
    Partial,
    InsufficientData,
    Ambiguous,
}
```

### 18.2 未检测到异常的含义

必须区分：

- 未发现异常。
- 未执行相关规则。
- 输入数据不足。
- 相关协议不可见。
- 规则执行失败。

不能将这些状态统一表达为“正常”。

### 18.3 Detection Coverage

建议输出：

```rust
struct DetectionCoverage {
    total_rules: u32,
    enabled_rules: u32,
    executed_rules: u32,
    skipped_rules: u32,
    failed_rules: u32,

    protocol_coverage: Vec<ProtocolCoverage>,
}
```

ProtocolCoverage：

```rust
struct ProtocolCoverage {
    protocol: ApplicationProtocol,

    observed: bool,
    analyzable: bool,

    messages_observed: u64,
    exchanges_reconstructed: u64,

    limitation_reasons: Vec<String>,
}
```

### 18.4 结果解释

报告必须能够说明：

```text
TCP:
  Observed: Yes
  Analyzable: Yes
  Detection Rules Executed: 9

TLS:
  Observed: Yes
  Analyzable: Partial
  Limitation: Encrypted handshake messages unavailable

HTTP:
  Observed: No
  Limitation: Application payload encrypted
```

这可以避免 Agent 将“没有检测到 HTTP 异常”错误解释为“HTTP 正常”。

---

## 19. 资源管理与并发

### 19.1 执行资源

```rust
struct DetectionResourcePolicy {
    max_concurrent_rules: usize,
    max_pending_findings: usize,
    max_findings_per_entity: usize,

    max_evidence_per_finding: usize,
    max_correlation_candidates: usize,

    maximum_execution_duration: Duration,
}
```

### 19.2 并发策略

适合并行的任务：

- 不同 Flow 的规则检测。
- 不同 TransportSession 的状态检测。
- DNS 与 TLS 等独立协议分析。
- 不同协议类型的独立规则。

需要顺序处理的任务：

- 同一 Session 的状态演进。
- 同一 ProtocolExchange 的消息关联。
- 具有明确依赖关系的异常聚合。

### 19.3 背压

当 Finding 输出速度低于规则生成速度时：

- 使用有界 Channel。
- 暂停上游规则调度。
- 不得无限缓存 Finding。
- 超过资源限制时生成分析受限结果。
- 不允许静默丢弃高价值证据。

### 19.4 取消

分析任务取消时：

- 停止新规则调度。
- 允许当前安全边界内的规则退出。
- 保存已完成结果。
- 标记未完成检测。
- 记录取消原因。

---

## 20. Crate 归属与代码组织

继续使用现有九个 Crate，不创建新 Crate。

### 20.1 Crate 职责

| Crate | 职责 |
|---|---|
| pcap-domain | Anomaly、Finding、Evidence 等领域模型 |
| pcap-application | 检测任务编排和规则调度 |
| pcap-ports | Observation、Rule、Finding 等端口抽象 |
| pcap-adapter-tshark | 不承担异常业务规则 |
| pcap-adapter-filesystem | Capture 文件访问 |
| pcap-infrastructure | 规则注册表、并发执行、结果索引 |
| pcap-contracts | 对外检测结果 DTO |
| pcap-mcp | MCP 工具入口 |
| pcap-mcp-server | 应用装配 |

### 20.2 推荐目录

```text
crates/
├── pcap-domain/
│   └── src/
│       └── anomaly/
│           ├── entity.rs
│           ├── finding.rs
│           ├── category.rs
│           ├── severity.rs
│           ├── confidence.rs
│           ├── lifecycle.rs
│           ├── relation.rs
│           └── evidence.rs
│
├── pcap-application/
│   └── src/
│       └── detection/
│           ├── analyze.rs
│           ├── context.rs
│           ├── planner.rs
│           ├── executor.rs
│           ├── evaluator.rs
│           ├── deduplication.rs
│           ├── correlation.rs
│           ├── severity.rs
│           ├── confidence.rs
│           └── aggregation.rs
│
├── pcap-infrastructure/
│   └── src/
│       └── detection/
│           ├── rule_registry.rs
│           ├── rule_executor.rs
│           ├── finding_index.rs
│           └── resource_manager.rs
│
└── pcap-contracts/
    └── src/
        └── anomaly.rs
```

### 20.3 规则模块组织

规则可以按协议领域分组，但不必为每条规则创建独立 Crate。

```text
detection/
├── rules/
│   ├── tcp/
│   ├── dns/
│   ├── tls/
│   ├── http/
│   ├── performance/
│   └── capture/
```

领域规则定义和执行逻辑应保持清晰分离。

---

## 21. 配置示例

```toml
[detection]
enabled = true
rule_set_version = "1.0"

[detection.tcp]
enable_syn_retransmission = true
enable_handshake_incomplete = true
enable_retransmission = true
enable_fast_retransmission = true
enable_duplicate_ack = true
enable_out_of_order = true
enable_rst = true
enable_zero_window = true
enable_window_full = true

[detection.dns]
enable_timeout = true
enable_nxdomain = true
enable_servfail = true
enable_refused = true
enable_retry = true
enable_slow_response = true

[detection.tls]
enable_handshake_incomplete = true
enable_handshake_timeout = true
enable_alert = true
enable_negotiation_failure = true

[detection.http]
enable_request_timeout = true
enable_response_incomplete = true
enable_unmatched_response = true
enable_client_error = true
enable_server_error = true
enable_slow_response = true

[detection.performance]
enable_high_retransmission_rate = true
enable_high_rtt = true
enable_low_throughput = true
enable_long_idle_interval = true
enable_zero_window_persistence = true

[detection.resource]
max_concurrent_rules = 16
max_pending_findings = 100000
max_findings_per_entity = 1000
max_evidence_per_finding = 128
max_correlation_candidates = 32
```

以上配置仅作为工程初始值，必须根据真实 PCAP 样本和性能测试调整。

---

## 22. 测试设计

### 22.1 规则执行测试

| 编号 | 测试内容 |
|---|---|
| ADE-UT-001 | Rule Registry 注册 |
| ADE-UT-002 | Rule Version 管理 |
| ADE-UT-003 | 规则输入依赖验证 |
| ADE-UT-004 | 规则跳过 |
| ADE-UT-005 | 规则执行失败隔离 |
| ADE-UT-006 | 多规则并行执行 |
| ADE-UT-007 | 同一输入确定性 |
| ADE-UT-008 | 规则配置快照 |

### 22.2 TCP 规则测试

| 编号 | 测试内容 |
|---|---|
| ADE-TCP-001 | SYN 重传 |
| ADE-TCP-002 | 握手不完整 |
| ADE-TCP-003 | 数据重传 |
| ADE-TCP-004 | Fast Retransmit |
| ADE-TCP-005 | Duplicate ACK |
| ADE-TCP-006 | Out-of-order |
| ADE-TCP-007 | RST |
| ADE-TCP-008 | Zero Window |
| ADE-TCP-009 | Window Full |
| ADE-TCP-010 | 重复镜像报文排除 |

### 22.3 DNS 规则测试

| 编号 | 测试内容 |
|---|---|
| ADE-DNS-001 | DNS Timeout |
| ADE-DNS-002 | NXDOMAIN |
| ADE-DNS-003 | SERVFAIL |
| ADE-DNS-004 | REFUSED |
| ADE-DNS-005 | Retry |
| ADE-DNS-006 | Slow Response |
| ADE-DNS-007 | Capture EOF |
| ADE-DNS-008 | DNS 事务匹配歧义 |

### 22.4 TLS 规则测试

| 编号 | 测试内容 |
|---|---|
| ADE-TLS-001 | 握手不完整 |
| ADE-TLS-002 | 握手超时 |
| ADE-TLS-003 | TLS Alert |
| ADE-TLS-004 | Negotiation Failure |
| ADE-TLS-005 | TLS 1.3 加密可见性 |
| ADE-TLS-006 | 捕获中断与超时区分 |

### 22.5 HTTP 规则测试

| 编号 | 测试内容 |
|---|---|
| ADE-HTTP-001 | Request Timeout |
| ADE-HTTP-002 | Response Incomplete |
| ADE-HTTP-003 | Unmatched Response |
| ADE-HTTP-004 | 4xx |
| ADE-HTTP-005 | 5xx |
| ADE-HTTP-006 | Slow Response |
| ADE-HTTP-007 | Keep-Alive 多请求 |
| ADE-HTTP-008 | Pipelining |
| ADE-HTTP-009 | 加密 Payload 不可见 |

### 22.6 评估与归并测试

| 编号 | 测试内容 |
|---|---|
| ADE-EVAL-001 | Severity 评估 |
| ADE-EVAL-002 | Confidence 评估 |
| ADE-EVAL-003 | 数据质量对置信度的影响 |
| ADE-EVAL-004 | 异常去重 |
| ADE-EVAL-005 | 异常聚合 |
| ADE-EVAL-006 | 关联异常 |
| ADE-EVAL-007 | 反向证据 |
| ADE-EVAL-008 | 证据引用完整性 |
| ADE-EVAL-009 | 状态恢复 |
| ADE-EVAL-010 | 检测覆盖率 |

---

## 23. 验收标准

ADE 第一阶段必须满足：

1. 四层检测架构与上下游职责明确。
2. 支持 TCP、DNS、TLS、HTTP 和性能异常检测。
3. 所有规则拥有稳定 Rule ID 和版本。
4. 所有 Finding 都关联规则版本和配置快照。
5. 规则可以声明输入依赖。
6. 输入不足时支持 Skipped 和 InsufficientData。
7. Severity 和 Confidence 独立计算。
8. 同一异常能够进行去重和聚合。
9. 多条 Finding 可以归属于同一个 Anomaly。
10. 每个 Finding 可以追溯到原始 Packet Reference。
11. 支持反向证据。
12. 支持异常生命周期管理。
13. 支持检测覆盖率报告。
14. 支持规则并发和有界资源管理。
15. 不将异常直接等同于根因。
16. 不将未知状态自动解释为正常。
17. 相同输入、规则版本和配置产生确定性结果。

---

## 24. 关键技术决策

| 编号 | 决策 | 结论 |
|---|---|---|
| SD-046 | Detection Layer | 采用四层检测模型 |
| SD-047 | Detection Rule | 使用稳定 Rule ID 和版本 |
| SD-048 | Rule Execution | 采用独立规则执行器 |
| SD-049 | Rule Scope | 支持 Packet 到 Capture 多层范围 |
| SD-050 | Finding | 单次规则检测结果 |
| SD-051 | Anomaly | 支持多个 Finding 聚合 |
| SD-052 | Severity | 与 Confidence 独立 |
| SD-053 | Confidence | 综合证据、完整性与关联质量 |
| SD-054 | Deduplication | 保留 Finding，聚合 Anomaly |
| SD-055 | Correlation | 支持异常间关联关系 |
| SD-056 | Evidence | 支持正向与反向证据 |
| SD-057 | Lifecycle | 支持异常发现、持续、恢复和不完整状态 |
| SD-058 | Coverage | 区分未发现异常和未执行检测 |
| SD-059 | Resource | 有界规则执行和 Finding 缓存 |
| SD-060 | Diagnostic Boundary | ADE 不直接输出根因结论 |

---

## 25. 与后续规范的关系

ADE 的输出是 Troubleshooting Intelligence Engine 的核心输入之一。

下游诊断组件需要消费：

- Anomaly。
- AnomalyFinding。
- Severity。
- Confidence。
- Evidence。
- AnomalyRelation。
- DetectionCoverage。
- CaptureQuality。

下一阶段应设计：

**PCAP-SD-006《Troubleshooting Intelligence Engine 详细技术设计》**

重点解决：

1. FaultHypothesis 领域模型。
2. 故障假设生成。
3. 故障域划分。
4. 多假设竞争。
5. 支持证据与反证。
6. 根因置信度评估。
7. 故障定位与不确定性表达。
8. FaultFinding 形成条件。
9. 故障诊断时间线。
10. 系统排错结论生成。

---

## 26. 规范完成判定

本规范完成后，异常检测能力的技术基线包括：

- 统一异常领域模型。
- 可执行检测规则。
- TCP/DNS/TLS/HTTP 异常检测。
- 性能异常检测。
- 规则版本和配置管理。
- Severity 和 Confidence。
- 异常去重、聚合和关联。
- 正向及反向证据。
- 检测覆盖率。
- 生命周期。
- 有界资源执行。
- 测试和验收标准。

**最终交付：构建一个规则驱动、可解释、可复核的网络异常检测引擎，将协议事实和通信行为转化为有证据支持的异常结果，为后续故障诊断提供可信输入。**