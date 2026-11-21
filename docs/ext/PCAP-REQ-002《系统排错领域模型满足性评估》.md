# PCAP-REQ-002《系统排错领域模型满足性评估》

- 文档编号：PCAP-REQ-002
- 版本：V1.0
- 文档状态：评估与设计调整建议
- 上游文档：PCAP-REQ-001《系统排错功能满足性评估矩阵》

---

## 1. 评估目标

检查现有领域模型能否支撑网络系统排错的核心业务过程：

1. 捕获文件管理。
2. 数据包解析与证据提取。
3. 网络通信重建。
4. 协议交互分析。
5. 网络异常检测。
6. 故障事件关联。
7. 故障假设验证。
8. 故障结论与排错报告。

评估对象：

| 现有领域对象 | 主要职责 |
|---|---|
| Capture | 表示网络捕获数据源 |
| Packet | 表示捕获的数据包 |
| Flow | 表示网络端点之间的通信流 |
| Session | 表示通信会话 |
| AnalysisTask | 表示分析任务 |
| AnalysisResult | 表示分析结果 |

## 2. 现有领域对象评估

### 2.1 Capture

**现有职责：** 表示一个 PCAP/PCAPNG 捕获数据源。

需要补足的属性：

| 属性 | 说明 | 优先级 |
|---|---|---|
| capture_time_range | 捕获时间范围 | P0 |
| packet_count | 数据包数量 | P0 |
| captured_interfaces | 捕获接口信息 | P1 |
| link_types | 链路层类型 | P1 |
| capture_statistics | 捕获统计信息 | P1 |
| truncation_status | 截断情况 | P0 |
| completeness | 数据完整性评估 | P0 |
| parser_coverage | 协议解析覆盖情况 | P1 |

关键约束：

- Capture 的文件存在不代表数据完整。
- 捕获数据的完整性需要独立评估。
- 单个 Capture 可以产生多个 AnalysisTask。
- 分析结果必须关联产生它的 Capture 及其版本或内容标识。
- 不得将解析失败直接等同于文件损坏。

<badge color="warning">评估结论：部分满足</badge>

### 2.2 Packet

**现有职责：** 表示捕获数据包及其解析信息。

需要补足的能力：

| 能力 | 说明 | 优先级 |
|---|---|---|
| PacketIdentity | 捕获文件内稳定的数据包标识 | P0 |
| PacketTimestamp | 数据包时间戳 | P0 |
| ProtocolStack | 协议层次 | P0 |
| EndpointInformation | 源和目的端点 | P0 |
| TransportMetadata | TCP/UDP 传输信息 | P0 |
| ApplicationMetadata | 应用协议元数据 | P1 |
| ParseStatus | 解析状态 | P0 |
| RawEvidenceReference | 原始数据证据引用 | P0 |
| RelatedFlow | 所属通信流关联 | P0 |
| RelatedSession | 所属会话关联 | P1 |

关键约束：

- Packet 是原始事实的载体，不负责解释故障原因。
- 未知字段必须与零值区分。
- 不完整解析的数据包仍然可以成为证据。
- 数据包编号必须明确其所属 Capture，不能假设跨文件全局唯一。
- 协议字段应保留字段来源和原始值，避免只保留经过解释的结果。

<badge color="warning">评估结论：部分满足</badge>

### 2.3 Flow

**现有职责：** 表示一组具有通信关联关系的数据包。

建议明确 Flow 的领域语义：

Flow 是依据网络层和传输层端点及协议标识形成的通信流，不等同于 TCP 连接，也不等同于应用层 Session。

建议模型：

- FlowIdentity
- FlowKey
- EndpointPair
- TransportProtocol
- Direction
- FirstSeenAt
- LastSeenAt
- PacketStatistics
- ByteStatistics
- FlowLifecycle
- RelatedPackets
- RelatedSessions

需要补足的分析能力：

| 能力 | 说明 | 优先级 |
|---|---|---|
| 双向流量关联 | 统一正反方向的数据包 | P0 |
| 流量方向识别 | Client/Server 方向及证据 | P0 |
| TCP 连接行为分析 | 握手、数据传输、关闭 | P0 |
| TCP 重传关联 | 识别可能的重复发送 | P0 |
| RTT 分析 | 估算往返时间 | P0 |
| 窗口分析 | 接收窗口与零窗口 | P0 |
| 吞吐量分析 | 按时间窗口计算 | P0 |
| 异常事件关联 | 将异常绑定到 Flow | P0 |

关键约束：

- 五元组相同不一定意味着同一条 TCP 连接。
- 必须考虑连接复用、端口复用和时间边界。
- Flow 的方向定义必须稳定。
- 缺少完整握手时，客户端和服务端角色可能无法可靠确定。
- TCP 重传识别必须结合序列号、确认号、时间和捕获完整性，不能仅凭相同负载判断。
- RTT 计算必须说明采样方法和适用条件。

<badge color="warning">评估结论：部分满足</badge>

### 2.4 Session

**现有职责：** 表示通信会话。

现有 Session 抽象需要进一步明确。建议不要将所有协议会话强行归入一个含义模糊的 Session。

划分为：

1. TransportSession：传输层连接会话。
2. ApplicationSession：应用层协议会话。
3. ProtocolExchange：一次请求与响应的交互。

其中 ProtocolExchange 是本次评估建议重点补足的模型。

建议属性：

| 属性 | 说明 |
|---|---|
| exchange_id | 交互标识 |
| protocol | 协议类型 |
| initiator | 发起方 |
| responder | 响应方 |
| request_evidence | 请求证据 |
| response_evidence | 响应证据 |
| request_time | 请求时间 |
| response_time | 响应时间 |
| duration | 交互耗时 |
| exchange_status | 交互状态 |
| timeout_evidence | 超时判断依据 |

交互状态建议：

- Initiated
- Responded
- Rejected
- TimedOut
- Incomplete
- Unmatched

适用场景：

- DNS Query / Response。
- HTTP Request / Response。
- TLS Handshake。
- 数据库请求与响应。
- 其他可识别的请求响应协议。

关键约束：

- 一个 TCP Flow 可以承载多个应用层交互。
- HTTP/2 等多路复用协议允许多个交互并发。
- 不能简单使用 TCP 五元组作为应用层请求的唯一标识。
- 没有捕获到响应不代表响应一定没有发生。
- TimedOut 必须有明确观察窗口和判断条件。

<badge color="warning">评估结论：部分满足，需要明确模型边界</badge>

### 2.5 AnalysisTask

**现有职责：** 表示一次分析任务。

建议区分分析任务类型：

- CaptureInspection
- PacketAnalysis
- FlowAnalysis
- SessionAnalysis
- ProtocolAnalysis
- AnomalyDetection
- TroubleshootingAnalysis

建议增加：

| 属性 | 说明 |
|---|---|
| analysis_scope | 分析范围 |
| analysis_profile | 分析配置 |
| analysis_version | 分析规则版本 |
| started_at | 开始时间 |
| completed_at | 完成时间 |
| execution_metrics | 执行指标 |
| coverage | 实际分析覆盖范围 |
| limitations | 分析限制 |
| parent_task_id | 上游任务关联 |

关键约束：

- AnalysisTask 表示执行过程，不表示故障结论。
- 不同类型分析任务可以产生多个结果。
- 任务完成不代表已经定位故障。
- 部分成功必须明确实际分析范围。
- 重试应创建新的任务实例。
- 分析规则版本必须可追溯。

<badge color="warning">评估结论：部分满足</badge>

### 2.6 AnalysisResult

**现有职责：** 表示分析结果。

目前 AnalysisResult 需要从通用结果容器演进为有明确语义的分析产物。

建议包含：

- result_id
- result_type
- source_capture_id
- source_task_id
- analysis_version
- generated_at
- coverage
- findings
- evidence_references
- limitations
- completeness

建议区分结果类型：

| 类型 | 说明 |
|---|---|
| PacketAnalysisResult | 数据包分析结果 |
| FlowAnalysisResult | 通信流分析结果 |
| SessionAnalysisResult | 会话分析结果 |
| ProtocolAnalysisResult | 协议分析结果 |
| AnomalyAnalysisResult | 异常检测结果 |
| TroubleshootingResult | 系统排错结果 |

关键约束：

- 分析结果不能覆盖原始数据事实。
- 同一 Capture 可以有多个不同版本的分析结果。
- 结果必须记录分析算法或规则版本。
- 结果必须能够追溯到原始数据包。
- 结果完整性与任务完成状态必须分别表达。

<badge color="warning">评估结论：部分满足</badge>

## 3. 建议补充的领域对象

现有六类对象不足以完整表达系统排错业务。建议在现有领域边界内增加以下模型。

### 3.1 Anomaly：网络异常

表示检测规则识别出的异常行为。

建议属性：

- anomaly_id
- anomaly_type
- severity
- first_detected_at
- last_detected_at
- affected_scope
- detection_rule_id
- detection_rule_version
- evidence_references
- confidence
- status

异常类型示例：

- TcpRetransmission
- TcpDuplicateAck
- TcpZeroWindow
- TcpConnectionFailure
- TcpReset
- DnsTimeout
- DnsResolutionFailure
- TlsHandshakeFailure
- HttpServerError
- ApplicationResponseTimeout
- ThroughputDegradation

注意：异常是分析发现，不直接等于根因。

### 3.2 Evidence：分析证据

表示支撑某项分析发现或故障判断的数据来源。

建议属性：

- evidence_id
- evidence_type
- source_capture_id
- packet_references
- flow_reference
- session_reference
- protocol_field_references
- observed_at
- observation
- provenance

证据必须区分：

1. 原始数据包证据。
2. 协议字段证据。
3. 统计计算证据。
4. 规则检测证据。
5. 外部补充证据。

分析结论必须能够追溯至证据，不能只保留一段自然语言描述。

### 3.3 FaultHypothesis：故障假设

表示分析过程中提出的可能故障原因。

建议属性：

- hypothesis_id
- fault_domain
- hypothesis_type
- description
- supporting_evidence
- contradicting_evidence
- verification_status
- confidence
- limitations

验证状态：

- Proposed
- Supported
- Contradicted
- Inconclusive
- Unverifiable

示例：

假设：服务端没有及时响应 TCP 连接请求。

支持证据：
- 捕获到客户端 SYN。
- 在观察窗口内未发现对应 SYN-ACK。

限制：
- 无法排除捕获点位于非对称网络路径。
- 无法证明服务端实际收到了 SYN。
- 不能直接判定服务端故障。

### 3.4 FaultFinding：故障发现

表示经过证据分析后形成的故障定位结论。

建议属性：

- finding_id
- fault_domain
- finding_type
- description
- related_anomalies
- related_hypotheses
- evidence_references
- confidence
- impact_scope
- limitations

FaultFinding 与 FaultHypothesis 的区别：

- FaultHypothesis 是待验证的可能原因。
- FaultFinding 是分析后形成的结论。
- 二者都不能突破证据本身的证明能力。

### 3.5 TimelineEvent：排错时间线事件

表示系统排错过程中的关键事件。

建议属性：

- event_id
- occurred_at
- event_type
- source_type
- source_reference
- description
- related_flow
- related_session
- related_anomaly
- evidence_references

事件示例：

- TCP SYN 发出。
- TCP SYN-ACK 返回。
- DNS 查询发出。
- DNS 响应返回。
- TLS ClientHello。
- TLS Alert。
- HTTP 请求。
- HTTP 5xx 响应。
- TCP 重传。
- TCP RST。

时间线应当能够跨协议组织事件，而不是简单地把数据包列表按时间排序。

### 3.6 TroubleshootingReport：排错报告

表示一次系统排错分析的最终交付物。

建议内容：

- report_id
- capture_reference
- analysis_scope
- problem_description
- executive_summary
- timeline
- anomalies
- fault_findings
- hypotheses
- evidence
- impact_assessment
- recommendations
- limitations
- generated_at
- analysis_version

报告不应把 AI 生成的建议和协议事实混合为同一种内容。

## 4. 建议领域关系

```mermaid
erDiagram
    Capture ||--o{ Packet : contains
    Capture ||--o{ AnalysisTask : analyzed_by
    AnalysisTask ||--o{ AnalysisResult : produces

    Packet }o--o{ Flow : belongs_to
    Flow ||--o{ TransportSession : contains
    TransportSession ||--o{ ApplicationSession : supports
    ApplicationSession ||--o{ ProtocolExchange : contains

    AnalysisResult ||--o{ Anomaly : identifies
    Anomaly }o--o{ Evidence : supported_by
    Evidence }o--o{ Packet : references

    Anomaly }o--o{ FaultHypothesis : contributes_to
    FaultHypothesis }o--o{ Evidence : evaluated_by
    FaultHypothesis }o--o{ FaultFinding : supports

    FaultFinding }o--o{ TimelineEvent : represented_by
    TroubleshootingReport ||--o{ FaultFinding : includes
    TroubleshootingReport ||--o{ Anomaly : includes
    TroubleshootingReport ||--o{ Evidence : includes
```

注：此图表达逻辑关系，实际关系基数需要在领域设计中进一步确定。特别是多路复用协议中的 Flow、Session 和 ProtocolExchange 关系，不应强行限定为简单的一对一。

## 5. 领域模型分层建议

建议把领域模型组织为五个子域：

| 子域 | 核心对象 | 职责 |
|---|---|---|
| Capture Domain | Capture、Packet | 捕获数据和解析事实 |
| Communication Domain | Flow、TransportSession、ApplicationSession、ProtocolExchange | 通信行为重建 |
| Detection Domain | Anomaly、DetectionRule | 异常识别 |
| Diagnosis Domain | FaultHypothesis、FaultFinding | 故障定位与根因分析 |
| Evidence Domain | Evidence、TimelineEvent、TroubleshootingReport | 证据关联和结果交付 |

AnalysisTask 和 AnalysisResult 属于分析执行与结果管理的支撑模型，不应把它们误认为某个具体协议的领域模型。

## 6. 重要领域约束

### 6.1 事实与推断隔离

Packet 和 ProtocolExchange 中记录观察事实。

Anomaly 记录规则识别的异常。

FaultHypothesis 记录待验证的可能原因。

FaultFinding 记录最终分析结论。

不同层级不得混用。

### 6.2 证据可追溯

每项 Anomaly 至少关联一项证据或明确说明无法取得直接证据的原因。

每项 FaultFinding 必须关联支持证据、反证和适用限制。

### 6.3 观察窗口

超时判断必须记录：

- 开始观察时间。
- 结束观察时间。
- 超时阈值。
- 是否存在捕获缺失。
- 是否存在非对称路径风险。

### 6.4 方向和角色

客户端与服务端角色需要通过协议行为、端口、握手顺序或用户提供的上下文推断。

不能将源 IP 固定定义为客户端。

### 6.5 置信度

置信度必须有明确计算或评级依据。

建议首期采用定性等级：

- High
- Medium
- Low
- Unknown

不应在缺乏统计模型和验证数据时输出看似精确的百分比。

### 6.6 分析结果版本

分析规则发生变化时，应保留原结果及其版本，不能无痕覆盖历史结论。

## 7. 评估结论

现有六类领域对象能够支撑 PCAP 文件处理和基础通信分析，但不足以完整支撑系统排错。

建议：

1. 保留 Capture、Packet、Flow、AnalysisTask、AnalysisResult。
2. 明确 TransportSession、ApplicationSession 的边界。
3. 补充 ProtocolExchange。
4. 补充 Anomaly。
5. 补充 Evidence。
6. 补充 FaultHypothesis。
7. 补充 FaultFinding。
8. 补充 TimelineEvent。
9. 补充 TroubleshootingReport。

上述补充属于现有 PCAP-DOM 领域设计的能力完善，不代表新增无限扩展的领域系列。

**下一步：检查 9 个现有 MCP Tools 是否能够支撑这些领域能力，并确定系统排错 MVP 的应用服务边界。**