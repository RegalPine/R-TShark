# PCAP-SD-001《系统排错功能技术架构设计》

- **规范编号**：PCAP-SD-001
- **规范名称**：系统排错功能技术架构设计
- **所属项目**：PCAP Troubleshooting MCP Server
- **文档类型**：功能技术架构设计
- **版本**：1.0
- **状态**：设计基线
- **技术语言**：Rust
- **协议解析引擎**：Wireshark TShark
- **服务接入方式**：Model Context Protocol（MCP）

---

# 1. 设计目标

## 1.1 建设目标

构建面向网络系统排错的技术能力，使 AI Agent 能够通过 MCP 接口完成 PCAP 文件分析，并获得具有证据支撑的网络故障诊断结果。

系统需要形成以下核心能力：

1. PCAP/PCAPNG 文件解析。
2. 网络数据包标准化。
3. 网络流识别与通信重建。
4. TCP 传输行为分析。
5. DNS、TLS、HTTP 协议交互分析。
6. 网络异常检测。
7. 异常关联与故障事件识别。
8. 故障假设生成与证据评估。
9. 网络故障定位。
10. 排错时间线与诊断报告生成。

## 1.2 核心技术原则

| 原则 | 技术要求 |
|---|---|
| TShark First | 不重复实现已有协议解码能力 |
| Rust Analysis Core | Rust 承担通信重建、异常检测和诊断 |
| Layered Analysis | 采用分层分析流水线 |
| Evidence Driven | 诊断结果必须关联原始证据 |
| Streaming Processing | 大型 PCAP 必须支持流式处理 |
| Deterministic Rules | 首期诊断规则可配置、可测试 |
| Bounded Resources | 控制内存、CPU、进程和输出规模 |
| MCP Decoupling | MCP 只负责能力接入，不承载诊断业务逻辑 |

## 1.3 系统职责边界

### 系统负责

- 离线 PCAP 文件解析。
- 网络协议字段提取。
- Flow 和 Session 重建。
- 协议交互关联。
- 网络异常检测。
- 故障假设生成。
- 证据管理。
- 诊断结果生成。
- 排错报告输出。

### 系统不负责

- 实时网络抓包。
- 网络主动探测。
- 网络设备配置修改。
- 自动修复网络故障。
- 完整网络拓扑发现。
- 分布式流量分析平台。
- 机器学习根因预测。
- 替代 Wireshark GUI。

---

# 2. 总体技术架构

## 2.1 架构分层

系统划分为六个逻辑层。

| 层次 | 名称 | 核心职责 |
|---|---|---|
| L1 | MCP Access Layer | 接收 Agent 分析请求 |
| L2 | Application Orchestration Layer | 编排分析任务 |
| L3 | Protocol Analysis Layer | TShark 解析与数据标准化 |
| L4 | Network Behavior Layer | Flow、Session、ProtocolExchange 重建 |
| L5 | Troubleshooting Intelligence Layer | 异常检测、故障诊断和证据评估 |
| L6 | Result & Evidence Layer | 时间线、证据和报告输出 |

## 2.2 总体架构图

```mermaid
flowchart TB
    Agent[AI Agent]

    subgraph Access["MCP Access Layer"]
        MCPTools[MCP Tools]
        MCPResources[MCP Resources]
        MCPPrompts[MCP Prompts]
    end

    subgraph Application["Application Orchestration Layer"]
        TaskManager[Analysis Task Manager]
        Workflow[Analysis Workflow]
        Pipeline[Analysis Pipeline]
        ResultAssembler[Result Assembler]
    end

    subgraph Protocol["Protocol Analysis Layer"]
        CaptureReader[Capture Reader]
        TsharkAdapter[TShark Adapter]
        PacketNormalizer[Packet Normalizer]
        ProtocolDecoder[Protocol Field Mapping]
    end

    subgraph Behavior["Network Behavior Layer"]
        FlowEngine[Flow Engine]
        TCPAnalyzer[TCP Analyzer]
        SessionEngine[Session Engine]
        ExchangeEngine[Protocol Exchange Engine]
        TimelineEngine[Timeline Engine]
    end

    subgraph Intelligence["Troubleshooting Intelligence Layer"]
        RuleEngine[Detection Rule Engine]
        AnomalyEngine[Anomaly Correlation]
        FaultEngine[Fault Diagnosis Engine]
        EvidenceEngine[Evidence Evaluation]
        ConfidenceEngine[Confidence Evaluation]
    end

    subgraph Results["Result & Evidence Layer"]
        EvidenceStore[Evidence Repository]
        FindingStore[Finding Repository]
        ReportBuilder[Report Builder]
        Statistics[Statistics]
    end

    subgraph External["External Runtime"]
        PCAP[PCAP / PCAPNG]
        TShark[TShark Process]
    end

    Agent --> Access
    Access --> Application
    Application --> Protocol
    Protocol --> PCAP
    Protocol --> TSharkAdapter
    TsharkAdapter --> TShark
    Protocol --> Behavior
    Behavior --> Intelligence
    Intelligence --> Results
    Results --> ResultAssembler
    ResultAssembler --> Access
```

## 2.3 架构核心思想

TShark 不直接输出最终故障结论。

TShark 负责：

- 协议解码。
- 字段提取。
- 协议专家信息。
- 报文基础解析。

Rust 负责：

- 统一协议数据模型。
- TCP 序列与确认关系分析。
- Flow 和 Session 状态管理。
- 请求响应关联。
- 异常检测。
- 异常关联。
- 故障假设评估。
- 证据组织。
- 故障定位。

AI Agent 负责：

- 理解用户排错目标。
- 选择合适的 MCP Tool。
- 根据结构化结果进行解释。
- 根据诊断建议继续收集信息。

不应将 AI Agent 的自然语言推理作为系统协议事实的来源。

---

# 3. Rust Workspace 技术映射

沿用既有 9 个 Crate。

## 3.1 Crate 职责

| Crate | 功能职责 |
|---|---|
| pcap-mcp-server | 程序入口、依赖装配 |
| pcap-mcp | MCP Tools、Resources、Prompts |
| pcap-application | 排错用例、任务编排、分析流水线 |
| pcap-domain | 网络对象、异常、故障诊断领域模型 |
| pcap-ports | TShark、文件访问、分析能力抽象 |
| pcap-adapter-tshark | TShark 进程及解析结果适配 |
| pcap-adapter-filesystem | PCAP 文件读取及文件访问控制 |
| pcap-infrastructure | 配置、日志、运行时和资源管理 |
| pcap-contracts | MCP 输入输出及跨边界 DTO |

## 3.2 Domain 内部模块

建议 `pcap-domain` 按业务能力组织，而不是按照技术层次组织。

```text
pcap-domain/
└── src/
    ├── capture/
    │   ├── model.rs
    │   ├── metadata.rs
    │   └── quality.rs
    │
    ├── packet/
    │   ├── model.rs
    │   ├── observation.rs
    │   └── protocol.rs
    │
    ├── flow/
    │   ├── model.rs
    │   ├── key.rs
    │   └── statistics.rs
    │
    ├── transport/
    │   ├── tcp.rs
    │   ├── udp.rs
    │   └── sequence.rs
    │
    ├── session/
    │   ├── transport_session.rs
    │   └── application_session.rs
    │
    ├── exchange/
    │   ├── model.rs
    │   ├── dns.rs
    │   ├── tls.rs
    │   └── http.rs
    │
    ├── anomaly/
    │   ├── model.rs
    │   ├── category.rs
    │   ├── severity.rs
    │   └── rule.rs
    │
    ├── diagnosis/
    │   ├── fault_event.rs
    │   ├── hypothesis.rs
    │   ├── finding.rs
    │   └── confidence.rs
    │
    ├── evidence/
    │   ├── model.rs
    │   ├── reference.rs
    │   └── reliability.rs
    │
    ├── timeline/
    │   └── event.rs
    │
    └── report/
        ├── model.rs
        └── summary.rs
```

注意：以上是逻辑模块建议，不要求每个文件立即拆分为独立 Crate。

## 3.3 Application 内部模块

```text
pcap-application/
└── src/
    ├── capture/
    ├── packet/
    ├── traffic/
    ├── flow/
    ├── session/
    ├── anomaly/
    ├── troubleshooting/
    ├── evidence/
    ├── timeline/
    ├── report/
    └── task/
```

Application 层负责用例和流程编排，不负责实现 TCP、DNS、TLS 的底层诊断算法。

---

# 4. 核心分析流水线

## 4.1 Pipeline 定义

定义统一的 Troubleshooting Pipeline。

```mermaid
flowchart TD
    A[Analysis Request]
    B[Capture Validation]
    C[TShark Parsing]
    D[Packet Normalization]
    E[Flow Reconstruction]
    F[Transport Analysis]
    G[Session Reconstruction]
    H[Protocol Exchange Reconstruction]
    I[Anomaly Detection]
    J[Anomaly Correlation]
    K[Fault Hypothesis Generation]
    L[Evidence Evaluation]
    M[Fault Finding]
    N[Timeline Assembly]
    O[Report Generation]

    A --> B --> C --> D --> E --> F --> G --> H
    H --> I --> J --> K --> L --> M
    M --> N --> O
```

## 4.2 阶段职责

| 阶段 | 输入 | 输出 | 主要组件 |
|---|---|---|---|
| S01 | AnalysisRequest | ValidatedCapture | CaptureValidator |
| S02 | PCAP | ParsedPacketStream | TsharkAdapter |
| S03 | ParsedPacket | PacketObservation | PacketNormalizer |
| S04 | PacketObservation | Flow | FlowEngine |
| S05 | TCP/UDP Observation | TransportBehavior | TransportAnalyzer |
| S06 | Flow | TransportSession | SessionEngine |
| S07 | Session | ProtocolExchange | ExchangeEngine |
| S08 | Behavior | Anomaly | DetectionEngine |
| S09 | Anomaly | FaultEvent | CorrelationEngine |
| S10 | FaultEvent | FaultHypothesis | HypothesisEngine |
| S11 | Hypothesis + Evidence | EvaluatedHypothesis | EvidenceEngine |
| S12 | EvaluatedHypothesis | FaultFinding | DiagnosisEngine |
| S13 | Analysis Events | Timeline | TimelineEngine |
| S14 | Findings + Evidence | TroubleshootingReport | ReportBuilder |

每个阶段应具有明确的输入输出契约，避免跨层直接访问内部状态。

## 4.3 阶段执行策略

MVP 采用顺序主流水线，局部阶段允许有限并行。

可以并行：

- 不同 Flow 的独立统计。
- 不同协议类型的独立异常检测。
- 已完成会话的独立诊断。
- 不同报告章节的结构化组装。

不建议并行：

- 同一个 TCP Flow 的序列号状态更新。
- 同一个 ApplicationSession 的请求响应关联。
- 同一个异常事件的有序时间线更新。

同一 Flow 内的报文处理必须保持时间顺序。

---

# 5. TShark 协议解析技术架构

## 5.1 解析模式

采用三种解析模式。

| 模式 | TShark 输出 | 用途 |
|---|---|---|
| Summary | `-T fields` | 大批量基础字段提取 |
| Detailed | `-T json` | 指定报文详细分析 |
| Streaming | `-T ek` | 大型 PCAP 流式解析 |

## 5.2 默认解析策略

首期默认使用字段输出模式，提取：

- frame.number
- frame.time_epoch
- frame.len
- frame.cap_len
- frame.protocols
- eth.src
- eth.dst
- ip.src
- ip.dst
- ipv6.src
- ipv6.dst
- tcp.srcport
- tcp.dstport
- tcp.seq
- tcp.ack
- tcp.flags
- tcp.window_size_value
- udp.srcport
- udp.dstport
- dns.id
- dns.flags
- tls.handshake.type
- http.request.method
- http.response.code

实际字段应根据 TShark 版本及协议可用性进行能力探测，不能假设所有字段在所有报文中都存在。

## 5.3 解析命令构建

TShark 命令必须通过参数数组构建。

逻辑示例：

```text
tshark
-r <capture_path>
-n
-T fields
-E separator=|
-E occurrence=a
-e frame.number
-e frame.time_epoch
-e frame.len
-e ip.src
-e ip.dst
-e tcp.srcport
-e tcp.dstport
-e tcp.flags
```

约束：

1. 禁止 Shell 字符串拼接。
2. `-r` 用于指定离线文件。
3. `-Y` 用于 Display Filter。
4. `-f` 用于 Capture Filter，不能将其与 Display Filter 混用。
5. 默认使用 `-n` 禁止名称解析。
6. stderr 与 stdout 必须分别处理。
7. 解析超时必须可以取消。
8. 子进程结束后必须执行 wait/reap。
9. stderr 不能无限制缓冲到内存。
10. 解析输出必须支持背压。

## 5.4 Packet Normalization

TShark 输出不能直接作为领域对象。

应经过统一标准化：

```text
TShark Record
     |
     v
Field Mapping
     |
     v
Type Conversion
     |
     v
Validation
     |
     v
PacketObservation
```

标准化要求：

- 时间统一使用 UTC 时间戳。
- IP 地址统一使用标准地址类型。
- 端口使用明确的无符号整数类型。
- 缺失字段使用 Option。
- 协议字段保留原始值和标准化值。
- 原始报文编号必须保留。
- 报文长度与捕获长度分别保存。
- 不支持的协议字段不得伪造默认值。

---

# 6. Flow 与通信重建架构

## 6.1 Flow Engine

Flow Engine 负责将数据包归入网络流。

首期 TCP/UDP Flow Key：

```text
Protocol
Endpoint A
Endpoint B
```

Endpoint 包含：

```text
IP Address
Port
```

双向流采用规范化 Endpoint 排序构造 Key。

必须区分：

- 原始报文方向。
- 规范化 Flow 方向。
- Initiator 方向。
- Responder 方向。

不能因为 Endpoint 排序而丢失原始通信方向。

## 6.2 Flow 状态

Flow 保存：

- 首次观察时间。
- 最后观察时间。
- 双向报文数量。
- 双向字节数。
- 协议分布。
- TCP 标志统计。
- 异常引用。
- 报文范围。
- 统计计算口径。

## 6.3 TCP Analyzer

TCP Analyzer 负责：

1. SYN/SYN-ACK/ACK 握手识别。
2. TCP 序列空间分析。
3. ACK 关联。
4. 重传识别。
5. Duplicate ACK 识别。
6. Out-of-order 识别。
7. Zero Window 识别。
8. RST 识别。
9. RTT 估计。
10. 连接生命周期分析。

### TCP 序列号约束

TCP 序列号按模 \(2^{32}\) 进行比较。

不能简单使用整数大小比较 TCP 序列号。

重传检测必须考虑：

- 序列号范围。
- TCP Payload 长度。
- 已确认数据范围。
- 时间关系。
- 方向。
- ACK 进展情况。

RTT 估计必须考虑重传歧义，采用符合 Karn 思想的样本筛选策略。

## 6.4 Session Engine

分离两个概念：

**TransportSession**

表示 TCP 或 UDP 层通信生命周期。

**ApplicationSession**

表示应用协议层逻辑会话。

一个 TCP Session 可以承载多个 HTTP 请求，也可能承载 HTTP/2 多路复用的多个逻辑 Stream。

因此不能把 TCP Session 与 HTTP 请求一一对应。

---

# 7. 应用协议分析架构

## 7.1 Protocol Exchange Engine

定义统一的 ProtocolExchange 抽象：

```text
ProtocolExchange
├── exchange_id
├── protocol
├── session_id
├── request
├── response
├── started_at
├── completed_at
├── duration
├── status
└── evidence_refs
```

各协议使用专门的关联策略。

## 7.2 DNS Analyzer

DNS 分析职责：

- Query/Response 关联。
- Transaction ID 检查。
- 请求响应 Endpoint 关联。
- 查询名称及类型关联。
- 响应码分析。
- 重复查询检测。
- 响应耗时分析。
- 未匹配响应识别。

不能只使用 DNS Transaction ID 关联请求与响应。

## 7.3 TLS Analyzer

TLS 分析职责：

- ClientHello 识别。
- ServerHello 识别。
- 可见握手消息重建。
- TLS Alert 识别。
- 握手时间分析。
- 协商异常识别。

必须考虑：

- TLS 1.2 与 TLS 1.3 可见性差异。
- 加密握手消息的可见性限制。
- SNI 等字段可能缺失。
- 缺少密钥材料时无法解密应用数据。

## 7.4 HTTP Analyzer

首期支持 HTTP/1.x。

分析职责：

- Request/Response 关联。
- HTTP 状态码统计。
- 请求耗时分析。
- 响应缺失识别。
- HTTP 错误识别。
- Keep-Alive 请求关联。

不能采用一个 TCP Packet 对应一个 HTTP Request 的处理方式。

HTTP/2 作为后续扩展能力，必须支持 Stream 级别关联。

---

# 8. 异常检测技术架构

## 8.1 检测层次

```mermaid
flowchart TB
    A[PacketObservation]
    B[Behavior Reconstruction]
    C[Protocol Observation Rules]
    D[Behavior Rules]
    E[Performance Rules]
    F[Anomaly Normalization]
    G[Anomaly Repository]

    A --> B
    B --> C
    B --> D
    B --> E
    C --> F
    D --> F
    E --> F
    F --> G
```

## 8.2 检测规则类型

| 类型 | 典型规则 |
|---|---|
| Protocol Rule | DNS NXDOMAIN、TLS Alert |
| TCP Rule | Retransmission、RST、Zero Window |
| Session Rule | Handshake Incomplete |
| Exchange Rule | Request Timeout、Response Unmatched |
| Performance Rule | High RTT、Low Throughput |

## 8.3 Detection Engine

建议采用注册式规则引擎。

逻辑接口：

```rust
pub trait DetectionRule {
    fn rule_id(&self) -> RuleId;

    fn rule_version(&self) -> RuleVersion;

    fn evaluate(
        &self,
        context: &DetectionContext,
    ) -> Vec<AnomalyFinding>;
}
```

接口仅表示架构契约，最终实现需服从 PCAP Domain 的类型设计。

规则应支持：

- 启用与禁用。
- 阈值配置。
- 严重程度。
- 适用协议。
- 适用对象。
- 规则版本。
- 检测说明。
- 证据生成策略。

## 8.4 规则配置

规则配置采用 TOML。

示例：

```toml
[detection.tcp.retransmission]
enabled = true
severity = "medium"
min_occurrences = 3

[detection.tcp.zero_window]
enabled = true
severity = "high"

[detection.dns.timeout]
enabled = true
timeout_ms = 3000

[detection.http.slow_response]
enabled = true
threshold_ms = 2000
```

上述阈值是可配置的初始值，不是协议标准。

## 8.5 检测结果

检测引擎只生成 Anomaly，不直接生成最终 FaultFinding。

Anomaly 必须包含：

- anomaly_id
- rule_id
- rule_version
- anomaly_type
- severity
- confidence
- observation_window
- affected_entities
- evidence_refs
- description

---

# 9. 故障诊断技术架构

## 9.1 Diagnosis Engine

故障诊断引擎由五个组件构成。

| 组件 | 职责 |
|---|---|
| Anomaly Correlator | 异常关联 |
| Fault Event Builder | 故障事件生成 |
| Hypothesis Generator | 故障假设生成 |
| Evidence Evaluator | 证据评估 |
| Finding Resolver | 故障定位结果生成 |

## 9.2 诊断流水线

```mermaid
flowchart TD
    A[Anomaly Repository]
    B[Anomaly Correlator]
    C[Fault Event Builder]
    D[Hypothesis Generator]
    E[Evidence Collection]
    F[Evidence Evaluator]
    G[Confidence Evaluation]
    H[Alternative Hypothesis Comparison]
    I[Finding Resolver]
    J[FaultFinding]

    A --> B --> C --> D
    D --> E
    E --> F
    F --> G
    G --> H
    H --> I --> J
```

## 9.3 异常关联

首期采用规则驱动关联。

关联维度：

- 相同 Flow。
- 相同 Session。
- 相同目标 Endpoint。
- 相同 ProtocolExchange。
- 时间邻近。
- 相同异常类型。
- 共享证据。

关联结果必须保留关联规则和置信度。

不能将异常之间的时间邻近直接当作因果关系。

## 9.4 假设生成

Hypothesis Generator 使用预定义诊断模板。

示例：

| 观察条件 | 候选假设 |
|---|---|
| SYN 重传且无 SYN-ACK | 服务端不可达、网络阻断、返回路径异常 |
| DNS 请求无响应 | DNS 服务无响应、路径异常、抓包不完整 |
| TLS Alert | TLS 配置不兼容、证书问题、策略拒绝 |
| HTTP 503 | 服务端过载、上游不可用、应用主动拒绝 |
| 持续重传与高 RTT | 传输路径质量异常、拥塞或接收端处理限制 |

模板生成候选假设，不直接判定责任方。

## 9.5 Evidence Evaluator

证据评估必须同时处理：

- 支持证据。
- 反证。
- 中性证据。
- 缺失证据。
- 抓包限制。
- 证据独立性。

需要避免对同一个原始报文派生出的多个指标重复加权。

MVP 使用可解释的规则化评分，不使用未经校准的概率模型。

## 9.6 Finding Resolver

输出：

- 主要诊断结论。
- 竞争假设。
- 证据依据。
- 置信度。
- 诊断限制。
- 下一步排查建议。

当证据不足时必须返回 INDETERMINATE。

---

# 10. Evidence 技术架构

## 10.1 Evidence Repository

证据对象负责建立诊断结论与原始 PCAP 数据之间的追溯关系。

证据不应复制整个原始报文。

应保存：

- 原始 capture_id。
- packet number。
- frame range。
- Flow ID。
- Session ID。
- ProtocolExchange ID。
- 时间范围。
- 证据类型。
- 证据方向。
- 证据描述。
- 证据可靠性。
- 证据完整性。

## 10.2 证据关联

```mermaid
flowchart LR
    P[Packet]
    O[Observation]
    A[Anomaly]
    E[Evidence]
    H[Hypothesis]
    F[Finding]
    R[Report]

    P --> O
    O --> A
    A --> E
    E --> H
    H --> F
    F --> R
```

## 10.3 证据读取

Evidence 查询时根据引用重新读取必要数据。

例如：

```text
Evidence ID
    |
    v
Capture ID + Packet Number
    |
    v
Packet Detail Service
    |
    v
TShark Detailed Parsing
    |
    v
Evidence Detail
```

这样可以避免在内存中长期保存大量完整报文 JSON。

---

# 11. 时间线与报告技术架构

## 11.1 Timeline Engine

时间线从多个来源收集事件：

- PacketObservation。
- TCP 状态变化。
- ProtocolExchange。
- Anomaly。
- FaultEvent。
- FaultFinding。

所有事件必须保留原始时间戳和来源引用。

时间线负责排序和组织，不负责推断事件之间的因果关系。

## 11.2 Report Builder

Report Builder 接收：

- CaptureAssessment。
- AnalysisScope。
- TrafficStatistics。
- AnomalySummary。
- Timeline。
- FaultEvents。
- FaultHypotheses。
- FaultFindings。
- EvidenceIndex。
- Recommendations。

生成统一的 TroubleshootingReport。

报告结构与诊断逻辑分离，便于未来增加 Markdown、JSON 等输出格式。

首期只要求稳定结构化 JSON 结果。

---

# 12. MCP 技术接口架构

## 12.1 MVP Tools

首期提供 12 个 MCP Tools。

| 序号 | Tool | 职责 |
|---|---|---|
| 1 | capture_get_info | 获取抓包基本信息 |
| 2 | packet_list | 查询报文列表 |
| 3 | packet_get_detail | 获取报文详情 |
| 4 | packet_search | 搜索报文 |
| 5 | traffic_get_statistics | 获取流量统计 |
| 6 | flow_analyze | 分析网络流 |
| 7 | session_analyze | 分析通信会话 |
| 8 | task_get_status | 获取任务状态 |
| 9 | task_cancel | 取消任务 |
| 10 | anomaly_detect | 执行异常检测 |
| 11 | troubleshooting_analyze | 执行系统排错分析 |
| 12 | evidence_get | 获取诊断证据 |

## 12.2 troubleshooting_analyze

作为核心排错入口。

输入：

```json
{
  "capture_id": "uuid",
  "scope": {
    "time_range": null,
    "display_filter": null,
    "protocols": []
  },
  "analysis_options": {
    "tcp_analysis": true,
    "dns_analysis": true,
    "tls_analysis": true,
    "http_analysis": true,
    "anomaly_detection": true,
    "root_cause_analysis": true
  }
}
```

输出：

```json
{
  "analysis_id": "uuid",
  "status": "completed",
  "capture_assessment": {},
  "traffic_summary": {},
  "anomalies": [],
  "fault_events": [],
  "hypotheses": [],
  "findings": [],
  "timeline": [],
  "evidence_refs": [],
  "recommendations": [],
  "limitations": []
}
```

以上是逻辑契约示意，正式 Schema 由 `pcap-contracts` 定义。

## 12.3 MCP 输出策略

对于大型 PCAP：

- 默认返回摘要。
- 明细通过独立工具获取。
- 证据通过 evidence_id 获取。
- Timeline 支持时间窗口。
- 报告不得一次性展开所有 Packet Detail。
- 超过输出限制时返回明确的截断信息和继续查询方式。

---

# 13. 任务执行与资源管理

## 13.1 Analysis Task

每次完整排错分析对应一个 AnalysisTask。

任务状态：

```text
CREATED
   |
   v
QUEUED
   |
   v
RUNNING
   |
   +----> COMPLETED
   |
   +----> PARTIAL
   |
   +----> FAILED
   |
   +----> CANCELLING
              |
              v
          CANCELLED
```

状态迁移必须遵循既有任务生命周期规范。

## 13.2 任务与进程分离

AnalysisTask 和 TShark Process 是不同对象。

一个分析任务可以：

- 启动多个顺序执行的 TShark 子进程。
- 对特定报文发起详细解析。
- 因取消请求终止当前子进程。
- 在解析阶段失败后返回明确错误。

不能将 TShark 进程状态直接等同于分析任务状态。

## 13.3 并发控制

MVP 建议采用：

- 全局分析任务并发上限。
- 单任务 TShark 进程上限。
- 单任务内存预算。
- 单次工具调用输出限制。
- 子进程执行超时。
- 分析任务总超时。
- 可取消任务令牌。

具体数值通过配置控制，不在领域模型中写死。

## 13.4 内存管理

采用有界流水线：

```text
TShark stdout
      |
      v
Bounded Channel
      |
      v
Packet Normalizer
      |
      v
Flow / Session Workers
      |
      v
Detection Workers
      |
      v
Result Aggregator
```

不能一次性将完整 PCAP 解析结果加载进内存。

应根据 Flow 完成状态和证据保留策略释放不再需要的中间状态。

对于仍需要跨报文关联的对象，必须保留其必要状态，不能因为流式处理而过早释放。

---

# 14. 数据存储技术策略

## 14.1 MVP 存储原则

MVP 不引入数据库。

采用：

| 数据 | 存储策略 |
|---|---|
| 原始 PCAP | 文件系统 |
| 分析任务状态 | 内存 |
| Packet Detail | 按需重新解析 |
| Flow 状态 | 内存 |
| Session 状态 | 内存 |
| Anomaly | 内存 |
| Evidence Index | 内存 |
| FaultFinding | 内存 |
| TroubleshootingReport | 内存或按需文件输出 |

## 14.2 设计限制

MVP 不提供进程重启后的完整分析恢复能力。

不提供多实例共享任务。

不提供跨主机任务调度。

如果未来需要长期分析结果保留，应通过 Repository Port 引入持久化实现，而不是将存储逻辑直接写入 Domain。

---

# 15. 技术依赖架构

## 15.1 技术栈

| 类别 | 技术 |
|---|---|
| 语言 | Rust Stable |
| 构建 | Cargo Workspace |
| 异步运行时 | Tokio |
| MCP SDK | rmcp |
| 序列化 | Serde |
| JSON | serde_json |
| 配置 | TOML |
| 参数解析 | clap |
| 错误处理 | thiserror |
| 日志 | tracing |
| 进程管理 | tokio::process |
| 文件访问 | tokio::fs |
| 取消机制 | tokio-util |
| 临时目录 | tempfile |
| 测试 | cargo test |
| 性能测试 | Criterion（必要时） |
| 协议解析 | Wireshark TShark |

实际依赖版本、Rust MSRV 和 rmcp API 应在工程初始化阶段核验，不在架构文档中锁定未经验证的版本号。

## 15.2 依赖方向

```mermaid
flowchart TD
    A[pcap-mcp-server]
    B[pcap-mcp]
    C[pcap-application]
    D[pcap-domain]
    E[pcap-ports]
    F[pcap-adapter-tshark]
    G[pcap-adapter-filesystem]
    H[pcap-infrastructure]
    I[pcap-contracts]

    A --> B
    A --> C
    A --> F
    A --> G
    A --> H

    B --> C
    B --> I

    C --> D
    C --> E
    C --> I

    F --> E
    G --> E
    H --> E
```

Domain 不依赖 Tokio、rmcp、Serde 等基础设施 Crate。

MCP Handler 不直接调用 TShark，也不直接操作文件系统。

---

# 16. 测试技术架构

## 16.1 测试层次

| 层次 | 测试目标 |
|---|---|
| Domain Unit Test | TCP、Flow、Session、异常和诊断规则 |
| Adapter Test | TShark 参数、输出解析和进程管理 |
| Application Test | 分析流程和任务生命周期 |
| MCP Contract Test | 工具输入输出契约 |
| Integration Test | PCAP 到诊断结果的完整链路 |
| Regression Test | 已知 PCAP 样本结果回归 |
| Performance Test | 大型 PCAP 的资源与吞吐表现 |

## 16.2 测试数据集

必须建立版本化 PCAP 测试样本。

至少包含：

1. 正常 TCP 握手。
2. TCP SYN 重传。
3. TCP Data Retransmission。
4. Duplicate ACK。
5. Out-of-order。
6. Zero Window。
7. TCP RST。
8. DNS NXDOMAIN。
9. DNS 请求超时。
10. TLS Alert。
11. HTTP 4xx。
12. HTTP 5xx。
13. HTTP 慢响应。
14. TCP 高时延。
15. 单向抓包。
16. 截断报文。
17. 会话中途开始的抓包。
18. 多 Flow 并发通信。

每个样本需要维护预期结果及其允许的差异。

## 16.3 诊断正确性

测试不能只验证异常规则是否触发。

还必须验证：

- 是否生成了正确的证据。
- 是否关联了正确的 Flow。
- 是否形成合理的故障假设。
- 是否正确保留反证。
- 是否在证据不足时返回 INDETERMINATE。
- 是否避免过度推断根因。

---

# 17. 非功能技术要求

## 17.1 性能

性能目标需要通过基准测试建立，不预设未经测量的吞吐数字。

重点观察：

- 每秒解析报文数。
- 每秒标准化报文数。
- Flow 重建吞吐量。
- 异常检测处理耗时。
- 单任务峰值内存。
- TShark 子进程资源占用。
- 大型 PCAP 完成时间。

## 17.2 可靠性

必须保证：

- TShark 异常退出能够被发现。
- 子进程不会遗留。
- 任务取消可以终止当前解析。
- 输出通道不会无限增长。
- 单阶段失败可以明确定位。
- 部分分析结果可以被标记为 PARTIAL。
- 失败结果不能伪装成正常结果。

## 17.3 安全性

必须实施：

- PCAP 路径访问约束。
- 禁止 Shell 命令拼接。
- 参数注入防护。
- 文件大小限制。
- 子进程超时。
- 输出大小限制。
- 敏感字段脱敏策略。
- 日志避免输出完整敏感载荷。

---

# 18. MVP 技术实施范围

## 18.1 必须实现

| 模块 | MVP 要求 |
|---|---|
| TShark Adapter | 支持字段解析和详细解析 |
| Packet Normalizer | 统一协议数据模型 |
| Flow Engine | TCP/UDP Flow 重建 |
| TCP Analyzer | TCP 状态及异常分析 |
| Session Engine | TransportSession |
| DNS Analyzer | DNS 请求响应关联 |
| TLS Analyzer | 可观察握手异常 |
| HTTP Analyzer | HTTP/1.x 请求响应分析 |
| Detection Engine | 规则驱动异常检测 |
| Diagnosis Engine | 规则驱动故障诊断 |
| Evidence Engine | 证据引用和评估 |
| Timeline Engine | 关键事件时间线 |
| Report Builder | 结构化排错报告 |
| MCP Layer | 12 个首期工具 |

## 18.2 后续扩展

| 功能 | 阶段 |
|---|---|
| HTTP/2 Stream 分析 | P1 |
| ICMP 深度分析 | P1 |
| QUIC / HTTP/3 | P2 |
| 多 PCAP 关联 | P2 |
| 持久化分析结果 | P2 |
| 网络拓扑推断 | 不属于当前 MVP |
| ML 根因分析 | 暂不纳入 |
| Web GUI | 不属于当前 MCP Server MVP |

---

# 19. 技术架构决策汇总

| 决策编号 | 技术决策 |
|---|---|
| TD-001 | 使用 TShark 作为协议解析引擎 |
| TD-002 | Rust 承担通信行为重建和诊断 |
| TD-003 | 采用分层分析流水线 |
| TD-004 | Flow 与 Session 分离 |
| TD-005 | TransportSession 与 ApplicationSession 分离 |
| TD-006 | ProtocolExchange 采用独立模型 |
| TD-007 | 异常检测与故障诊断分离 |
| TD-008 | 诊断采用多假设竞争机制 |
| TD-009 | Evidence 独立管理 |
| TD-010 | 诊断结果必须支持 INDETERMINATE |
| TD-011 | 采用有界流式处理 |
| TD-012 | MVP 不引入数据库 |
| TD-013 | MCP 仅负责能力接入 |
| TD-014 | 报告采用结构化 JSON |
| TD-015 | 保留原始 PCAP 报文引用 |

---

# 20. 架构完成标准

本技术架构达到以下条件后，可以进入详细技术设计和工程实施：

1. 所有排错需求均有明确技术组件承接。
2. 所有技术组件均有明确 Crate 归属。
3. TShark 输出与 Rust 领域模型之间存在清晰适配层。
4. Flow、Session、ProtocolExchange 职责明确。
5. 异常检测与故障诊断相互独立。
6. 诊断结果能够追溯原始报文。
7. MCP 工具能够完整承载首期排错场景。
8. 大型 PCAP 不需要一次性加载到内存。
9. 任务取消、超时和进程回收机制明确。
10. 每项 MVP 功能都有对应测试样本和验收标准。

**最终架构定位：以 TShark 提供协议事实，以 Rust 重建网络通信行为，以规则引擎识别异常，以证据驱动的诊断引擎定位故障，通过 MCP 向 AI Agent 提供可解释的系统排错能力。**