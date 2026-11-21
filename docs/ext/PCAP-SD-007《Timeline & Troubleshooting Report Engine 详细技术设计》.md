# PCAP-SD-007《Timeline & Troubleshooting Report Engine 详细技术设计》

## 1. 文档信息

| 项目 | 内容 |
|---|---|
| 文档编号 | PCAP-SD-007 |
| 文档名称 | Timeline & Troubleshooting Report Engine 详细技术设计 |
| 所属产品 | PCAP Troubleshooting MCP Server |
| 文档系列 | System Design |
| 版本 | 1.0 |
| 状态 | 正式设计基线 |
| 上游规范 | PCAP-SD-001 ～ PCAP-SD-006 |
| 下游规范 | PCAP-SD-008《Analysis Orchestration & Execution Engine 详细技术设计》 |

## 2. 设计目标

### 2.1 核心目标

构建诊断时间线与排错报告引擎，将 Packet、Flow、Session、ProtocolExchange、AnomalyFinding、FaultHypothesis、FaultFinding 等分析结果转换为结构化、可追溯、可复核的诊断报告。

系统应回答：

- 故障发生的时间顺序是什么？
- 故障发生在哪个通信阶段？
- 哪些关键事件构成故障过程？
- 关键异常之间有什么关联？
- 哪些证据支持当前诊断结论？
- 哪些证据反驳或限制当前结论？
- 故障的影响范围是什么？
- 当前诊断有哪些局限？
- 用户应如何进一步验证？

### 2.2 非目标

本引擎不负责：

- GUI 报告编辑器。
- 在线协作编辑。
- 报告审批工作流。
- 报告云端存储。
- 多 PCAP 跨文件报告合并。
- 自动执行网络验证。
- 自动修复网络问题。
- 引入独立数据库。
- 将原始报文全文复制到报告中。
- 将未经证实的 AI 推断包装成确定性结论。

## 3. 总体架构

### 3.1 架构定位

Timeline & Troubleshooting Report Engine（简称 TRE）是系统排错结果的整合与输出层。

它位于 Troubleshooting Intelligence Engine 之后，负责：

1. 统一时间线事件。
2. 整理故障诊断结果。
3. 构建报告章节。
4. 组织证据引用。
5. 生成结构化报告。
6. 输出面向 Agent 的可读内容。
7. 保证报告能够追溯至原始 PCAP。

```mermaid
flowchart TD
    A[Packet Observations] --> B[Behavior Events]
    C[Protocol Exchanges] --> B
    D[Anomaly Findings] --> E[Timeline Builder]
    B --> E
    F[Fault Hypotheses] --> G[Diagnostic Result]
    H[Fault Findings] --> G
    E --> I[Timeline Model]
    G --> J[Report Context]
    I --> J
    J --> K[Report Composer]
    K --> L[Structured Report]
    L --> M[Markdown Renderer]
    L --> N[JSON Output]
    L --> O[MCP Response]
```

### 3.2 组件划分

| 组件 | 职责 |
|---|---|
| Timeline Event Collector | 收集分析事件 |
| Timeline Normalizer | 标准化时间线事件 |
| Timeline Correlator | 关联事件 |
| Timeline Builder | 构建诊断时间线 |
| Report Context Builder | 构建报告上下文 |
| Report Section Builder | 生成报告章节 |
| Evidence Presenter | 组织证据呈现 |
| Report Composer | 组装报告 |
| Report Validator | 验证报告完整性 |
| Markdown Renderer | 渲染 Markdown |
| JSON Renderer | 生成 JSON |
| Report Result Assembler | 组装输出结果 |

## 4. Timeline 领域模型

### 4.1 Timeline

Timeline 是一次分析或诊断任务中的时间相关事件集合。

核心属性：

| 属性 | 类型 | 说明 |
|---|---|---|
| timeline_id | UUID | 时间线标识 |
| analysis_id | UUID | 分析任务标识 |
| capture_id | UUID | PCAP 标识 |
| scope | TimelineScope | 时间线范围 |
| events | List | 时间线事件 |
| start_time | Timestamp | 开始时间 |
| end_time | Timestamp | 结束时间 |
| quality | TimelineQuality | 时间线质量 |

### 4.2 TimelineEvent

TimelineEvent 表示通信过程中发生的事实、观察或分析事件。

| 属性 | 类型 | 说明 |
|---|---|---|
| event_id | UUID | 事件标识 |
| timestamp | Timestamp | 事件时间 |
| event_type | Enum | 事件类型 |
| event_source | Enum | 事件来源 |
| entity_reference | EntityReference | 关联对象 |
| description | String | 事件说明 |
| evidence_references | List | 证据引用 |
| severity | Enum | 事件严重程度 |
| confidence | Enum | 事件可信程度 |
| sequence | Integer | 排序序号 |

### 4.3 EventType

#### 通信事件

| 类型 | 说明 |
|---|---|
| CONNECTION_ATTEMPT | 连接尝试 |
| CONNECTION_ESTABLISHED | 连接建立 |
| CONNECTION_TERMINATED | 连接结束 |
| CONNECTION_RESET | 连接重置 |
| DATA_TRANSFER_STARTED | 数据传输开始 |
| DATA_TRANSFER_COMPLETED | 数据传输完成 |
| DATA_TRANSFER_INTERRUPTED | 数据传输中断 |

#### 协议事件

| 类型 | 说明 |
|---|---|
| DNS_QUERY | DNS 查询 |
| DNS_RESPONSE | DNS 响应 |
| TLS_HANDSHAKE_STARTED | TLS 握手开始 |
| TLS_HANDSHAKE_COMPLETED | TLS 握手完成 |
| TLS_HANDSHAKE_FAILED | TLS 握手失败 |
| HTTP_REQUEST | HTTP 请求 |
| HTTP_RESPONSE | HTTP 响应 |
| HTTP_ERROR_RESPONSE | HTTP 错误响应 |

#### 网络异常事件

| 类型 | 说明 |
|---|---|
| TCP_RETRANSMISSION | TCP 重传 |
| TCP_DUPLICATE_ACK | Duplicate ACK |
| TCP_OUT_OF_ORDER | Out-of-order |
| TCP_ZERO_WINDOW | Zero Window |
| TCP_WINDOW_UPDATE | Window Update |
| TCP_RST | RST |
| DNS_TIMEOUT | DNS 超时 |
| PROTOCOL_TIMEOUT | 协议交互超时 |

#### 分析事件

| 类型 | 说明 |
|---|---|
| ANOMALY_DETECTED | 异常发现 |
| ANOMALY_CORRELATED | 异常关联 |
| HYPOTHESIS_GENERATED | 假设生成 |
| HYPOTHESIS_EVALUATED | 假设评价 |
| FAULT_FINDING_CREATED | 故障结论生成 |
| DIAGNOSTIC_COMPLETED | 诊断完成 |

### 4.4 EventSource

时间线必须区分事件来源：

| 来源 | 说明 |
|---|---|
| PACKET | 直接来自原始报文 |
| PROTOCOL_RECONSTRUCTION | 来自协议行为重建 |
| ANOMALY_DETECTION | 来自异常检测 |
| DIAGNOSTIC | 来自诊断分析 |
| DERIVED | 派生统计或计算结果 |

不允许将推断事件伪装为原始 Packet Event。

### 4.5 TimelineScope

时间线范围：

- CAPTURE
- FLOW
- TRANSPORT_SESSION
- APPLICATION_SESSION
- PROTOCOL_EXCHANGE
- DIAGNOSTIC

不同范围的事件必须明确关联实体，避免将不同会话的事件混杂在一起。

## 5. 时间线构建

### 5.1 构建流程

```mermaid
flowchart TD
    A[Event Sources] --> B[Event Collection]
    B --> C[Normalization]
    C --> D[Timestamp Validation]
    D --> E[Entity Association]
    E --> F[Event Correlation]
    F --> G[Deduplication]
    G --> H[Chronological Ordering]
    H --> I[Timeline Quality Evaluation]
    I --> J[Timeline Result]
```

### 5.2 时间排序

默认使用报文捕获时间排序。

排序键：

1. Timestamp。
2. Packet Number（当事件有原始报文引用时）。
3. Event Source Priority。
4. Event ID。

当多个事件时间相同，不应假定它们之间存在真实的先后因果关系。

### 5.3 时间精度

时间线必须保留实际时间精度：

- 秒。
- 毫秒。
- 微秒。
- 纳秒（仅当输入实际支持）。

不能通过格式化输出人为提升时间精度。

### 5.4 时间不确定性

当捕获设备存在时间戳偏差、不同接口时间不一致或时间同步问题时：

- 记录时间质量。
- 标记时间不确定性。
- 不依赖错误的绝对时间推断因果关系。
- 尽可能使用同一通信流中的相对时间分析。

### 5.5 Event Correlation

事件关联依据：

- 同一 Flow。
- 同一 TransportSession。
- 同一 ApplicationSession。
- 同一 ProtocolExchange。
- 相同关联标识。
- 时间邻近性。
- 事件类型关系。

时间邻近性不能作为唯一关联条件。

例如，两个不同 TCP Session 在相近时间出现 Retransmission，并不意味着它们属于同一个故障事件。

## 6. TimelineQuality

### 6.1 质量等级

| 等级 | 说明 |
|---|---|
| HIGH | 时间和关联信息完整，事件顺序较可靠 |
| MEDIUM | 存在局部时间或关联限制 |
| LOW | 事件缺失较多或时间精度不足 |
| UNRELIABLE | 时间线无法可靠建立 |

### 6.2 质量评价因素

- 捕获起止时间完整度。
- 报文时间戳精度。
- 报文丢失或截断情况。
- 会话关联完整度。
- 请求响应关联完整度。
- 单向捕获情况。
- 解析质量。
- 事件来源可信度。

TimelineQuality 不得与 Diagnostic Confidence 混用。

## 7. Troubleshooting Report 领域模型

### 7.1 TroubleshootingReport

```text
TroubleshootingReport
├── report_id
├── report_version
├── analysis_id
├── capture_reference
├── report_metadata
├── executive_summary
├── analysis_scope
├── capture_quality
├── overall_status
├── key_observations
├── timeline
├── anomaly_summary
├── fault_findings
├── hypothesis_summary
├── evidence_summary
├── diagnostic_limitations
├── recommendations
└── generated_at
```

### 7.2 ReportMetadata

| 属性 | 说明 |
|---|---|
| report_id | 报告标识 |
| title | 报告标题 |
| generated_at | 生成时间 |
| engine_version | 引擎版本 |
| ruleset_version | 规则版本 |
| diagnostic_policy_version | 诊断策略版本 |
| capture_fingerprint | 输入捕获文件指纹 |
| report_format_version | 报告格式版本 |

### 7.3 ExecutiveSummary

摘要包含：

- 故障现象。
- 主要影响对象。
- 当前诊断结论。
- 结论可信程度。
- 主要证据。
- 关键限制。

摘要不能仅生成“网络存在异常”等缺乏实用信息的描述。

### 7.4 KeyObservation

KeyObservation 用于展示对系统排错具有直接意义的观察结果。

| 属性 | 说明 |
|---|---|
| observation_id | 标识 |
| title | 标题 |
| description | 观察描述 |
| category | 分类 |
| severity | 严重程度 |
| entity_reference | 关联对象 |
| evidence_references | 证据引用 |
| occurrence_count | 发生次数 |
| first_seen | 首次发生时间 |
| last_seen | 最后发生时间 |

### 7.5 EvidenceSummary

证据摘要：

| 属性 | 说明 |
|---|---|
| evidence_id | 证据标识 |
| evidence_type | 证据类型 |
| summary | 证据摘要 |
| packet_references | 原始报文引用 |
| entity_references | 关联实体 |
| supporting_hypotheses | 支持的假设 |
| counter_hypotheses | 反驳的假设 |

证据呈现不能替代原始报文详情。

## 8. 报告章节设计

### 8.1 标准章节结构

```text
Troubleshooting Report
│
├── 1. Executive Summary
├── 2. Capture Information
├── 3. Analysis Scope
├── 4. Overall Assessment
├── 5. Key Observations
├── 6. Communication Timeline
├├── 7. Anomaly Analysis
├── 8. Fault Diagnosis
├── 9. Evidence
├── 10. Diagnostic Limitations
├── 11. Recommendations
└── 12. Appendix
```

### 8.2 Executive Summary

展示：

- 一句话诊断摘要。
- 当前状态。
- 主要影响对象。
- 关键异常数量。
- 主要故障域。
- 可信程度。

### 8.3 Capture Information

包括：

- 文件名称。
- 文件格式。
- 文件大小。
- 报文数量。
- 捕获时间范围。
- 捕获接口信息（可用时）。
- 解析引擎版本。
- 文件指纹（可用时）。

不得将敏感报文内容直接复制到报告元数据。

### 8.4 Analysis Scope

明确：

- 分析对象。
- 过滤条件。
- 时间范围。
- 协议范围。
- 规则执行范围。
- 未执行的分析能力。
- 诊断边界。

### 8.5 Overall Assessment

整体评估分类：

| 状态 | 含义 |
|---|---|
| FAULT_IDENTIFIED | 已形成故障定位结论 |
| ANOMALIES_IDENTIFIED | 发现异常，但未形成根因定位 |
| NO_ANOMALY_OBSERVED | 当前分析范围未发现异常 |
| INDETERMINATE | 证据不足 |
| PARTIAL_ANALYSIS | 分析仅部分完成 |
| ANALYSIS_FAILED | 分析失败 |

### 8.6 Key Observations

按重要性组织：

- 连接建立异常。
- DNS 解析异常。
- TCP 传输异常。
- TLS 协商异常。
- HTTP 应用异常。
- 性能异常。
- 捕获质量问题。

### 8.7 Communication Timeline

时间线以关键事件为主，避免逐包展示。

每个事件包括：

- 时间。
- 事件名称。
- 关联实体。
- 事件描述。
- 事件来源。
- 证据编号。
- 重要性。

原始报文明细通过 Packet Reference 查询，而不是直接全部写入报告。

### 8.8 Anomaly Analysis

包括：

- 异常类型。
- 严重程度。
- 发生次数。
- 影响对象。
- 时间范围。
- 相关异常。
- 证据引用。

异常与故障结论必须分开。

### 8.9 Fault Diagnosis

每项诊断结论：

```text
FaultFinding
├── Finding ID
├── Fault Domain
├── Title
├── Description
├── Confidence
├── Primary Hypothesis
├── Supporting Evidence
├── Counter Evidence
├── Competing Hypotheses
└── Limitations
```

### 8.10 Recommendations

建议类型：

- FURTHER_INVESTIGATION
- VERIFY_ENDPOINT
- VERIFY_NETWORK_PATH
- VERIFY_DNS
- VERIFY_TLS_CONFIGURATION
- VERIFY_APPLICATION
- IMPROVE_CAPTURE

推荐必须与证据及诊断结果关联。

不能提供脱离诊断事实的泛化建议。

## 9. 报告生成流程

### 9.1 Report Pipeline

```mermaid
flowchart TD
    A[Analysis Result] --> B[Report Context Builder]
    B --> C[Timeline Builder]
    B --> D[Observation Aggregator]
    B --> E[Anomaly Aggregator]
    B --> F[Diagnostic Aggregator]
    C --> G[Report Section Builder]
    D --> G
    E --> G
    F --> G
    G --> H[Report Composer]
    H --> I[Report Validator]
    I --> J{Valid?}
    J -->|Yes| K[Structured Report]
    J -->|No| L[Report Error / Partial Result]
    K --> M[Markdown Renderer]
    K --> N[JSON Renderer]
```

### 9.2 报告生成步骤

1. 读取 AnalysisResult。
2. 读取 DiagnosticResult。
3. 构建 ReportContext。
4. 生成 Timeline。
5. 汇总关键观察。
6. 汇总异常。
7. 汇总 FaultFinding。
8. 整理 Evidence。
9. 生成 DiagnosticLimitations。
10. 生成 Recommendations。
11. 组装 TroubleshootingReport。
12. 验证报告完整性。
13. 输出结构化结果。

### 9.3 ReportContext

ReportContext 是报告生成的中间模型，不是领域事实来源。

```text
ReportContext
├── CaptureSummary
├── AnalysisSummary
├── Timeline
├── KeyObservations
├── AnomalySummary
├── DiagnosticSummary
├── EvidenceIndex
├── Limitations
└── Recommendations
```

ReportContext 应尽量复用既有 AnalysisResult 和 DiagnosticResult，不重复进行协议解析或诊断。

## 10. Report Validation

### 10.1 验证规则

报告生成完成后必须验证：

1. Report ID 存在。
2. Capture Reference 有效。
3. Analysis Scope 明确。
4. Overall Status 合法。
5. Finding 引用有效。
6. Evidence Reference 有效。
7. Timeline 时间范围合法。
8. Timeline 事件来源明确。
9. Recommendations 有来源依据。
10. DiagnosticLimitations 完整。
11. 证据引用可追溯。
12. 报告格式版本明确。

### 10.2 ValidationResult

```text
ReportValidationResult
├── valid
├── validation_errors[]
├── validation_warnings[]
└── validated_at
```

Validation Error 阻止完整报告输出。

Validation Warning 不一定阻止输出，但必须在报告中反映相关限制。

## 11. Markdown 输出规范

### 11.1 输出原则

Markdown 是面向 Agent 和用户的默认可读报告格式。

要求：

- 标题层级稳定。
- 表格适度使用。
- 不输出无意义的大量报文。
- Evidence ID 稳定。
- Packet Number 可定位。
- 重要结论放在前面。
- 限制和不确定性明确。
- 不重复大段相同内容。
- 报告必须便于引用、复制和继续分析。

### 11.2 Markdown 模板

```markdown
# Network Troubleshooting Report

## 1. Executive Summary

- Status:
- Primary Finding:
- Confidence:
- Affected Entity:

## 2. Capture Information

- Capture:
- File Format:
- Packet Count:
- Time Range:
- Capture Quality:

## 3. Analysis Scope

- Scope:
- Protocols:
- Filters:
- Limitations:

## 4. Overall Assessment

...

## 5. Key Observations

### OBS-001

- Description:
- Severity:
- Evidence:

## 6. Communication Timeline

| Time | Event | Entity | Evidence |
|---|---|---|---|

## 7. Anomaly Analysis

| ID | Type | Severity | Count | Evidence |
|---|---|---|---|---|

## 8. Fault Diagnosis

### FINDING-001

- Fault Domain:
- Description:
- Confidence:
- Supporting Evidence:
- Counter Evidence:
- Competing Hypotheses:

## 9. Evidence

### EVD-001

- Type:
- Description:
- Packet References:

## 10. Diagnostic Limitations

...

## 11. Recommendations

...

## 12. Appendix

...
```

## 12. JSON 报告规范

### 12.1 JSON 输出

JSON 用于 Agent 消费、报告转换和后续扩展。

结构：

```json
{
  "report_id": "uuid",
  "report_version": "1.0",
  "analysis_id": "uuid",
  "overall_status": "INDETERMINATE",
  "executive_summary": {},
  "capture_information": {},
  "analysis_scope": {},
  "key_observations": [],
  "timeline": {
    "quality": "MEDIUM",
    "events": []
  },
  "anomaly_summary": [],
  "fault_findings": [],
  "hypotheses": [],
  "evidence_summary": [],
  "diagnostic_limitations": [],
  "recommendations": [],
  "generated_at": "timestamp"
}
```

### 12.2 JSON 约束

- 字段名称稳定。
- Enum 使用稳定标识。
- 时间使用标准时间格式。
- Unknown 与 Null 语义明确。
- 不使用字符串形式嵌入 JSON。
- Evidence Reference 必须可追溯。
- 结构化内容与 Markdown 内容分离。

## 13. 报告与证据关联

### 13.1 Evidence Reference

报告中的 Evidence Reference 必须提供：

- Evidence ID。
- Evidence Type。
- Entity Reference。
- Packet Reference。
- 关联 Finding。
- 关联 Hypothesis。
- Evidence Summary。

### 13.2 Packet Reference

```text
PacketReference
├── capture_id
├── packet_number
├── timestamp
├── frame_offset (optional)
└── protocol_summary
```

Packet Number 是捕获文件中的报文索引，必须与对应 Capture 绑定。

不同 Capture 的 Packet Number 不可混用。

### 13.3 证据查询

报告只展示必要摘要。

用户需要进一步查看证据时：

1. 获取 Evidence ID。
2. 查询 Evidence。
3. 获取 Packet Reference。
4. 调用 packet_get_detail。
5. 查看原始解析字段。

报告本身不承担完整协议解析功能。

## 14. Crate 职责

沿用既定九个 Crate，不新增 Crate。

| Crate | 职责 |
|---|---|
| pcap-mcp-server | 运行入口与依赖装配 |
| pcap-mcp | MCP 输出、工具契约 |
| pcap-application | 报告用例编排 |
| pcap-domain | Timeline、Report、Evidence 领域模型 |
| pcap-ports | 时间线查询、报告数据查询抽象 |
| pcap-adapter-tshark | 解析适配 |
| pcap-adapter-filesystem | 文件访问 |
| pcap-infrastructure | 报告生成、模板与资源控制 |
| pcap-contracts | 报告 DTO |

### 14.1 Domain

负责：

- Timeline。
- TimelineEvent。
- TimelineScope。
- TimelineQuality。
- TroubleshootingReport。
- ReportMetadata。
- ExecutiveSummary。
- KeyObservation。
- EvidenceSummary。
- ReportValidationResult。

### 14.2 Application

负责：

- 报告生成用例。
- Timeline 构建编排。
- Report Context 构建。
- Report Composer 调用。
- Report Validation。
- Report Result 组装。

### 14.3 Infrastructure

负责：

- Markdown Renderer。
- JSON Renderer。
- 报告模板。
- 时间线索引与排序实现。
- 资源限制。
- 输出转换。

Renderer 不应包含故障诊断业务逻辑。

## 15. MCP 交互边界

### 15.1 既有工具复用

MVP 不增加新的 MCP Tool。

通过现有工具返回内容：

- `troubleshooting_analyze`：包含诊断结果、关键时间线和报告摘要。
- `evidence_get`：查询证据详情。
- `packet_get_detail`：查看原始报文详情。
- `task_get_status`：查询报告任务状态。

### 15.2 报告生成

报告作为 AnalysisResult 的输出部分，不在 MCP Handler 中组装。

Application Service 应支持：

- 结构化报告对象。
- Markdown 内容。
- JSON 数据。
- 部分分析报告。

MCP 层根据协议响应大小限制选择合理的输出形式，不允许未经限制地返回数万条 TimelineEvent。

## 16. 性能与资源约束

### 16.1 时间线

- 时间线构建采用流式或增量方式。
- 大量重复事件必须聚合。
- 事件排序不得重复加载全部原始报文。
- TimelineEvent 必须具有数量上限。
- 超出限制时应说明截断和聚合策略。

### 16.2 报告

- 报告只保存摘要和引用。
- 原始报文详情通过查询获得。
- Markdown 渲染不能导致无限内存增长。
- JSON 输出必须设置大小限制。
- 超大 Timeline 采用聚合或分页。
- 报告生成必须支持取消与超时。

### 16.3 默认资源参数

```toml
[report]
max_timeline_events = 10000
max_observations = 500
max_anomalies = 500
max_findings = 100
max_evidence_references = 1000
max_markdown_bytes = 2097152
max_json_bytes = 4194304
```

以上为初始设计值，后续通过性能测试调整。

## 17. 错误处理

| 错误 | 处理 |
|---|---|
| REPORT_CONTEXT_FAILED | 上下文构建失败 |
| TIMELINE_BUILD_FAILED | 时间线构建失败 |
| TIMELINE_INCOMPLETE | 时间线部分构建 |
| REPORT_COMPOSITION_FAILED | 报告组装失败 |
| REPORT_VALIDATION_FAILED | 报告校验失败 |
| MARKDOWN_RENDER_FAILED | Markdown 渲染失败 |
| JSON_RENDER_FAILED | JSON 渲染失败 |
| OUTPUT_LIMIT_EXCEEDED | 输出超过限制 |
| REPORT_CANCELLED | 报告任务取消 |
| REPORT_TIMEOUT | 报告任务超时 |

报告生成失败不应反向破坏已完成的协议解析与异常检测结果。

## 18. 测试设计

### 18.1 单元测试

| 编号 | 测试内容 |
|---|---|
| TRE-UT-001 | TimelineEvent 创建 |
| TRE-UT-002 | EventSource 分类 |
| TRE-UT-003 | 时间精度处理 |
| TRE-UT-004 | 时间排序 |
| TRE-UT-005 | 时间相同事件排序 |
| TRE-UT-006 | 事件关联 |
| TRE-UT-007 | 事件去重 |
| TRE-UT-008 | TimelineQuality 计算 |
| TRE-UT-009 | ReportContext 构建 |
| TRE-UT-010 | Report Composer |
| TRE-UT-011 | Report Validation |
| TRE-UT-012 | Markdown Renderer |
| TRE-UT-013 | JSON Renderer |
| TRE-UT-014 | Evidence Reference 关联 |
| TRE-UT-015 | Timeline 输出限制 |

### 18.2 场景测试

| 编号 | 场景 | 预期 |
|---|---|---|
| TRE-SC-001 | TCP 连接失败 | 时间线体现连接尝试与异常 |
| TRE-SC-002 | DNS 查询异常 | 展示 DNS 事务与异常 |
| TRE-SC-003 | TLS 握手失败 | 展示 TLS 过程和证据 |
| TRE-SC-004 | HTTP 请求超时 | 展示请求与响应观察情况 |
| TRE-SC-005 | 多异常关联 | 保留关联关系，不重复输出 |
| TRE-SC-006 | 多个 FaultFinding | 报告能够展示多个诊断结果 |
| TRE-SC-007 | INDETERMINATE | 报告明确证据不足原因 |
| TRE-SC-008 | 单向抓包 | 反映捕获质量限制 |
| TRE-SC-009 | 大型 PCAP | 时间线聚合并限制输出 |
| TRE-SC-010 | 报文截断 | 报告明确捕获限制 |
| TRE-SC-011 | JSON 输出 | 输出符合稳定结构 |
| TRE-SC-012 | Markdown 输出 | 输出具有完整章节和证据引用 |

### 18.3 验收标准

1. 能够构建统一 Timeline。
2. Timeline Event 来源可区分。
3. 时间戳精度不被人为提升。
4. 同一时间事件不被强制建立错误因果关系。
5. 能够识别关键通信事件。
6. 能够聚合重复异常。
7. 能够生成标准 Troubleshooting Report。
8. Markdown 和 JSON 报告具有一致语义。
9. Report 与 Evidence 可追溯。
10. 报告明确捕获质量和诊断限制。
11. 支持 INDETERMINATE 报告。
12. 支持报告大小限制。
13. 不增加独立 MCP Tool。
14. 不增加独立 Rust Crate。
15. 报告生成失败不影响其他分析阶段结果。

## 19. 技术决策记录

| 决策编号 | 决策名称 | 决策内容 |
|---|---|---|
| PCAP-SD-TD-076 | 时间线独立模型 | Timeline 独立于 Report |
| PCAP-SD-TD-077 | 事件来源区分 | EventSource 明确区分事实与推断 |
| PCAP-SD-TD-078 | 事件关联约束 | 不仅依靠时间邻近关联事件 |
| PCAP-SD-TD-079 | 时间精度保留 | 不人为提高时间戳精度 |
| PCAP-SD-TD-080 | 时间质量独立 | TimelineQuality 与诊断置信度分离 |
| PCAP-SD-TD-081 | 结构化报告 | TroubleshootingReport 为核心报告模型 |
| PCAP-SD-TD-082 | 摘要与原始数据分离 | 报告引用原始报文而不复制完整报文 |
| PCAP-SD-TD-083 | 多格式输出 | 支持 Markdown 和 JSON |
| PCAP-SD-TD-084 | 报告生成独立 | 报告生成不重复执行协议分析 |
| PCAP-SD-TD-085 | 报告校验 | 输出前执行 Report Validation |
| PCAP-SD-TD-086 | 报告限制 | 时间线、证据、报告输出均具有资源上限 |
| PCAP-SD-TD-087 | 证据引用稳定 | Report Evidence ID 与 Packet Reference 可追溯 |
| PCAP-SD-TD-088 | MCP 工具收敛 | MVP 不增加独立报告工具 |
| PCAP-SD-TD-089 | Crate 收敛 | 继续使用原有九个 Crate |

## 20. 本规范完成定义

PCAP-SD-007 完成后，系统具备诊断时间线与排错报告的完整设计基础。

最终数据链：

```text
PCAP
  │
  ▼
PacketObservation
  │
  ▼
Flow / Session
  │
  ▼
Protocol Exchange
  │
  ▼
Anomaly Findings
  │
  ▼
Fault Hypotheses
  │
  ▼
Evidence Evaluation
  │
  ▼
Fault Findings
  │
  ▼
Timeline
  │
  ▼
Troubleshooting Report
  │
  ├── Structured JSON
  ├── Markdown
  └── MCP Response
```

本规范继续保持产品范围收敛：

- 不新增 Rust Crate。
- 不新增 MVP MCP Tool。
- 不增加数据库。
- 不引入 GUI。
- 不引入主动探测。
- 不引入自动修复。
- 不扩展为实时网络监控平台。
- 不扩展为跨 PCAP 分布式分析系统。

后续设计必须基于现有架构和数据模型推进，不再重复设计报告体系、诊断体系或异常检测体系。

---

**下一规范：PCAP-SD-008《Analysis Orchestration & Execution Engine 详细技术设计》**

重点设计统一分析任务编排、分析阶段依赖、执行计划、任务状态、并发控制、取消与超时、阶段失败处理、部分结果保留及整体执行生命周期，确保 PCAP 分析从多个独立引擎整合为可控、可恢复、可追踪的完整排错任务。
