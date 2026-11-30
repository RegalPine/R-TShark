# PCAP-REQ-007《系统排错报告与诊断证据呈现规范》

- **规范编号**：PCAP-REQ-007
- **规范名称**：系统排错报告与诊断证据呈现规范
- **所属系列**：PCAP-REQ 网络排错需求与能力规范
- **版本**：1.0
- **状态**：设计基线
- **适用产品**：Rust TShark PCAP Troubleshooting MCP Server

---

## 1. 规范目标

### 1.1 建设目标

定义统一的系统排错报告模型，使 MCP Server 能够将 PCAP 分析结果转换为结构化诊断报告。

报告必须能够回答：

1. 本次分析检查了什么？
2. 捕获数据是否完整？
3. 观察到了哪些异常？
4. 异常发生在什么时间？
5. 影响哪些网络连接或协议交互？
6. 哪些故障假设获得证据支持？
7. 哪些假设被反证削弱？
8. 当前最可能的故障位置是什么？
9. 诊断结论的置信度是多少？
10. 还需要补充什么证据？

### 1.2 设计原则

| 原则 | 说明 |
|---|---|
| Evidence Traceability | 结论必须能够追溯到原始证据 |
| Structured Output | 报告必须具有稳定的数据结构 |
| Reproducibility | 相同输入和规则版本应具有可复核性 |
| Uncertainty Disclosure | 明确呈现诊断不确定性 |
| Capture Quality Awareness | 显示抓包质量和观察范围限制 |
| Human Readability | 报告应适合工程师阅读 |
| Machine Readability | 报告应适合 Agent 后续处理 |
| No Unsupported Claims | 不允许生成无证据支撑的结论 |

---

## 2. 排错报告分类

### 2.1 报告类型

| 类型 | 编码 | 说明 |
|---|---|---|
| 完整排错报告 | FULL_TROUBLESHOOTING | 完整分析结果 |
| TCP 排错报告 | TCP_TROUBLESHOOTING | TCP 连接及传输问题 |
| DNS 排错报告 | DNS_TROUBLESHOOTING | DNS 解析问题 |
| TLS 排错报告 | TLS_TROUBLESHOOTING | TLS 握手及协商问题 |
| HTTP 排错报告 | HTTP_TROUBLESHOOTING | HTTP 请求响应问题 |
| 性能排错报告 | PERFORMANCE_TROUBLESHOOTING | 时延、吞吐量、重传等问题 |

MVP 必须支持完整排错报告。

专用报告类型通过完整报告的过滤视图实现，不要求分别建设独立报告引擎。

### 2.2 报告范围

报告可以针对：

- 单个 PCAP 文件。
- 单个 Flow。
- 单个 TransportSession。
- 单个 ApplicationSession。
- 单个 FaultEvent。
- 指定时间窗口。
- 指定协议类型。

跨多个 PCAP 文件的自动关联不属于 MVP。

---

## 3. 报告总体结构

### 3.1 TroubleshootingReport

报告由以下部分构成：

```mermaid
flowchart TD
    A[TroubleshootingReport]
    A --> B[Report Metadata]
    A --> C[Capture Assessment]
    A --> D[Analysis Scope]
    A --> E[Executive Summary]
    A --> F[Traffic Overview]
    A --> G[Anomaly Summary]
    A --> H[Timeline]
    A --> I[Fault Findings]
    A --> J[Evidence Index]
    A --> K[Recommendations]
    A --> L[Limitations]
```

### 3.2 报告元数据

| 属性 | 类型 | 说明 |
|---|---|---|
| report_id | UUID | 报告标识 |
| report_type | ReportType | 报告类型 |
| title | String | 报告标题 |
| generated_at | Timestamp | 生成时间 |
| capture_id | UUID | 原始抓包标识 |
| analysis_id | UUID | 分析任务标识 |
| report_version | String | 报告结构版本 |
| engine_version | String | 分析引擎版本 |
| ruleset_version | String | 规则集版本 |
| status | ReportStatus | 报告状态 |

报告结构版本与分析引擎版本必须分开管理。

---

## 4. 抓包质量评估

### 4.1 CaptureAssessment

报告必须在诊断结论之前呈现抓包质量。

| 属性 | 类型 | 说明 |
|---|---|---|
| capture_duration | Duration | 抓包时长 |
| capture_start | Timestamp | 开始时间 |
| capture_end | Timestamp | 结束时间 |
| packet_count | Integer | 报文数量 |
| captured_length | Integer | 捕获数据长度 |
| original_length | Integer | 原始报文长度统计（可用时） |
| truncated_packet_count | Integer | 截断报文数量 |
| malformed_packet_count | Integer | 格式异常报文数量 |
| direction_coverage | Coverage | 流量方向覆盖情况 |
| protocol_coverage | Collection | 协议覆盖情况 |
| capture_limitations | Collection | 抓包限制 |

### 4.2 抓包质量等级

| 等级 | 名称 | 说明 |
|---|---|---|
| A | COMPLETE | 关键数据覆盖充分 |
| B | GOOD | 存在少量非关键缺失 |
| C | LIMITED | 关键数据存在缺失 |
| D | POOR | 数据质量严重影响诊断 |
| U | UNKNOWN | 无法评估 |

质量等级不能简单由报文数量决定。

应考虑：

- 是否包含双向流量。
- 是否包含完整连接建立过程。
- 是否覆盖故障发生时间。
- 是否存在截断。
- 是否存在采集过滤。
- 是否存在接口丢包统计信息。
- 是否能够观察到关键协议字段。

未知指标必须表示为 UNKNOWN，不得自动按零处理。

### 4.3 抓包质量与诊断置信度

抓包质量等级不能直接替代诊断置信度。

例如：

- 抓包质量为 B，但某个具体 DNS 响应完整可见，该 DNS 事实可以具有高置信度。
- 抓包质量为 A，但只观察到客户端侧数据，不能据此确定服务端未发送响应。

报告必须分别呈现抓包质量和每项诊断的置信度。

---

## 5. 分析范围

### 5.1 AnalysisScope

必须说明：

- 输入文件。
- 文件格式。
- 捕获时间范围。
- 分析时间范围。
- Display Filter。
- 涉及协议。
- 涉及地址和端口。
- Flow 数量。
- Session 数量。
- 是否启用异常检测。
- 是否启用根因分析。
- 未执行的分析项目。

### 5.2 分析范围限制

报告必须明确区分：

1. 文件中存在的数据。
2. 实际进入分析的数据。
3. 被过滤的数据。
4. 因解析失败而未能处理的数据。
5. 因分析范围限制而未检查的数据。

不得将未分析的数据描述为不存在异常。

---

## 6. 摘要与流量概览

### 6.1 ExecutiveSummary

摘要必须包括：

| 字段 | 说明 |
|---|---|
| overall_status | 整体排错状态 |
| key_findings | 关键诊断结论 |
| major_anomalies | 主要异常 |
| affected_flows | 受影响连接数量 |
| affected_sessions | 受影响会话数量 |
| highest_severity | 最高异常严重程度 |
| diagnostic_confidence | 主要结论置信度 |
| primary_limitation | 最重要的证据限制 |

整体状态定义：

- NORMAL：未发现达到当前规则阈值的异常。
- ANOMALIES_FOUND：发现异常，但未形成明确故障结论。
- FAULT_IDENTIFIED：形成有证据支持的故障定位结果。
- INDETERMINATE：当前证据不足以判断。
- PARTIAL：部分分析成功，部分分析未完成。
- FAILED：分析任务失败。

NORMAL 不代表网络系统绝对正常，只表示当前分析范围内未发现符合检测条件的异常。

### 6.2 TrafficOverview

包含：

- 总报文数。
- 总字节数。
- TCP/UDP 流量分布。
- IPv4/IPv6 分布。
- Top Talkers。
- Top Conversations。
- 协议分布。
- 时间窗口流量变化。
- TCP 重传及其他关键指标。

统计指标必须标注计算口径和单位。

---

## 7. 异常摘要

### 7.1 AnomalySummary

每项异常至少包含：

- anomaly_id
- anomaly_type
- severity
- confidence
- first_observed_at
- last_observed_at
- occurrence_count
- affected_flow_count
- affected_session_count
- evidence_refs
- description

### 7.2 异常聚合

允许按照以下维度聚合：

- 异常类型。
- 严重程度。
- 协议。
- 源地址。
- 目标地址。
- 源端口。
- 目标端口。
- Flow。
- 时间窗口。

聚合不能丢失原始异常标识。

---

## 8. 时间线呈现

### 8.1 TimelineEvent

时间线用于呈现网络交互和故障演变过程。

| 属性 | 类型 | 说明 |
|---|---|---|
| event_id | UUID | 事件标识 |
| timestamp | Timestamp | 事件时间 |
| event_type | String | 事件类型 |
| protocol | String | 协议 |
| flow_id | UUID | 关联 Flow |
| session_id | UUID | 关联 Session |
| description | String | 事件描述 |
| severity | Severity | 严重程度 |
| evidence_refs | Collection | 证据引用 |

### 8.2 时间线事件类型

- CONNECTION_ATTEMPT
- CONNECTION_ESTABLISHED
- CONNECTION_RESET
- DNS_QUERY
- DNS_RESPONSE
- TLS_HANDSHAKE_START
- TLS_HANDSHAKE_COMPLETE
- TLS_ALERT
- HTTP_REQUEST
- HTTP_RESPONSE
- TCP_RETRANSMISSION
- TCP_ZERO_WINDOW
- ANOMALY_DETECTED
- FAULT_HYPOTHESIS_CREATED
- FAULT_FINDING_CREATED

### 8.3 时间精度

必须保留原始时间戳精度。

所有时间应使用统一时间基准，建议采用 UTC 存储与传输。

报告展示时可转换为本地时区，但必须标明时区。

时间线排序不能隐含因果关系。

---

## 9. 故障诊断结论

### 9.1 FindingPresentation

每个 FaultFinding 必须呈现：

1. 故障标题。
2. 故障表现。
3. 可能故障域。
4. 根因类别。
5. 诊断结论。
6. 严重程度。
7. 置信度。
8. 支持证据。
9. 反证。
10. 替代假设。
11. 诊断限制。
12. 下一步建议。

### 9.2 结论表达约束

建议使用以下表达：

- 已观察到……
- 证据支持……
- 可能与……有关。
- 当前无法区分……
- 尚未观察到……
- 当前抓包不足以证明……

禁止使用无依据的确定性表达：

- 一定是运营商故障。
- 服务端已经宕机。
- 网络设备丢包导致故障。
- 防火墙阻断了连接。

除非存在直接且充分的证据。

### 9.3 替代假设

当多个假设无法区分时，必须并列呈现。

例如：

| 假设 | 证据支持 | 证据限制 |
|---|---|---|
| 服务端不可达 | 多次 SYN 未观察到响应 | 无法确认服务端实际状态 |
| 中间设备阻断 | 连接请求未完成 | 缺少中间节点抓包 |
| 返回路径异常 | 未观察到 SYN-ACK | 单点抓包无法确认返回路径 |
| 抓包不完整 | 捕获范围有限 | 需要验证采集点与过滤条件 |

不得为了生成单一答案而任意选择一个假设。

---

## 10. 证据索引与引用

### 10.1 EvidenceReference

每条证据必须能够定位原始数据或分析对象。

| 属性 | 类型 | 说明 |
|---|---|---|
| evidence_id | UUID | 证据标识 |
| evidence_type | EvidenceType | 证据类型 |
| capture_id | UUID | 抓包标识 |
| packet_numbers | Collection | 关联报文编号 |
| frame_ranges | Collection | 报文范围 |
| flow_id | UUID | Flow 引用 |
| session_id | UUID | Session 引用 |
| time_range | TimeRange | 观察时间范围 |
| filter_expression | String | 对应过滤表达式 |
| description | String | 证据说明 |

### 10.2 引用规则

- 原始报文证据必须支持 packet number 定位。
- Flow 证据必须支持 Flow 定位。
- Session 证据必须支持 Session 定位。
- 统计证据必须提供计算口径。
- 负面证据必须提供观察窗口。
- 推断性结论必须链接支持证据和反证。

### 10.3 证据链

```mermaid
flowchart LR
    A[Packet] --> B[Protocol Observation]
    B --> C[Behavior Observation]
    C --> D[Anomaly]
    D --> E[Fault Event]
    E --> F[Fault Hypothesis]
    F --> G[Fault Finding]
    G --> H[Report Conclusion]
```

证据引用必须保持稳定标识，不应只使用报告中的临时序号。

---

## 11. 排查建议

### 11.1 RecommendationPresentation

每条建议包含：

- recommendation_id
- priority
- target_domain
- description
- reason
- related_hypotheses
- expected_evidence
- verification_method

### 11.2 优先级

| 优先级 | 说明 |
|---|---|
| P0 | 优先验证，可能直接影响故障判断 |
| P1 | 高优先级补充验证 |
| P2 | 常规排查 |
| P3 | 可选深入检查 |

建议应优先解决当前最重要的证据缺口。

例如：

当无法区分服务端无响应与返回路径异常时，优先建议在服务端或网络路径另一侧补充抓包，而不是直接修改服务端配置。

---

## 12. 报告数据格式

### 12.1 JSON 结构

报告应提供标准化 JSON 表示。

示例：

```json
{
  "report_id": "uuid",
  "report_type": "FULL_TROUBLESHOOTING",
  "report_version": "1.0",
  "capture_id": "uuid",
  "analysis_id": "uuid",
  "generated_at": "2026-11-21T00:00:00Z",
  "overall_status": "FAULT_IDENTIFIED",
  "capture_assessment": {
    "quality": "B",
    "direction_coverage": "BIDIRECTIONAL",
    "limitations": []
  },
  "summary": {
    "key_findings": [],
    "major_anomalies": [],
    "affected_flows": 0
  },
  "anomalies": [],
  "timeline": [],
  "fault_events": [],
  "hypotheses": [],
  "findings": [],
  "evidence_index": [],
  "recommendations": [],
  "limitations": []
}
```

该 JSON 为结构示意，不是最终完整 JSON Schema。

正式实现应通过 PCAP Contracts 统一定义字段、枚举、必填约束和兼容策略。

### 12.2 数据与自然语言分离

报告必须同时支持：

- 结构化诊断数据。
- 面向工程师的自然语言摘要。

自然语言摘要不能成为唯一诊断结果。

Agent 可以根据结构化报告进一步解释，但不得改变原始证据和诊断状态。

---

## 13. 报告生成与生命周期

### 13.1 报告生成时机

支持：

1. 分析任务完成后自动生成。
2. 根据已完成的分析结果手动生成。
3. 根据指定 Flow 或 Session 生成局部报告。

### 13.2 报告状态

| 状态 | 说明 |
|---|---|
| PENDING | 等待生成 |
| GENERATING | 正在生成 |
| COMPLETED | 生成完成 |
| PARTIAL | 部分内容生成成功 |
| FAILED | 生成失败 |

### 13.3 可复现性

报告应保留：

- 原始 PCAP 文件标识及可用的内容摘要。
- 分析任务标识。
- TShark 版本。
- 分析引擎版本。
- 检测规则集版本。
- 配置摘要。
- 分析过滤条件。
- 时间窗口。
- 统计口径。

同一 PCAP 在不同 TShark 或规则版本下可能得到不同结果，因此不能仅凭 PCAP 文件相同就认定报告完全一致。

---

## 14. MCP 能力映射

MVP 使用现有 `troubleshooting_analyze` 作为主要报告内容提供入口。

报告内容可直接作为其结构化结果返回。

`troubleshooting_report_get` 保留为后续独立工具，用于报告持久化后按 report_id 查询。

MVP 不为报告生成引入独立的复杂工作流。

### 14.1 MCP Resources

建议在报告持久化能力实现后提供：

- `pcap://reports/{report_id}`
- `pcap://reports/{report_id}/summary`
- `pcap://reports/{report_id}/findings`
- `pcap://reports/{report_id}/evidence`

### 14.2 工具输出限制

对于大型 PCAP：

- 不应一次性返回所有数据包详情。
- 报告摘要与证据索引应分离。
- Evidence 应支持按 ID 查询。
- Timeline 应支持时间范围及分页。
- 大型统计结果应支持摘要与明细分层。

MCP 工具输出必须具有大小限制和截断标识，不能静默丢弃关键证据。

---

## 15. MVP 验收标准

| 编号 | 验收项 | 验收要求 |
|---|---|---|
| RPT-001 | 报告结构 | 能输出统一结构化排错报告 |
| RPT-002 | 抓包质量 | 报告展示数据质量和限制 |
| RPT-003 | 分析范围 | 明确实际分析范围 |
| RPT-004 | 异常摘要 | 展示异常类型、严重程度及数量 |
| RPT-005 | 时间线 | 展示关键协议事件和异常时间 |
| RPT-006 | 故障结论 | 展示故障假设和诊断结果 |
| RPT-007 | 证据引用 | 结论可定位到原始报文或分析对象 |
| RPT-008 | 反证展示 | 展示削弱假设的证据 |
| RPT-009 | 不确定性 | 显示置信度及诊断限制 |
| RPT-010 | 排查建议 | 提供有依据的下一步检查建议 |
| RPT-011 | JSON 输出 | 输出符合统一数据契约的 JSON |
| RPT-012 | 大数据处理 | 支持摘要与证据明细分层获取 |
| RPT-013 | 可复现性 | 记录分析引擎和规则版本 |
| RPT-014 | 部分失败 | 能明确报告部分分析失败 |

---

## 16. 最终设计边界

本规范只定义报告内容、结构、呈现和追溯要求。

不包含：

- Web 报告管理平台。
- 独立前端 GUI。
- PDF 排版引擎。
- 报告审批工作流。
- 多租户报告管理。
- 企业级报告归档平台。
- 自动发送邮件或告警。
- 自动执行排障命令。

以上能力不属于当前 MCP Server 的 MVP 目标。

---

## 17. PCAP-REQ 系列最终结论

PCAP-REQ 系列共七份规范：

| 编号 | 规范名称 |
|---|---|
| REQ-001 | 系统排错功能满足性评估矩阵 |
| REQ-002 | 系统排错领域模型满足性评估 |
| REQ-003 | MCP 工具系统排错能力覆盖评估 |
| REQ-004 | 系统排错 MVP 功能范围与验收标准 |
| REQ-005 | 网络异常检测规则与计算方法规范 |
| REQ-006 | 网络故障诊断模型与根因分析方法规范 |
| REQ-007 | 系统排错报告与诊断证据呈现规范 |

至此，需求评估系列收敛。

后续不再新增 PCAP-REQ 文档。功能缺口通过现有规范修订或工程验收问题单处理。

**最终目标：形成一个以 PCAP 为输入、以 TShark 为协议解析引擎、以 Rust 为通信分析与诊断核心、以 MCP 为 Agent 接入接口的网络系统排错工具。**