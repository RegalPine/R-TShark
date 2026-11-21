# PCAP-SD-010《MCP Tool Implementation & Interaction Design 详细技术设计》

- **规范编号**：PCAP-SD-010
- **规范名称**：MCP Tool Implementation & Interaction Design 详细技术设计
- **所属产品**：PCAP Troubleshooting MCP Server
- **所属系列**：PCAP Software Design
- **版本**：1.0
- **状态**：设计基线
- **前置规范**：
  - PCAP-TECH-003《MCP 服务与工具契约设计规范》
  - PCAP-REQ-003《MCP 工具系统排错能力覆盖评估》
  - PCAP-REQ-004《系统排错 MVP 功能范围与验收标准》
  - PCAP-SD-001《系统排错功能技术架构设计》
  - PCAP-SD-008《Analysis Orchestration & Execution Engine 详细技术设计》
  - PCAP-SD-009《Analysis Task Lifecycle & State Management 详细技术设计》

---

## 1. 设计目标

本规范定义 PCAP Troubleshooting MCP Server 的 MCP 工具实现架构、工具契约、交互模式、参数校验、错误处理、结果输出和 Agent 使用约束。

目标是使 AI Agent 能够通过统一的 MCP 工具完成：

1. PCAP 文件基本信息获取。
2. 数据包查询与详情查看。
3. 数据包条件检索。
4. 流量统计。
5. Flow 分析。
6. Session 分析。
7. 分析任务创建、状态查询和取消。
8. 网络异常检测。
9. 综合系统排错。
10. 诊断证据查询。

MCP 层仅承担能力暴露和交互适配，不承载协议分析、异常检测及根因推断逻辑。

## 2. 架构原则

### 2.1 MCP 不是业务逻辑层

```mermaid
flowchart TB
    Agent["AI Agent"]
    MCP["MCP Tool Handler"]
    App["Application Service"]
    Engine["Analysis Engines"]
    Domain["Domain Model"]
    Adapter["TShark / Filesystem Adapters"]

    Agent --> MCP
    MCP --> App
    App --> Engine
    Engine --> Domain
    Engine --> Adapter
```

职责边界：

| 层次 | 职责 |
|---|---|
| MCP Client | 发现和调用工具 |
| MCP Tool Handler | 参数解析、校验、调用应用服务、响应转换 |
| Application Service | 用例编排、任务生命周期管理 |
| Analysis Engine | 报文解析、通信重建、异常检测和诊断 |
| Domain | 领域模型、规则及状态约束 |
| Adapter | TShark、文件系统等外部能力 |

禁止 MCP Handler 直接：

- 启动 TShark。
- 解析 PCAP。
- 执行 TCP 重建。
- 运行异常检测规则。
- 生成故障假设。
- 访问 Task Registry 的内部实现。

### 2.2 工具设计原则

1. 单个 Tool 对应明确业务能力。
2. 工具输入必须有明确语义。
3. 输出结构应稳定且可机器读取。
4. 结果应能够关联 Capture、Task、Flow、Session、Evidence。
5. 大结果必须支持限制和分页。
6. 不允许将未知数据伪装成正常值。
7. 不允许将推断结论伪装为协议事实。
8. 任务创建与结果查询应分离。
9. 错误响应应提供可操作的错误代码。
10. 不因 MCP 协议限制而污染领域模型。

## 3. MVP 工具清单

MVP 保留 12 个工具，不额外增加重复工具。

| 序号 | Tool | 主要职责 | 执行模式 |
|---|---|---|---|
| 1 | capture_get_info | 获取 PCAP 基本信息 | 同步 |
| 2 | packet_list | 数据包列表 | 同步 |
| 3 | packet_get_detail | 获取单包详情 | 同步 |
| 4 | packet_search | 条件搜索数据包 | 同步 |
| 5 | traffic_get_statistics | 流量统计 | 同步或任务化 |
| 6 | flow_analyze | Flow 分析 | 同步或任务化 |
| 7 | session_analyze | Session 分析 | 同步或任务化 |
| 8 | task_get_status | 获取任务状态 | 同步 |
| 9 | task_cancel | 取消任务 | 同步 |
| 10 | anomaly_detect | 网络异常检测 | 同步或任务化 |
| 11 | troubleshooting_analyze | 综合系统排错 | 同步或任务化 |
| 12 | evidence_get | 获取诊断证据 | 同步 |

同步或任务化的选择依据 PCAP 大小、执行时间预估和资源限制，不得仅依赖调用者偏好而忽略安全限制。

## 4. 工具公共契约

### 4.1 公共标识

主要对象使用稳定标识：

- capture_id
- task_id
- packet_number
- flow_id
- transport_session_id
- application_session_id
- protocol_exchange_id
- anomaly_id
- finding_id
- evidence_id

所有 ID 在对应 Capture 或 Task 的生命周期内保持稳定。

### 4.2 公共分页参数

列表型 Tool 使用统一分页参数：

| 参数 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| limit | integer | 50 | 本次最大返回记录数 |
| offset | integer | 0 | 偏移量 |

约束：

- `limit` 必须大于 0。
- `limit` 不得超过服务端配置的最大值。
- `offset` 不得小于 0。
- 不承诺高频 offset 查询具有常数时间性能。
- 大型结果优先使用稳定游标扩展机制，但 MVP 可以先采用受限 offset。

返回：

```json
{
  "items": [],
  "pagination": {
    "limit": 50,
    "offset": 0,
    "returned": 0,
    "has_more": false
  }
}
```

### 4.3 公共结果元数据

分析类响应建议包含：

```json
{
  "capture_id": "capture-uuid",
  "task_id": "task-uuid",
  "result_completeness": "COMPLETE",
  "warnings": [],
  "generated_at": "2026-11-21T10:00:00Z"
}
```

不同工具按实际需要选择字段，不要求所有查询工具都创建 AnalysisTask。

### 4.4 时间参数

时间参数使用 RFC 3339 时间格式。

时间区间统一采用左闭右开：

`[start_time, end_time)`

时间过滤必须说明：

- 使用报文时间还是重建事件时间。
- 时间精度。
- 是否存在时间戳不确定性。

## 5. MVP Tool 详细设计

### 5.1 capture_get_info

**职责：** 获取 PCAP/PCAPNG 文件的基本信息。

输入：

| 参数 | 类型 | 必填 | 说明 |
|---|---|---|---|
| capture_id | string | 是 | Capture 标识 |

输出字段：

- capture_id
- file_name
- file_size
- format
- content_hash（若已计算）
- packet_count（若已获得）
- first_packet_time
- last_packet_time
- interface_count
- link_types
- validation_status
- warnings

安全约束：

- 不返回任意本地文件系统目录。
- 不返回用户无权访问的文件信息。
- 文件路径使用内部引用，不直接作为公开输出。

### 5.2 packet_list

**职责：** 按条件获取数据包摘要列表。

输入：

| 参数 | 类型 | 必填 | 说明 |
|---|---|---|---|
| capture_id | string | 是 | Capture 标识 |
| start_time | string | 否 | 起始时间 |
| end_time | string | 否 | 结束时间 |
| protocol | string | 否 | 协议过滤 |
| source_ip | string | 否 | 源 IP |
| destination_ip | string | 否 | 目标 IP |
| limit | integer | 否 | 最大记录数 |
| offset | integer | 否 | 偏移量 |

输出：

- packet_number
- timestamp
- source
- destination
- protocol
- length
- info
- quality

默认返回摘要，不返回完整报文解码树。

### 5.3 packet_get_detail

**职责：** 获取单个报文的详细解析信息。

输入：

- capture_id
- packet_number

输出：

- frame
- link_layer
- network_layer
- transport_layer
- application_layer
- raw_protocols
- packet_quality
- decode_warnings

约束：

- 单次只查询一个报文。
- 详细解析由 Packet Analysis Engine 提供。
- 未解析字段不应自动填充推测值。
- 对加密内容明确表示不可见，而不是返回虚构明文。

### 5.4 packet_search

**职责：** 根据条件检索报文。

输入：

| 参数 | 类型 | 必填 | 说明 |
|---|---|---|---|
| capture_id | string | 是 | Capture 标识 |
| display_filter | string | 否 | TShark Display Filter |
| protocol | string | 否 | 协议 |
| source_ip | string | 否 | 源 IP |
| destination_ip | string | 否 | 目标 IP |
| source_port | integer | 否 | 源端口 |
| destination_port | integer | 否 | 目标端口 |
| packet_number | integer | 否 | 精确报文编号 |
| limit | integer | 否 | 最大结果数 |
| offset | integer | 否 | 偏移量 |

安全规则：

1. `display_filter` 是 Display Filter，不是 Shell 参数。
2. 不接受 Capture Filter 与 Display Filter 混用。
3. 所有 TShark 参数必须通过参数数组传递。
4. 禁止 Shell 字符串拼接。
5. 限制过滤表达式长度。
6. 过滤表达式解析失败时返回明确错误。

MVP 不提供任意命令执行或任意 TShark 参数透传。

### 5.5 traffic_get_statistics

**职责：** 获取流量统计信息。

输入：

- capture_id
- start_time
- end_time
- group_by
- limit

`group_by` 支持：

- protocol
- source_ip
- destination_ip
- source_port
- destination_port
- conversation

输出：

- total_packets
- total_bytes
- protocol_distribution
- endpoint_distribution
- conversation_distribution
- time_range
- statistics_quality

所有统计必须明确计量口径：

- 报文数量。
- 捕获字节数。
- 唯一有效载荷字节数（如已计算）。
- 统计时间窗口。

不能将捕获字节数直接等同于应用有效吞吐量。

### 5.6 flow_analyze

**职责：** 分析指定 Flow 的通信行为。

输入：

- capture_id
- flow_id
- include_packet_refs
- include_metrics

输出：

- flow_summary
- endpoint_pair
- protocol_stack
- packet_count
- byte_count
- first_seen
- last_seen
- flow_metrics
- related_sessions
- anomalies
- evidence_refs

Flow 是通信方向及端点组合的分析对象，不应与双向 TransportSession 混淆。

### 5.7 session_analyze

**职责：** 分析 TransportSession 或 ApplicationSession。

输入：

- capture_id
- session_id
- session_type
- include_timeline
- include_packet_refs

`session_type`：

- TRANSPORT
- APPLICATION

输出：

- session_summary
- endpoints
- lifecycle
- handshake_status
- duration
- request_response_summary
- metrics
- anomalies
- evidence_refs

HTTP/2 多路复用场景必须保留 Application Stream 与底层 TCP Session 的关联，不得强制一对一映射。

### 5.8 task_get_status

**职责：** 查询 AnalysisTask 的执行状态。

输入：

- task_id

输出：

- task_id
- status
- version
- created_at
- started_at
- updated_at
- finished_at
- progress
- stages
- result_completeness
- diagnostic_status
- latest_error

遵循 PCAP-SD-009。

进度仅表示阶段完成情况，不承诺剩余时间估算。

### 5.9 task_cancel

**职责：** 请求取消 AnalysisTask。

输入：

- task_id

输出：

- task_id
- accepted
- current_status
- cancellation_requested_at

约束：

- 取消操作幂等。
- 已终结任务不能被重新打开。
- accepted 不代表取消清理已经完成。
- 运行中的 TShark 必须收到取消信号并被回收。

### 5.10 anomaly_detect

**职责：** 执行指定范围内的异常检测。

输入：

| 参数 | 类型 | 必填 | 说明 |
|---|---|---|---|
| capture_id | string | 是 | Capture 标识 |
| scope | string | 否 | 检测范围 |
| protocols | array | 否 | 协议范围 |
| anomaly_categories | array | 否 | 异常类别 |
| start_time | string | 否 | 起始时间 |
| end_time | string | 否 | 结束时间 |
| limit | integer | 否 | 返回数量上限 |

检测范围：

- CAPTURE
- FLOW
- TRANSPORT_SESSION
- APPLICATION_SESSION

输出：

- detection_summary
- anomaly_findings
- severity_distribution
- detection_coverage
- evidence_refs
- warnings

必须返回 DetectionCoverage，区分：

- 已执行规则且未发现异常。
- 未执行规则。
- 协议不可见。
- 数据不足。
- 规则执行失败。

### 5.11 troubleshooting_analyze

**职责：** 执行综合系统排错。

这是 MVP 的核心高级分析工具。

输入：

| 参数 | 类型 | 必填 | 说明 |
|---|---|---|---|
| capture_id | string | 是 | Capture 标识 |
| analysis_profile | string | 否 | 分析配置 |
| focus | string | 否 | 排错关注点 |
| start_time | string | 否 | 起始时间 |
| end_time | string | 否 | 结束时间 |
| include_timeline | boolean | 否 | 是否包含时间线 |
| include_evidence | boolean | 否 | 是否包含证据摘要 |

`analysis_profile`：

- QUICK
- STANDARD
- DEEP

`focus`：

- GENERAL
- CONNECTIVITY
- DNS
- TLS
- HTTP
- PERFORMANCE

输出：

- task_id
- task_status
- diagnostic_status
- executive_summary
- key_observations
- anomaly_summary
- fault_hypotheses
- fault_findings
- timeline
- evidence_summary
- capture_limitations
- recommendations
- result_completeness

如果分析异步执行，先返回 task_id 和当前状态；Agent 再调用 task_get_status 获取进度，任务完成后读取最终结果。

不允许因异步任务未完成就提前返回确定性根因结论。

### 5.12 evidence_get

**职责：** 获取诊断证据及其来源。

输入：

- capture_id
- evidence_id
- include_packet_details
- include_context

输出：

- evidence_id
- evidence_type
- source_reference
- description
- observed_at
- supporting_role
- packet_references
- related_entities
- derivation
- quality
- limitations

证据必须可追溯至原始 Packet Reference 或明确的派生计算过程。

支持证据和反证应保持不同语义。

不得将 FaultHypothesis 本身当作原始证据。

## 6. 同步与异步交互模式

### 6.1 同步模式

适用于：

- Capture 元数据查询。
- 单包详情。
- 小范围报文检索。
- 小范围统计。
- 已缓存 Flow/Session 查询。
- 状态查询。
- 证据查询。

### 6.2 异步模式

适用于：

- 大型 PCAP 全量解析。
- 大范围异常检测。
- 综合系统排错。
- 预计超过同步执行预算的分析。

### 6.3 统一交互流程

```mermaid
sequenceDiagram
    participant A as AI Agent
    participant M as MCP Handler
    participant S as Application Service
    participant T as Task Registry
    participant E as Analysis Engine

    A->>M: troubleshooting_analyze
    M->>S: submit analysis
    S->>T: create task
    S->>E: start execution
    S-->>M: task_id + status
    M-->>A: asynchronous response

    A->>M: task_get_status
    M->>S: query task
    S->>T: get snapshot
    T-->>S: task status
    S-->>M: status DTO
    M-->>A: status response
```

### 6.4 同步执行阈值

同步执行阈值必须配置化。

判断依据：

- 文件大小。
- 预估报文数量。
- 解析耗时历史。
- 分析 Profile。
- 当前资源预算。
- MCP 请求超时限制。

无法可靠估算时，优先采用异步任务。

## 7. MCP Handler 实现结构

### 7.1 组件划分

建议 `pcap-mcp` 内部按工具类别组织：

```text
pcap-mcp/
├── src/
│   ├── lib.rs
│   ├── server.rs
│   ├── context.rs
│   ├── handlers/
│   │   ├── capture.rs
│   │   ├── packet.rs
│   │   ├── traffic.rs
│   │   ├── flow.rs
│   │   ├── session.rs
│   │   ├── task.rs
│   │   ├── anomaly.rs
│   │   ├── troubleshooting.rs
│   │   └── evidence.rs
│   ├── validation/
│   │   ├── common.rs
│   │   ├── capture.rs
│   │   ├── packet.rs
│   │   └── analysis.rs
│   ├── error_mapping.rs
│   └── output/
│       ├── formatter.rs
│       └── truncation.rs
```

该结构仅为 `pcap-mcp` 内部模块组织，不增加 Workspace Crate。

### 7.2 Handler 处理流程

```text
接收 MCP 请求
    ↓
反序列化参数
    ↓
Schema 校验
    ↓
语义校验
    ↓
权限与资源约束检查
    ↓
调用 Application Service
    ↓
接收应用层结果
    ↓
DTO 转换
    ↓
结果尺寸检查
    ↓
MCP 响应
```

### 7.3 Handler 约束

- 不包含领域判断。
- 不包含 TShark 参数构造。
- 不包含文件系统直接访问。
- 不包含异常检测规则。
- 不包含根因排序算法。
- 不持有跨请求的可变业务状态。

## 8. 参数校验设计

### 8.1 两级校验

第一级：结构校验。

例如：

- 字段类型。
- 必填字段。
- 枚举值。
- 数值范围。
- 字符串长度。

第二级：语义校验。

例如：

- end_time 必须晚于 start_time。
- packet_number 必须大于零。
- session_type 必须属于支持范围。
- capture_id 必须存在且可访问。
- session_id 必须属于指定 Capture。
- evidence_id 必须属于指定诊断上下文。

### 8.2 参数安全

- 禁止任意文件路径访问。
- 禁止 Shell 命令注入。
- 禁止任意 TShark 参数透传。
- 限制过滤表达式长度。
- 限制列表大小。
- 限制时间窗口。
- 限制并发任务数。
- 限制单任务资源消耗。

## 9. 错误响应规范

### 9.1 错误分类

| 类别 | 示例 |
|---|---|
| INPUT_ERROR | 参数缺失、格式错误 |
| RESOURCE_NOT_FOUND | Capture 不存在 |
| ACCESS_DENIED | 无权访问资源 |
| RESOURCE_LIMIT | 超出资源预算 |
| ANALYSIS_ERROR | 分析执行失败 |
| TASK_ERROR | Task 状态不允许当前操作 |
| ENGINE_ERROR | TShark 引擎错误 |
| INTERNAL_ERROR | 未预期内部错误 |

### 9.2 统一错误结构

```json
{
  "error": {
    "code": "CAPTURE_NOT_FOUND",
    "category": "RESOURCE_NOT_FOUND",
    "message": "The requested capture does not exist.",
    "retryable": false,
    "details": {
      "capture_id": "capture-uuid"
    }
  }
}
```

约束：

1. error.code 稳定，不依赖 Rust 类型名称。
2. message 面向调用者。
3. details 不得暴露敏感路径。
4. retryable 仅表示是否值得重试，不代表系统自动重试。
5. 不向外暴露完整内部堆栈。

### 9.3 MCP 错误与分析结果的区别

输入错误、权限错误、资源不存在等属于调用失败。

分析结果中的：

- INDETERMINATE
- PARTIAL
- NO_ANOMALY_OBSERVED
- 数据不足

属于有效分析状态，不应一律包装为 MCP Tool 调用失败。

## 10. 结果输出与大小控制

### 10.1 输出原则

MCP 返回结果必须兼顾：

- 机器可读。
- Agent 可理解。
- 不超过响应预算。
- 保留关键证据引用。
- 可以继续查询详情。

### 10.2 大结果处理

对于大型结果：

1. 返回摘要。
2. 返回总量或已知数量。
3. 返回分页信息。
4. 返回稳定对象引用。
5. 允许通过已有工具继续查询。

不应把全部 Packet Detail、所有 Evidence 或完整事件历史塞入单个 MCP 响应。

### 10.3 截断语义

截断必须显式标记：

```json
{
  "truncated": true,
  "returned": 50,
  "available": 1200,
  "continuation": {
    "offset": 50
  }
}
```

若总数未知，应省略 available，不得伪造。

### 10.4 原始数据引用

分析输出优先使用引用：

- packet_number
- flow_id
- session_id
- evidence_id

Agent 需要更详细信息时再调用相应工具。

## 11. MCP Tool Description 设计

Tool Description 必须清楚说明：

- 工具用途。
- 适用场景。
- 必需参数。
- 可选参数。
- 输出结构。
- 主要限制。
- 是否可能异步执行。
- 结果不确定性。

建议在 `troubleshooting_analyze` 描述中明确：

> Analyze a PCAP capture to identify network communication anomalies and evaluate potential fault causes. Distinguish observed protocol facts from inferred hypotheses. Return evidence references, limitations, and an indeterminate result when the available capture does not support a reliable conclusion.

不得在工具描述中承诺：

- 一定能找到根因。
- 能识别所有网络故障。
- 可以仅凭单向 PCAP 定位完整双向通信问题。
- 能解密所有 TLS 流量。

## 12. MCP Resources 与 Prompts 边界

MVP 重点是 12 个 Tools。

Resources 和 Prompts 不作为新增业务逻辑入口。

如需提供：

- 工具使用指南。
- 异常类型说明。
- 报告字段解释。

优先通过工具描述和标准文档实现。

后续如确认 Agent 存在稳定的上下文读取需求，再增加只读 Resources，不重复暴露业务操作。

## 13. 日志与可观测性

每次工具调用记录：

- request_id
- tool_name
- capture_id（如适用）
- task_id（如适用）
- duration
- result_status
- error_code
- response_size

日志不得默认记录完整 PCAP 内容、TLS 密钥、敏感载荷或完整过滤表达式。

关键指标：

- MCP Tool 调用次数。
- Tool 调用延迟。
- Tool 错误率。
- 响应大小。
- 异步任务比例。
- 参数校验失败次数。
- 结果截断次数。

## 14. 测试设计

### 14.1 Tool Contract Tests

| 编号 | 测试内容 |
|---|---|
| MCP-CT-001 | 12 个 Tool 全部注册 |
| MCP-CT-002 | Tool 名称唯一 |
| MCP-CT-003 | Input Schema 正确 |
| MCP-CT-004 | 必填参数校验 |
| MCP-CT-005 | 枚举参数校验 |
| MCP-CT-006 | 返回 DTO 结构稳定 |
| MCP-CT-007 | 错误结构稳定 |

### 14.2 Handler Tests

| 编号 | 测试内容 |
|---|---|
| MCP-HT-001 | Handler 调用正确 Application Service |
| MCP-HT-002 | 不直接访问 TShark |
| MCP-HT-003 | 不直接访问文件系统 |
| MCP-HT-004 | 参数语义校验 |
| MCP-HT-005 | 分析结果与 MCP 错误区分 |
| MCP-HT-006 | 大结果截断 |
| MCP-HT-007 | 分页行为 |
| MCP-HT-008 | 敏感信息过滤 |

### 14.3 Agent Workflow Tests

| 编号 | 测试内容 |
|---|---|
| MCP-WF-001 | Capture 信息查询 |
| MCP-WF-002 | 报文搜索与详情查询 |
| MCP-WF-003 | Flow 与 Session 分析 |
| MCP-WF-004 | 异常检测 |
| MCP-WF-005 | 综合系统排错 |
| MCP-WF-006 | 异步任务状态轮询 |
| MCP-WF-007 | 任务取消 |
| MCP-WF-008 | Evidence 查询与原始报文追溯 |
| MCP-WF-009 | 证据不足时返回 INDETERMINATE |

## 15. 验收标准

| 编号 | 验收要求 |
|---|---|
| MCP-AC-001 | MVP 12 个 Tool 全部可用 |
| MCP-AC-002 | Tool Handler 与 Application Service 分离 |
| MCP-AC-003 | 参数 Schema 完整 |
| MCP-AC-004 | 语义校验完整 |
| MCP-AC-005 | 同步与异步交互正确 |
| MCP-AC-006 | task_get_status 与任务状态一致 |
| MCP-AC-007 | task_cancel 具有幂等性 |
| MCP-AC-008 | 大结果有分页或受控截断 |
| MCP-AC-009 | 分析结论保留 Evidence Reference |
| MCP-AC-010 | 错误响应符合统一结构 |
| MCP-AC-011 | 不允许任意命令和文件访问 |
| MCP-AC-012 | Agent 能完成端到端排错工作流 |
| MCP-AC-013 | 不将推断结果伪装为协议事实 |
| MCP-AC-014 | 不新增重复 MCP Tool |

## 16. 技术决策

| 编号 | 决策 | 说明 |
|---|---|---|
| SD-121 | MCP 仅作为访问层 | 业务逻辑位于 Application 与 Domain |
| SD-122 | MVP 保持 12 个 Tools | 避免工具数量无边界增长 |
| SD-123 | 公共参数规范化 | 统一分页和时间语义 |
| SD-124 | 分析结果结构化 | 支持 Agent 自动处理 |
| SD-125 | 同步与异步并存 | 按资源预算选择执行方式 |
| SD-126 | 高耗时分析任务化 | 通过 Task 生命周期管理 |
| SD-127 | 工具错误统一映射 | 避免泄露内部实现 |
| SD-128 | 禁止任意参数透传 | 防止命令注入和不受控执行 |
| SD-129 | 大结果受控输出 | 采用摘要、引用和分页 |
| SD-130 | Evidence 独立查询 | 支持诊断结论追溯 |
| SD-131 | 事实与推断分离 | 保证系统排错可信度 |
| SD-132 | 任务状态独立查询 | 不阻塞长时间分析 |
| SD-133 | 不增加重复 Resources/Prompts | MVP 聚焦核心 Tools |
| SD-134 | Tool Description 语义明确 | 提升 Agent 调用准确性 |
| SD-135 | 端到端 Agent 工作流验收 | 以真实排错任务验证工具价值 |

## 17. 本规范明确不包含

1. MCP Client 实现。
2. Agent 自主规划算法。
3. LLM 模型选择与推理策略。
4. GUI 和可视化工作台。
5. 多用户企业级租户平台。
6. MCP 工具市场。
7. 动态加载第三方分析插件。
8. 任意 TShark 命令执行能力。

## 18. 下一篇规范

**PCAP-SD-011《Evidence & Artifact Management 详细技术设计》**

重点设计：

- Evidence 生命周期与引用管理。
- AnalysisArtifact 类型与存储策略。
- Packet、Flow、Session、Anomaly、Finding 之间的证据关联。
- 派生指标与原始数据的来源追踪。
- 临时产物管理。
- 内存引用与临时文件引用。
- 证据完整性和结果一致性。
- 任务完成后的 Artifact 清理。

该规范完成后，继续 SD-012～SD-014。SD-014 完成后结束详细技术设计系列。