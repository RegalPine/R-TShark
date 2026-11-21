# PCAP-REQ-003《MCP 工具系统排错能力覆盖评估》

- 文档编号：PCAP-REQ-003
- 版本：V1.0
- 文档状态：评估与设计调整建议
- 上游文档：PCAP-REQ-001、PCAP-REQ-002

---

## 1. 评估目标

评估现有 MCP Tools 是否覆盖以下排错工作：

1. 获取 PCAP 数据源信息。
2. 查询和检查数据包。
3. 重建网络通信。
4. 识别协议异常。
5. 分析网络性能。
6. 定位故障发生阶段。
7. 验证故障假设。
8. 输出排错报告。

MCP Tools 的设计原则：

- 以排错任务为中心，而不是以 TShark 命令为中心。
- 工具之间具有明确职责边界。
- 支持从粗粒度分析逐步深入到细粒度证据。
- 分析结果必须可以追溯。
- 避免让 Agent 自己通过大量底层数据包拼接复杂分析逻辑。

## 2. 现有 9 个 MCP Tools 评估

### 2.1 capture_get_info

职责：获取捕获文件基本信息。

已有能力：

- 文件基本信息。
- 捕获范围。
- 数据包数量。
- 文件格式。

需要补充：

- 捕获完整性。
- 截断数据包统计。
- 协议分布。
- 解析覆盖率。
- 捕获限制说明。

评估：部分满足。

建议：保留工具名称，扩展返回结构。

### 2.2 packet_list

职责：分页查询数据包。

已有能力：

- 数据包分页。
- 数据包基本字段。

需要补充：

- Display Filter。
- 时间窗口。
- 协议过滤。
- IP 地址和端口过滤。
- TCP 标志过滤。
- Flow 过滤。
- 异常事件过滤。

评估：部分满足。

建议：保留，避免把复杂分析逻辑塞入此工具。

### 2.3 packet_get_detail

职责：获取单个数据包详细信息。

需要补充：

- 协议层次。
- 结构化协议字段。
- TCP 序列号与确认号。
- DNS、TLS、HTTP 关键字段。
- 原始数据证据引用。
- 解析限制说明。

评估：部分满足。

建议：保留，作为底层证据查看工具。

### 2.4 packet_search

职责：按照条件检索数据包。

需要补充：

- 时间范围检索。
- 多条件组合。
- 协议字段过滤。
- 搜索结果分页。
- 返回关联 Flow。
- 返回相关异常。

评估：部分满足。

建议：保留，但需要定义受控查询语法，不能允许任意命令参数穿透至 TShark。

### 2.5 traffic_get_statistics

职责：流量统计。

需要补充：

- 上下行吞吐量。
- TCP 重传统计。
- RTT 分布。
- 连接数量。
- 协议分布。
- 错误与异常分布。
- 时间窗口统计。
- 性能变化趋势。

评估：部分满足。

建议：保留，明确统计指标和计算口径。

### 2.6 flow_analyze

职责：分析网络 Flow。

需要补充：

- 双向通信重建。
- TCP 握手与关闭状态。
- TCP 重传分析。
- 重复 ACK。
- 零窗口。
- RST。
- RTT。
- 吞吐量。
- Flow 异常事件。

评估：部分满足。

建议：保留，扩展为传输层诊断入口。

### 2.7 session_analyze

职责：分析通信 Session。

需要补充：

- 协议识别。
- 请求响应关联。
- 请求响应耗时。
- 请求无响应。
- DNS 事务分析。
- TLS 握手分析。
- HTTP 事务分析。
- Session 异常事件。

评估：部分满足。

建议：保留，但必须明确 TransportSession、ApplicationSession 和 ProtocolExchange 的关系。

### 2.8 task_get_status

职责：查询分析任务状态。

需要补充：

- 分析进度。
- 分析阶段。
- 处理数据包数量。
- 已发现异常数量。
- 当前执行限制。
- 部分结果可用性。

评估：满足基础任务管理需求，需扩展状态信息。

建议：保留。

### 2.9 task_cancel

职责：取消正在执行的分析任务。

评估：满足基础需求。

建议：保留，重点验证进程终止、任务状态和临时资源清理。

## 3. 现有工具的主要问题

现有 9 个工具主要集中在数据查询和局部分析。

但是，系统排错需要完整的分析链：

```text
获取捕获文件
      |
      v
识别通信对象
      |
      v
重建通信过程
      |
      v
检测异常
      |
      v
关联故障事件
      |
      v
验证故障假设
      |
      v
生成排错报告
```

现有工具没有明确提供以下高层能力：

1. 网络异常检测。
2. 多协议交互分析。
3. 故障假设验证。
4. 故障定位。
5. 证据链查询。
6. 排错报告生成。

因此，当前 MCP 接口存在底层操作较完整、高层排错任务不足的问题。

## 4. 建议新增 MCP Tools

建议新增 6 个高层工具。

### 4.1 anomaly_detect

功能：检测 PCAP 中的网络异常。

主要参数：

| 参数 | 类型 | 说明 |
|---|---|---|
| capture_id | string | 捕获文件标识 |
| scope | object | 分析范围 |
| protocols | array | 指定协议范围 |
| anomaly_types | array | 指定异常类型 |
| time_range | object | 时间窗口 |
| profile | string | 检测配置 |

首期检测范围：

- TCP 重传。
- TCP 重复 ACK。
- TCP 零窗口。
- TCP RST。
- TCP 握手失败。
- DNS 超时。
- DNS 解析失败。
- TLS 握手异常。
- HTTP 5xx。
- 应用层响应超时。

返回：

- task_id
- anomalies
- summary
- coverage
- limitations

### 4.2 protocol_analyze

功能：执行指定协议的专项分析。

主要参数：

| 参数 | 类型 | 说明 |
|---|---|---|
| capture_id | string | 捕获文件标识 |
| protocol | string | 协议类型 |
| scope | object | 分析范围 |
| time_range | object | 时间窗口 |
| filters | object | 协议过滤条件 |

首期支持：

- TCP。
- UDP。
- DNS。
- TLS。
- HTTP。

返回：

- protocol_summary
- exchanges
- anomalies
- evidence_references
- coverage
- limitations

### 4.3 troubleshooting_analyze

功能：执行系统排错综合分析。

这是产品最重要的高层分析工具。

主要参数：

| 参数 | 类型 | 说明 |
|---|---|---|
| capture_id | string | 捕获文件标识 |
| problem_description | string | 用户描述的故障 |
| scope | object | 分析对象 |
| time_range | object | 故障时间窗口 |
| analysis_profile | string | 排错分析配置 |
| focus_domains | array | 关注的故障领域 |

分析过程：

1. 获取捕获文件信息。
2. 判断数据完整性。
3. 识别相关通信对象。
4. 重建通信行为。
5. 检测异常。
6. 关联异常事件。
7. 建立故障假设。
8. 验证假设。
9. 生成故障定位结果。

返回：

- troubleshooting_id
- problem_summary
- findings
- hypotheses
- anomalies
- timeline
- evidence_references
- recommendations
- limitations

### 4.4 evidence_get

功能：获取某个分析结论的证据详情。

主要参数：

- evidence_id
- include_packet_details
- include_protocol_fields
- include_related_events

返回：

- evidence
- packet_references
- protocol_fields
- related_anomalies
- related_hypotheses
- provenance

### 4.5 timeline_get

功能：获取网络通信及故障事件时间线。

主要参数：

- capture_id
- analysis_id
- flow_id
- session_id
- time_range
- event_types
- page

返回：

- events
- chronological_order
- related_evidence
- pagination

### 4.6 troubleshooting_report_get

功能：获取系统排错报告。

主要参数：

- troubleshooting_id
- format
- include_packet_evidence
- include_timeline
- include_recommendations

支持格式：

- JSON
- Markdown

返回：

- report_metadata
- summary
- findings
- hypotheses
- timeline
- evidence
- recommendations
- limitations

## 5. 调整后的 MCP Tools 清单

| 编号 | Tool | 类型 | 主要职责 |
|---|---|---|---|
| T01 | capture_get_info | 基础查询 | 捕获文件信息 |
| T02 | packet_list | 基础查询 | 数据包分页 |
| T03 | packet_get_detail | 基础查询 | 数据包详情 |
| T04 | packet_search | 基础查询 | 数据包检索 |
| T05 | traffic_get_statistics | 分析 | 流量与性能统计 |
| T06 | flow_analyze | 分析 | Flow 与 TCP 分析 |
| T07 | session_analyze | 分析 | Session 与协议交互 |
| T08 | task_get_status | 任务管理 | 任务状态 |
| T09 | task_cancel | 任务管理 | 任务取消 |
| T10 | anomaly_detect | 分析 | 异常检测 |
| T11 | protocol_analyze | 分析 | 专项协议分析 |
| T12 | troubleshooting_analyze | 综合分析 | 系统排错 |
| T13 | evidence_get | 证据查询 | 获取分析证据 |
| T14 | timeline_get | 证据查询 | 获取排错时间线 |
| T15 | troubleshooting_report_get | 结果查询 | 获取排错报告 |

## 6. MCP Resources 调整建议

保留现有 Resources，并补充：

| URI | 说明 |
|---|---|
| pcap://captures/{capture_id} | 捕获文件信息 |
| pcap://captures/{capture_id}/summary | 捕获文件摘要 |
| pcap://analyses/{analysis_id} | 分析结果 |
| pcap://tasks/{task_id} | 分析任务 |
| pcap://tasks/{task_id}/result | 分析任务结果 |
| pcap://anomalies/{anomaly_id} | 网络异常详情 |
| pcap://evidence/{evidence_id} | 证据详情 |
| pcap://troubleshooting/{troubleshooting_id} | 排错结果 |
| pcap://troubleshooting/{troubleshooting_id}/timeline | 排错时间线 |
| pcap://troubleshooting/{troubleshooting_id}/report | 排错报告 |

Resources 用于读取已存在的资源，不应在读取时隐式启动昂贵分析任务。

## 7. MCP Prompts 调整建议

保留已有 Prompts：

- analyze_packet
- analyze_traffic
- analyze_tcp_session
- analyze_security_indicators

建议补充：

| Prompt | 说明 |
|---|---|
| troubleshoot_network_issue | 网络故障综合排查 |
| diagnose_tcp_connection | TCP 连接故障排查 |
| diagnose_dns_issue | DNS 故障排查 |
| diagnose_tls_issue | TLS 握手故障排查 |
| diagnose_http_issue | HTTP 请求响应故障排查 |
| analyze_network_performance | 网络性能问题排查 |

Prompts 只提供分析指导，不得把未执行的分析描述成已经得到的结论。

## 8. 工具设计约束

### 8.1 长时间任务

以下工具可能需要异步执行：

- anomaly_detect
- protocol_analyze
- troubleshooting_analyze

如果采用异步执行，应统一返回任务标识，并通过 task_get_status 查询进度和结果。

### 8.2 结果规模

- 数据包列表必须分页。
- 异常列表必须分页或限制返回数量。
- 证据详情按需展开。
- 时间线支持时间范围和分页。
- 报告支持摘要和完整内容两种读取方式。

### 8.3 分析透明度

每项分析都必须提供：

- 分析范围。
- 规则版本。
- 实际处理范围。
- 发现数量。
- 证据引用。
- 分析限制。

### 8.4 工具安全

- 禁止通过 MCP 参数执行任意 Shell 命令。
- Display Filter 与 Capture Filter 分别校验。
- 不允许客户端指定任意可执行文件路径。
- PCAP 中的字符串必须作为不可信数据处理。
- Agent 不应将协议负载自动解释为可信指令。

## 9. 最终评估结论

现有 9 个 MCP Tools 可以保留，但不足以形成完整的系统排错能力。

建议最终形成 15 个 Tools：

- 4 个基础数据查询工具。
- 4 个基础分析工具。
- 3 个排错与异常分析工具。
- 3 个证据和报告工具。
- 2 个任务管理工具。

注：上述分类的数量按实际清单重新核对为：4 + 3 + 3 + 3 + 2 = 15。其中基础分析工具为 traffic_get_statistics、flow_analyze、session_analyze，共 3 个；anomaly_detect、protocol_analyze、troubleshooting_analyze 为 3 个综合分析工具。

**本文件为 MCP 工具能力评估，不意味着所有 15 个工具必须在首期同时实现。**

后续应根据 MVP 范围确定首期工具集。

---

## 10. 下一步

建立 PCAP 系统排错 MVP 功能范围，确定：

1. 首期必须支持的协议。
2. 首期必须支持的异常类型。
3. 首期必须支持的故障定位场景。
4. 首期 MCP Tools。
5. 首期不支持的分析能力及限制。
6. MVP 验收标准。