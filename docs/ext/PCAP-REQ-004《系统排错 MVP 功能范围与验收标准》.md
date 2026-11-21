# PCAP-REQ-004《系统排错 MVP 功能范围与验收标准》

- 文档编号：PCAP-REQ-004
- 版本：V1.0
- 状态：MVP 范围基线
- 产品：PCAP Troubleshooting MCP Server
- 上游文档：PCAP-REQ-001、PCAP-REQ-002、PCAP-REQ-003

---

## 1. MVP 建设目标

构建一款以 Wireshark TShark 为协议解析引擎、以 Rust 为核心实现语言、以 MCP 为 AI Agent 接入协议的网络排错工具。

MVP 必须具备以下核心能力：

1. 读取和解析 PCAP/PCAPNG 文件。
2. 重建 TCP/UDP 通信流。
3. 分析 TCP 连接建立和数据传输行为。
4. 分析 DNS 查询与响应。
5. 分析 TLS 握手过程。
6. 分析 HTTP 请求与响应。
7. 检测常见网络异常。
8. 关联异常与数据包证据。
9. 形成故障假设和排错建议。
10. 输出可复核的结构化排错报告。

MVP 的成功标准不是协议支持数量，而是能够完成真实的网络故障排查任务。

## 2. MVP 用户场景

### TS-001：TCP 连接失败

用户问题：

客户端无法连接服务端，如何判断原因？

系统需要：

- 识别 TCP SYN。
- 识别 SYN-ACK。
- 识别握手完成情况。
- 检测 SYN 重传。
- 检测 RST。
- 识别握手超时。
- 输出相关数据包证据。
- 判断故障发生在连接建立阶段。

### TS-002：网络访问超时

用户问题：

客户端访问服务端经常超时，原因是什么？

系统需要：

- 定位相关 Flow。
- 重建双向通信。
- 识别请求和响应。
- 检测重传。
- 检测重复 ACK。
- 检测零窗口。
- 识别响应缺失。
- 输出时间线。
- 给出可能故障域及判断限制。

### TS-003：DNS 解析异常

用户问题：

域名解析失败或响应缓慢。

系统需要：

- 识别 DNS Query。
- 关联 DNS Response。
- 识别 NXDOMAIN。
- 识别 SERVFAIL。
- 检测查询超时。
- 检测重复查询。
- 计算查询耗时。
- 关联解析结果与后续通信。

### TS-004：TLS 握手失败

用户问题：

HTTPS 连接失败。

系统需要：

- 识别 ClientHello。
- 识别 ServerHello。
- 提取可见的 TLS 版本信息。
- 提取可见的 SNI。
- 识别 Alert。
- 识别握手中断。
- 检测握手响应超时。
- 输出握手阶段时间线。

### TS-005：HTTP 请求异常

用户问题：

服务接口响应慢或返回错误。

系统需要：

- 识别 HTTP Request。
- 识别 HTTP Response。
- 关联请求与响应。
- 计算请求耗时。
- 识别 4xx 和 5xx。
- 检测无响应请求。
- 关联底层 TCP 异常。
- 输出请求响应证据。

### TS-006：网络性能异常

用户问题：

网络传输速度慢，是否存在网络问题？

系统需要：

- 统计吞吐量。
- 统计 TCP 重传。
- 计算 RTT。
- 分析接收窗口。
- 识别零窗口。
- 识别吞吐量下降区间。
- 输出性能异常时间线。

### TS-007：综合网络排错

用户问题：

请分析这个 PCAP，找出主要异常及可能原因。

系统需要：

- 检查捕获文件完整性。
- 识别主要协议和通信对象。
- 运行基础异常检测。
- 关联异常与 Flow、Session。
- 生成故障假设。
- 关联支持证据和反证。
- 生成排错报告。

## 3. 首期协议支持范围

| 协议 | MVP 支持能力 | 优先级 |
|---|---|---|
| Ethernet | 基础解析 | P0 |
| IPv4 | 地址、分片、基础异常 | P0 |
| IPv6 | 地址、基础解析 | P0 |
| TCP | 连接、重传、RTT、窗口、RST | P0 |
| UDP | 通信流和统计 | P0 |
| ICMP | 基础错误报文识别 | P1 |
| DNS | 请求响应、超时、错误码 | P0 |
| TLS | 握手阶段和可见元数据 | P0 |
| HTTP/1.x | 请求响应和状态码 | P0 |
| HTTP/2 | 基础协议识别 | P1 |
| QUIC/HTTP/3 | 暂不深入分析 | P2 |

说明：

协议支持分为解析支持和排错分析支持。解析支持不代表已经实现完整故障诊断能力。

## 4. 首期异常检测范围

### 4.1 TCP 异常

- TCP_SYN_RETRANSMISSION
- TCP_DATA_RETRANSMISSION
- TCP_FAST_RETRANSMISSION
- TCP_DUPLICATE_ACK
- TCP_OUT_OF_ORDER
- TCP_ZERO_WINDOW
- TCP_WINDOW_FULL
- TCP_RESET
- TCP_HANDSHAKE_INCOMPLETE
- TCP_CONNECTION_TIMEOUT

### 4.2 DNS 异常

- DNS_QUERY_TIMEOUT
- DNS_NXDOMAIN
- DNS_SERVFAIL
- DNS_RETRY
- DNS_RESPONSE_UNMATCHED
- DNS_SLOW_RESPONSE

### 4.3 TLS 异常

- TLS_HANDSHAKE_TIMEOUT
- TLS_HANDSHAKE_INCOMPLETE
- TLS_ALERT
- TLS_NEGOTIATION_FAILURE

### 4.4 HTTP 异常

- HTTP_SERVER_ERROR
- HTTP_CLIENT_ERROR
- HTTP_REQUEST_TIMEOUT
- HTTP_RESPONSE_UNMATCHED
- HTTP_SLOW_RESPONSE

### 4.5 性能异常

- HIGH_TCP_RETRANSMISSION_RATE
- HIGH_RTT
- LOW_THROUGHPUT
- ZERO_WINDOW_PERSISTENCE
- LONG_IDLE_INTERVAL

所有异常检测必须具有检测规则版本、证据引用和检测限制。

## 5. 首期 MCP Tools

首期实现以下 12 个工具：

| 编号 | Tool | MVP |
|---|---|---|
| T01 | capture_get_info | 必须 |
| T02 | packet_list | 必须 |
| T03 | packet_get_detail | 必须 |
| T04 | packet_search | 必须 |
| T05 | traffic_get_statistics | 必须 |
| T06 | flow_analyze | 必须 |
| T07 | session_analyze | 必须 |
| T08 | task_get_status | 必须 |
| T09 | task_cancel | 必须 |
| T10 | anomaly_detect | 必须 |
| T11 | troubleshooting_analyze | 必须 |
| T12 | evidence_get | 必须 |

第二阶段再考虑：

- protocol_analyze
- timeline_get
- troubleshooting_report_get

说明：

时间线和报告不应因此从 MVP 排除。它们必须作为 `troubleshooting_analyze` 的结构化分析结果组成部分交付；第二阶段再将其独立为 MCP Tools。

## 6. MVP 核心领域模型

必须实现：

### 6.1 基础领域模型

- Capture
- Packet
- Flow
- TransportSession
- ApplicationSession
- ProtocolExchange
- AnalysisTask
- AnalysisResult

### 6.2 排错领域模型

- Anomaly
- DetectionRule
- Evidence
- FaultHypothesis
- FaultFinding
- TimelineEvent
- TroubleshootingReport

### 6.3 核心关系

1. Capture 包含 Packet。
2. Packet 关联 Flow。
3. Flow 可以包含 TransportSession。
4. TransportSession 可以承载 ApplicationSession。
5. ApplicationSession 可以包含多个 ProtocolExchange。
6. AnalysisTask 产生 AnalysisResult。
7. AnalysisResult 包含 Anomaly。
8. Anomaly 关联 Evidence。
9. FaultHypothesis 关联支持证据和反证。
10. FaultFinding 关联 Anomaly、FaultHypothesis 和 Evidence。
11. TroubleshootingReport 汇总 TimelineEvent、FaultFinding 和 Evidence。

实际关联基数必须考虑 HTTP/2 等多路复用协议。

## 7. 故障诊断输出要求

每次综合排错至少输出：

### 7.1 基本信息

- 捕获文件标识。
- 捕获时间范围。
- 数据包数量。
- 分析时间。
- 分析版本。
- 实际分析范围。

### 7.2 故障摘要

- 发现的主要问题。
- 受影响的通信对象。
- 故障发生时间。
- 严重程度。

### 7.3 异常列表

每项异常包括：

- anomaly_id
- anomaly_type
- severity
- first_seen
- last_seen
- affected_flow
- evidence_references
- detection_rule

### 7.4 故障假设

每项假设包括：

- hypothesis_id
- description
- fault_domain
- supporting_evidence
- contradicting_evidence
- verification_status
- confidence
- limitations

### 7.5 排错建议

建议必须与已发现的异常和证据相关联。

不得将没有证据支持的猜测描述为确定性根因。

### 7.6 数据充分性

报告必须明确：

- 是否存在捕获截断。
- 是否存在捕获范围不足。
- 是否存在非对称流量。
- 是否存在加密导致的可见性限制。
- 是否有请求或响应缺失。
- 哪些结论无法由当前 PCAP 证明。

## 8. MVP 验收标准

### 8.1 文件处理

- 能读取有效 PCAP。
- 能读取有效 PCAPNG。
- 能处理大于可用内存的数据文件。
- 能识别无效文件。
- 能识别解析失败。
- 能报告捕获时间范围和数据包数量。

### 8.2 TCP 分析

- 能重建双向 Flow。
- 能识别正常 TCP 三次握手。
- 能识别未完成握手。
- 能检测 SYN 重传。
- 能检测 TCP RST。
- 能识别零窗口。
- 能提供 RTT 估算。
- 能提供可复核的数据包证据。

### 8.3 DNS 分析

- 能关联正常 DNS 请求和响应。
- 能识别 NXDOMAIN。
- 能识别 SERVFAIL。
- 能检测超时和重复查询。
- 能计算请求响应耗时。

### 8.4 TLS 分析

- 能识别 TLS 握手消息。
- 能关联可见握手过程。
- 能识别可见 Alert。
- 能识别握手中断。
- 能说明加密和捕获范围限制。

### 8.5 HTTP 分析

- 能识别 HTTP/1.x 请求与响应。
- 能关联请求和响应。
- 能统计 HTTP 状态码。
- 能识别 5xx。
- 能计算请求耗时。

### 8.6 综合排错

- 能输出异常清单。
- 能生成故障假设。
- 能关联证据和反证。
- 能输出故障时间线。
- 能生成结构化排错报告。
- 能明确报告无法确认的事项。

### 8.7 MCP

- 所有首期 Tools 可以正常调用。
- 参数错误能够返回结构化错误。
- 长任务支持状态查询。
- 任务支持取消。
- 结果支持分页或限制大小。
- stdout 不输出非 MCP 内容。
- 日志输出到 stderr。

## 9. 首期不包含的能力

以下能力明确不进入 MVP：

1. 完整 Wireshark GUI。
2. 实时网络抓包。
3. 网络设备主动探测。
4. 主动端口扫描。
5. 自动修改网络配置。
6. 自动执行系统修复。
7. 完整网络拓扑发现。
8. 完整 HTTP/2 和 HTTP/3 诊断。
9. 全部数据库及中间件协议专项分析。
10. 基于机器学习的流量分类。
11. 跨多个独立 PCAP 的自动关联。
12. 企业级分布式分析平台。

MVP 只对输入 PCAP 中可观察到的数据负责。

## 10. 关键质量要求

| 维度 | 要求 |
|---|---|
| 正确性 | 分析结果必须有明确计算规则 |
| 可追溯性 | 异常和结论必须关联证据 |
| 完整性 | 必须声明分析覆盖范围 |
| 可重复性 | 相同输入和规则版本应得到一致的确定性结果 |
| 性能 | 支持流式处理和背压 |
| 安全性 | 禁止任意命令执行 |
| 可维护性 | 规则和协议分析模块可独立演进 |
| 可测试性 | 使用固定 PCAP 样本建立回归测试 |

## 11. MVP 完成判定

MVP 完成必须同时满足：

1. 文件处理验收通过。
2. TCP、DNS、TLS、HTTP 核心场景验收通过。
3. 异常检测结果具备证据。
4. 综合排错可以完成端到端分析。
5. MCP Tools 正常工作。
6. 大文件和取消场景通过测试。
7. 分析结果明确表达限制和不确定性。

不能仅以工程能够编译、MCP 服务能够启动作为 MVP 完成标准。

---

**范围冻结原则：**

MVP 期间不随意增加协议和工具数量。只有在现有场景无法满足、且需求有明确依据时，才允许调整范围。