# PCAP-SD-014《Integration Testing & Acceptance Engineering 详细技术设计》

- **规范编号**：PCAP-SD-014
- **规范名称**：Integration Testing & Acceptance Engineering 详细技术设计
- **所属产品**：PCAP Troubleshooting MCP Server
- **所属系列**：PCAP Software Design
- **版本**：1.0
- **状态**：设计基线
- **系列定位**：PCAP-SD 详细技术设计最终规范

---

## 1. 设计目标

本规范定义 PCAP Troubleshooting MCP Server 的测试体系、集成测试策略、真实 PCAP 样本管理、端到端排错验证、性能回归、安全回归以及最终验收标准。

测试的核心目标不是验证 MCP Server 能否调用 TShark，而是验证系统能否基于 PCAP 数据形成可信、可追溯、可复核的系统排错结果。

必须验证完整链路：

```text
PCAP / PCAPNG
    ↓
TShark Parsing
    ↓
PacketObservation
    ↓
Flow Reconstruction
    ↓
TransportSession / ApplicationSession
    ↓
ProtocolExchange
    ↓
Anomaly Detection
    ↓
Fault Hypothesis
    ↓
Evidence Evaluation
    ↓
Fault Finding
    ↓
Timeline
    ↓
Troubleshooting Report
```

测试必须能够证明：

1. 数据解析结果符合预期。
2. 通信重建结果符合协议行为。
3. 异常检测结果具有可验证依据。
4. 故障诊断不会将异常直接等同于根因。
5. Evidence 能够追溯到原始 Packet 或派生观察。
6. 捕获数据不足时能够返回 INDETERMINATE。
7. 资源限制不会造成无声的数据丢失。
8. MCP Tool 能够稳定地向 Agent 提供排错能力。

---

## 2. 测试设计原则

### 2.1 需求可追溯

每个测试用例必须关联：

- 需求编号。
- 领域模型。
- 技术设计。
- 对应实现模块。
- 验收标准。

### 2.2 真实数据与合成数据结合

真实 PCAP 用于验证协议兼容性和实际场景。

合成 PCAP 用于精确构造边界条件、异常行为和可重复测试。

### 2.3 协议事实与诊断结论分离验证

必须分别验证：

- Packet Protocol Facts。
- Behavior Reconstruction。
- Anomaly Findings。
- Fault Hypotheses。
- Fault Findings。

不能仅因为最终报告文字看起来合理，就认为分析链路正确。

### 2.4 确定性测试优先

对于同一份 PCAP、同一版本解析引擎和相同配置，核心重建及检测结果应具有确定性。

需要处理时间、并发和随机算法的组件，应明确确定性边界。

### 2.5 失败必须可解释

测试失败应能定位到：

- 输入样本。
- 解析阶段。
- 重建阶段。
- 检测规则。
- 诊断逻辑。
- Evidence 关联。
- MCP 契约。
- 资源限制。

---

## 3. 测试架构

### 3.1 测试分层

| 层次 | 测试类型 | 主要目标 |
|---|---|---|
| L1 | Unit Test | 单模块逻辑正确性 |
| L2 | Component Test | Engine 内部组件协作 |
| L3 | Adapter Integration Test | TShark、文件系统集成 |
| L4 | Pipeline Integration Test | 完整分析阶段集成 |
| L5 | MCP Contract Test | 工具契约与错误行为 |
| L6 | End-to-End Test | 完整系统排错场景 |
| L7 | Non-functional Test | 性能、安全、可靠性 |

### 3.2 测试架构图

```mermaid
flowchart TB
    A["Test Data Repository"]
    B["Unit Tests"]
    C["Component Tests"]
    D["Adapter Integration Tests"]
    E["Pipeline Integration Tests"]
    F["MCP Contract Tests"]
    G["End-to-End Tests"]
    H["Performance / Security Tests"]
    I["Acceptance Evaluation"]

    A --> B
    A --> C
    A --> D
    A --> E
    A --> F
    A --> G
    A --> H

    B --> I
    C --> I
    D --> I
    E --> I
    F --> I
    G --> I
    H --> I
```

### 3.3 测试执行环境

测试环境至少包含：

- Rust Stable Toolchain。
- Cargo Workspace。
- Wireshark/TShark。
- PCAP/PCAPNG 测试样本。
- MCP 测试客户端。
- 临时文件工作目录。
- 结构化日志采集。
- 性能指标采集。

测试必须记录 TShark 版本。

---

## 4. 测试数据体系

### 4.1 测试数据分类

| 数据类型 | 用途 |
|---|---|
| Synthetic PCAP | 构造精确协议行为 |
| Real-world PCAP | 验证真实流量兼容性 |
| Malformed PCAP | 验证异常输入处理 |
| Large PCAP | 验证资源与性能 |
| Partial Capture | 验证不完整捕获场景 |
| One-way Capture | 验证单向抓包限制 |
| Encrypted Traffic | 验证加密协议可见性限制 |

### 4.2 测试样本目录

```text
tests/
├── fixtures/
│   ├── pcap/
│   │   ├── basic/
│   │   ├── tcp/
│   │   ├── dns/
│   │   ├── tls/
│   │   ├── http/
│   │   ├── performance/
│   │   ├── malformed/
│   │   └── large/
│   ├── expected/
│   │   ├── packet/
│   │   ├── flow/
│   │   ├── session/
│   │   ├── exchange/
│   │   ├── anomaly/
│   │   ├── diagnostic/
│   │   └── report/
│   └── manifests/
└── integration/
```

### 4.3 测试样本清单

| 编号 | 样本名称 | 测试目标 |
|---|---|---|
| PCAP-TEST-001 | basic_tcp.pcap | 基础 TCP 通信 |
| PCAP-TEST-002 | tcp_handshake.pcap | TCP 三次握手 |
| PCAP-TEST-003 | tcp_failed_handshake.pcap | TCP 握手失败 |
| PCAP-TEST-004 | tcp_retransmission.pcap | TCP 重传 |
| PCAP-TEST-005 | tcp_duplicate_ack.pcap | Duplicate ACK |
| PCAP-TEST-006 | tcp_zero_window.pcap | Zero Window |
| PCAP-TEST-007 | tcp_reset.pcap | TCP RST |
| PCAP-TEST-008 | dns_normal.pcap | 正常 DNS 请求响应 |
| PCAP-TEST-009 | dns_nxdomain.pcap | NXDOMAIN |
| PCAP-TEST-010 | dns_timeout.pcap | DNS 超时 |
| PCAP-TEST-011 | tls_handshake.pcap | TLS 正常握手 |
| PCAP-TEST-012 | tls_alert.pcap | TLS Alert |
| PCAP-TEST-013 | tls_incomplete.pcap | TLS 握手不完整 |
| PCAP-TEST-014 | http_normal.pcap | HTTP 正常请求响应 |
| PCAP-TEST-015 | http_error.pcap | HTTP 错误响应 |
| PCAP-TEST-016 | http_slow_response.pcap | HTTP 慢响应 |
| PCAP-TEST-017 | mixed_protocol.pcap | 混合协议分析 |
| PCAP-TEST-018 | one_way_capture.pcap | 单向捕获 |
| PCAP-TEST-019 | partial_capture.pcap | 部分捕获 |
| PCAP-TEST-020 | malformed_capture.pcap | 畸形输入 |
| PCAP-TEST-021 | large_capture.pcapng | 大文件性能 |
| PCAP-TEST-022 | high_flow_count.pcap | 高 Flow 数量 |
| PCAP-TEST-023 | http_keepalive.pcap | HTTP/1.1 Keep-Alive |
| PCAP-TEST-024 | encrypted_tls13.pcap | TLS 1.3 可见性限制 |

以上是逻辑样本清单，不代表这些文件已经生成或包含在代码仓库中。

### 4.4 样本元数据

每个样本必须提供 Manifest。

建议字段：

```json
{
  "sample_id": "PCAP-TEST-004",
  "file_name": "tcp_retransmission.pcap",
  "format": "PCAP",
  "description": "TCP retransmission scenario",
  "protocols": ["Ethernet", "IPv4", "TCP"],
  "expected_packets": 12,
  "expected_flows": 1,
  "expected_sessions": 1,
  "expected_anomalies": [
    "TCP_RETRANSMISSION"
  ],
  "expected_diagnostic_status": "INDETERMINATE",
  "sha256": "computed-during-fixture-registration"
}
```

Manifest 中的预期值必须通过样本实际内容核验后确定。

不能根据文件名推断实际协议行为。

### 4.5 测试数据管理

测试样本必须：

- 有明确来源。
- 记录授权和许可信息。
- 记录 SHA-256。
- 避免包含真实敏感凭据。
- 可重复使用。
- 具有明确预期结果。

不允许将生产环境原始 PCAP 未经审查直接提交到公共代码仓库。

---

## 5. Packet Analysis Engine 测试

### 5.1 测试范围

验证：

- Capture Validator。
- Capability Detector。
- Command Builder。
- Process Manager。
- Output Reader。
- Record Parser。
- Packet Normalizer。
- Packet Validator。

### 5.2 核心测试

| 编号 | 测试内容 |
|---|---|
| ITE-PAE-001 | PCAP 文件验证 |
| ITE-PAE-002 | PCAPNG 文件验证 |
| ITE-PAE-003 | TShark 版本探测 |
| ITE-PAE-004 | Fields 输出解析 |
| ITE-PAE-005 | JSON 输出解析 |
| ITE-PAE-006 | EK 输出流式解析 |
| ITE-PAE-007 | 时间戳精度保留 |
| ITE-PAE-008 | 报文长度映射 |
| ITE-PAE-009 | 缺失字段处理 |
| ITE-PAE-010 | 畸形记录隔离 |
| ITE-PAE-011 | TShark 异常退出 |
| ITE-PAE-012 | 取消与进程回收 |
| ITE-PAE-013 | 大文件流式处理 |

### 5.3 验收重点

不同 ParsingMode 输出的 PacketObservation 应遵循统一语义。

不得因为使用 Fields、JSON 或 EK 模式而改变 PacketObservation 的业务含义。

---

## 6. Flow & Session Engine 测试

### 6.1 Flow 测试

验证：

- 五元组识别。
- 双向流归并。
- IPv4 和 IPv6。
- TCP 和 UDP。
- Flow 生命周期。
- Flow 统计。
- Flow 超时。

### 6.2 TransportSession 测试

验证：

- TCP 三次握手。
- TCP 状态迁移。
- FIN 关闭。
- RST 中止。
- 重传。
- 乱序。
- 双向数据流。
- 单向捕获。
- 不完整会话。

### 6.3 ApplicationSession 测试

验证：

- TCP Session 与 ApplicationSession 关联。
- Keep-Alive。
- 请求响应匹配。
- 长连接。
- 应用会话不完整。
- 多路复用扩展关联模型。

### 6.4 测试用例

| 编号 | 测试内容 |
|---|---|
| ITE-FSE-001 | IPv4 Flow 重建 |
| ITE-FSE-002 | IPv6 Flow 重建 |
| ITE-FSE-003 | 双向 Flow 归并 |
| ITE-FSE-004 | TCP TransportSession |
| ITE-FSE-005 | UDP 通信关联 |
| ITE-FSE-006 | TCP 握手状态迁移 |
| ITE-FSE-007 | TCP RST 状态处理 |
| ITE-FSE-008 | TCP FIN 关闭 |
| ITE-FSE-009 | 单向抓包 |
| ITE-FSE-010 | 不完整会话 |
| ITE-FSE-011 | HTTP Keep-Alive |
| ITE-FSE-012 | 高 Flow 数量 |
| ITE-FSE-013 | Session 状态清理 |

---

## 7. Protocol Exchange Reconstruction 测试

### 7.1 测试范围

验证请求响应交互的重建和关联。

### 7.2 DNS

- Query/Response 匹配。
- Transaction ID。
- 请求响应时间。
- Retry。
- NXDOMAIN。
- SERVFAIL。
- 无匹配响应。
- 同 Transaction ID 并发请求的歧义处理。

### 7.3 TLS

- ClientHello。
- ServerHello。
- 握手阶段识别。
- Alert。
- 握手超时。
- 加密握手可见性限制。
- TLS 1.3 信息不完整。

### 7.4 HTTP

- Request/Response。
- Keep-Alive。
- HTTP Error。
- Slow Response。
- Unmatched Response。
- Incomplete Response。
- 请求关联歧义。

### 7.5 测试用例

| 编号 | 测试内容 |
|---|---|
| ITE-PER-001 | DNS 正常交互 |
| ITE-PER-002 | DNS 请求重试 |
| ITE-PER-003 | DNS 无响应 |
| ITE-PER-004 | DNS Transaction ID 歧义 |
| ITE-PER-005 | TLS 正常握手 |
| ITE-PER-006 | TLS Alert |
| ITE-PER-007 | TLS 1.3 可见性限制 |
| ITE-PER-008 | HTTP 请求响应关联 |
| ITE-PER-009 | HTTP Keep-Alive |
| ITE-PER-010 | HTTP Slow Response |
| ITE-PER-011 | HTTP Unmatched Response |
| ITE-PER-012 | 请求响应时间精度 |

---

## 8. Anomaly Detection Engine 测试

### 8.1 规则测试

每条检测规则至少包含：

- Rule ID。
- Rule Version。
- 输入条件。
- 正常样本。
- 异常样本。
- 边界样本。
- 预期 Finding。
- Evidence。
- Severity。
- Confidence。
- 适用限制。

### 8.2 TCP 异常

验证：

- SYN Retransmission。
- Handshake Incomplete。
- Retransmission。
- Fast Retransmission。
- Duplicate ACK。
- Out-of-order。
- RST。
- Zero Window。
- Window Full。

### 8.3 DNS 异常

验证：

- Timeout。
- NXDOMAIN。
- SERVFAIL。
- REFUSED。
- Retry。
- Slow Response。

### 8.4 TLS 异常

验证：

- Handshake Incomplete。
- Handshake Timeout。
- TLS Alert。
- Negotiation Failure。

### 8.5 HTTP 异常

验证：

- Request Timeout。
- Response Incomplete。
- Unmatched Response。
- 4xx。
- 5xx。
- Slow Response。

### 8.6 性能异常

验证：

- High Retransmission Rate。
- High RTT。
- Low Throughput。
- Long Idle Interval。
- Zero-window Persistence。

### 8.7 检测质量测试

必须验证：

1. 同一异常不会被无限重复生成。
2. 不同异常能够正确区分。
3. Severity 与 Confidence 分离。
4. Finding 能关联 Evidence。
5. CounterEvidence 能被保留。
6. 未执行规则不能被标记为未发现异常。
7. 不支持的协议不能被标记为正常。
8. 捕获不完整时能够降低结果质量。

---

## 9. Troubleshooting Intelligence Engine 测试

### 9.1 核心验证目标

验证系统是否能从异常观察形成合理的故障假设，并通过证据评估生成故障定位结论。

### 9.2 诊断测试场景

| 编号 | 场景 | 预期结果 |
|---|---|---|
| ITE-TIE-001 | TCP SYN 无响应 | 生成连接失败假设 |
| ITE-TIE-002 | TCP RST | 识别连接被重置现象 |
| ITE-TIE-003 | TCP 重传 | 生成传输异常假设 |
| ITE-TIE-004 | DNS NXDOMAIN | 识别名称解析失败 |
| ITE-TIE-005 | DNS 超时 | 生成 DNS 交互异常假设 |
| ITE-TIE-006 | TLS Alert | 识别 TLS 握手异常 |
| ITE-TIE-007 | HTTP 5xx | 识别服务端错误响应 |
| ITE-TIE-008 | HTTP 慢响应 | 识别应用响应延迟 |
| ITE-TIE-009 | 单向抓包 | 返回捕获完整性限制 |
| ITE-TIE-010 | 不完整 PCAP | 必要时返回 INDETERMINATE |
| ITE-TIE-011 | 多个竞争假设 | 保留多个候选原因 |
| ITE-TIE-012 | 证据不足 | 不生成确定性根因结论 |

### 9.3 防止错误根因测试

重点测试以下错误推断：

- TCP 重传不直接等于网络丢包。
- SYN 无响应不直接等于服务端故障。
- HTTP 5xx 不直接证明网络故障。
- DNS 超时不直接证明 DNS 服务器宕机。
- TLS Alert 不直接证明证书错误。
- RTT 高不直接证明某个网络节点故障。
- 单向抓包不能证明对端没有响应。

### 9.4 INDETERMINATE 验收

至少覆盖：

1. 报文缺失。
2. 单向捕获。
3. 关键协议字段不可见。
4. 请求响应无法关联。
5. 多个假设无法区分。
6. 证据相互矛盾。
7. 关键分析阶段未完成。

---

## 10. Evidence & Artifact 测试

### 10.1 Evidence 测试

验证：

- Evidence 类型正确。
- Source Reference 正确。
- Packet Reference 可追溯。
- Supporting Evidence 与 CounterEvidence 区分。
- Evidence Quality 正确。
- 派生指标记录计算来源。
- 不存在无来源诊断证据。

### 10.2 Artifact 测试

验证：

- Artifact 类型。
- Artifact 生命周期。
- 内存与临时文件引用。
- 内容完整性。
- 引用计数。
- 过期和清理。
- Task 隔离。

### 10.3 测试用例

| 编号 | 测试内容 |
|---|---|
| ITE-EAM-001 | Packet Evidence 追溯 |
| ITE-EAM-002 | Flow Evidence 追溯 |
| ITE-EAM-003 | Session Evidence 追溯 |
| ITE-EAM-004 | Anomaly Evidence 关联 |
| ITE-EAM-005 | CounterEvidence 关联 |
| ITE-EAM-006 | DerivedMetric 来源验证 |
| ITE-EAM-007 | Artifact 完整性 |
| ITE-EAM-008 | Artifact 生命周期 |
| ITE-EAM-009 | 跨 Task 访问拒绝 |
| ITE-EAM-010 | 临时文件清理 |

---

## 11. Timeline & Report 测试

### 11.1 Timeline 测试

验证：

- 时间顺序。
- 时间精度。
- 事件来源。
- 事件类型。
- 事件关联。
- 不同阶段的事件统一排序。
- 时间不确定性表达。

### 11.2 Report 测试

标准报告至少包含：

1. Executive Summary。
2. Capture Information。
3. Analysis Scope。
4. Overall Assessment。
5. Key Observations。
6. Timeline。
7. Anomalies。
8. Fault Hypotheses。
9. Fault Findings。
10. Evidence Summary。
11. Limitations。
12. Recommendations。
13. Appendix。

### 11.3 报告质量验证

报告不得：

- 将异常直接写成根因。
- 将未知状态写成正常。
- 将未执行规则写成未发现异常。
- 隐藏资源限制。
- 隐藏捕获完整性问题。
- 丢失 Evidence 引用。
- 输出未经脱敏的敏感字段。

### 11.4 测试用例

| 编号 | 测试内容 |
|---|---|
| ITE-TR-001 | Timeline 排序 |
| ITE-TR-002 | 时间精度表达 |
| ITE-TR-003 | 多来源事件合并 |
| ITE-TR-004 | Markdown 报告生成 |
| ITE-TR-005 | JSON 报告生成 |
| ITE-TR-006 | Evidence 引用完整性 |
| ITE-TR-007 | Limitations 输出 |
| ITE-TR-008 | 敏感字段脱敏 |
| ITE-TR-009 | PARTIAL 结果报告 |
| ITE-TR-010 | INDETERMINATE 报告 |

---

## 12. Analysis Orchestration & Task Lifecycle 测试

### 12.1 Stage 流程

验证九个核心 Stage：

| Stage | 验证目标 |
|---|---|
| STG-001 CAPTURE_VALIDATION | 捕获文件验证 |
| STG-002 PACKET_ANALYSIS | 报文解析 |
| STG-003 FLOW_RECONSTRUCTION | Flow 重建 |
| STG-004 SESSION_RECONSTRUCTION | Session 重建 |
| STG-005 PROTOCOL_EXCHANGE | 协议交互重建 |
| STG-006 ANOMALY_DETECTION | 异常检测 |
| STG-007 TROUBLESHOOTING | 故障诊断 |
| STG-008 TIMELINE_BUILDING | 时间线生成 |
| STG-009 REPORT_GENERATION | 报告生成 |

### 12.2 Task 状态测试

验证：

- CREATED。
- QUEUED。
- RUNNING。
- CANCELLING。
- COMPLETED。
- COMPLETED_WITH_WARNINGS。
- PARTIAL。
- FAILED。
- CANCELLED。
- TIMED_OUT。

### 12.3 异常场景

- Stage 失败。
- Stage 超时。
- Task 超时。
- 用户取消。
- TShark 异常退出。
- Artifact 创建失败。
- 内存预算耗尽。
- 磁盘预算耗尽。
- 下游处理速度过慢。
- 服务关闭。

### 12.4 测试用例

| 编号 | 测试内容 |
|---|---|
| ITE-AOE-001 | 完整 Stage 流程 |
| ITE-AOE-002 | Stage 依赖检查 |
| ITE-AOE-003 | Stage 并行执行 |
| ITE-AOE-004 | Stage 失败传播 |
| ITE-AOE-005 | Partial Input 继续执行 |
| ITE-AOE-006 | Task 取消 |
| ITE-AOE-007 | Task 超时 |
| ITE-AOE-008 | Stage Attempt 历史 |
| ITE-AOE-009 | Task 终态不可逆 |
| ITE-AOE-010 | 资源释放 |
| ITE-AOE-011 | 服务关闭过程 |

---

## 13. MCP Contract Testing

### 13.1 MVP Tools

必须覆盖全部 12 个工具。

| 编号 | Tool | 核心测试 |
|---|---|---|
| MCP-001 | capture_get_info | 捕获信息查询 |
| MCP-002 | packet_list | 报文分页 |
| MCP-003 | packet_get_detail | 单包详情 |
| MCP-004 | packet_search | 报文过滤搜索 |
| MCP-005 | traffic_get_statistics | 流量统计 |
| MCP-006 | flow_analyze | Flow 分析 |
| MCP-007 | session_analyze | Session 分析 |
| MCP-008 | task_get_status | Task 状态查询 |
| MCP-009 | task_cancel | Task 取消 |
| MCP-010 | anomaly_detect | 异常检测 |
| MCP-011 | troubleshooting_analyze | 系统排错分析 |
| MCP-012 | evidence_get | 证据查询 |

### 13.2 契约测试

每个 Tool 必须验证：

- Tool 名称。
- Description。
- 输入 Schema。
- 输出 Schema。
- 必填参数。
- 可选参数。
- 参数边界。
- 错误编码。
- 结果分页。
- 大结果截断。
- 取消行为。
- 资源限制行为。

### 13.3 MCP 错误语义

必须区分：

- MCP 协议级错误。
- Tool 参数验证错误。
- 业务分析失败。
- 分析任务未完成。
- 分析结果不完整。
- 诊断状态 INDETERMINATE。

不能将有效的 INDETERMINATE 结果包装成 MCP 调用失败。

### 13.4 Agent 工作流测试

至少验证：

**工作流 A：快速检查**

```text
capture_get_info
    ↓
traffic_get_statistics
    ↓
packet_search
```

**工作流 B：TCP 连接失败**

```text
capture_get_info
    ↓
flow_analyze
    ↓
session_analyze
    ↓
anomaly_detect
    ↓
troubleshooting_analyze
    ↓
evidence_get
```

**工作流 C：DNS 异常**

```text
capture_get_info
    ↓
packet_search
    ↓
anomaly_detect
    ↓
troubleshooting_analyze
    ↓
evidence_get
```

**工作流 D：综合排错**

```text
capture_get_info
    ↓
traffic_get_statistics
    ↓
flow_analyze
    ↓
session_analyze
    ↓
troubleshooting_analyze
    ↓
evidence_get
```

测试 Agent 是否能够根据工具描述理解工具边界，而不是依赖隐藏的业务逻辑。

---

## 14. 端到端排错验收场景

### 14.1 场景一：TCP 连接失败

输入：

- 客户端发送 SYN。
- 未观察到 SYN/ACK。
- 在观察窗口内发生 SYN 重传。

预期：

- 识别 SYN 重传。
- 重建不完整连接状态。
- 生成多个可能故障假设。
- 引用对应 Packet。
- 明确单点抓包不能证明 SYN 是否到达目标。
- 证据不足时返回 INDETERMINATE。

### 14.2 场景二：DNS 名称解析失败

输入：

- DNS Query。
- DNS Response 返回 NXDOMAIN。

预期：

- 匹配请求与响应。
- 识别 NXDOMAIN。
- 输出查询域名及响应信息。
- 说明这是名称解析结果，而不是网络不可达的直接证据。
- 关联原始请求和响应 Packet。

### 14.3 场景三：TLS 握手失败

输入：

- ClientHello。
- 后续出现 TLS Alert 或握手未完成。

预期：

- 识别 TLS 握手异常。
- 区分可观察事实和推测原因。
- 考虑 TLS 版本与加密握手可见性。
- 保留相关 Packet Evidence。
- 不将所有 Alert 直接解释为证书错误。

### 14.4 场景四：HTTP 服务异常

输入：

- HTTP Request。
- HTTP Response 返回 5xx。

预期：

- 正确关联请求响应。
- 识别服务端错误状态码。
- 计算请求响应时间（条件满足时）。
- 说明 PCAP 能证明的只是观察到的 HTTP 响应。
- 不直接将其认定为网络故障。

### 14.5 场景五：网络性能异常

输入：

- 多次 TCP 重传。
- RTT 偏高。
- 吞吐量下降。

预期：

- 计算统计指标。
- 识别性能异常。
- 关联时间线。
- 评估多个可能故障域。
- 说明指标计算范围和捕获限制。
- 不将重传直接等同于链路丢包。

### 14.6 场景六：单向捕获

输入：

- 只有一个方向的报文。

预期：

- 检测捕获方向不完整。
- 降低 Session 和 ProtocolExchange 的完整性。
- 禁止根据缺失的反向报文断言对端未响应。
- 在无法确定时返回 INDETERMINATE。

---

## 15. 性能与压力测试

### 15.1 测试范围

沿用 PCAP-SD-012 的基准数据集和资源预算。

验证：

- 大型 PCAP。
- 高 Flow 数量。
- 高 Session 数量。
- 高异常密度。
- 多任务并发。
- Channel 背压。
- 内存峰值。
- 临时磁盘使用。
- 任务取消延迟。

### 15.2 压力测试

必须覆盖：

1. 最大配置并发 Task。
2. 最大配置 TShark 进程数。
3. 大量短连接。
4. 长时间持续流量。
5. 大量未完成 Session。
6. 大量异常 Finding。
7. 大量 Evidence 引用。
8. 报告生成高负载。

### 15.3 稳定性测试

对固定样本反复运行分析任务，观察：

- 内存是否持续增长。
- 文件句柄是否泄漏。
- 子进程是否残留。
- 临时文件是否积累。
- Task Slot 是否释放。
- Semaphore 是否正常归还。

### 15.4 性能回归

每次修改以下模块后，应运行相关基准测试：

- Packet Normalizer。
- Flow Engine。
- Session Engine。
- Protocol Exchange Engine。
- Anomaly Detection Engine。
- Evidence Manager。
- Artifact Manager。
- Analysis Orchestration。

---

## 16. 安全测试

沿用 PCAP-SD-013。

重点验证：

- 路径穿越。
- 符号链接逃逸。
- Shell 注入。
- Display Filter 非法输入。
- 恶意 PCAP。
- 超大记录。
- TShark 异常退出。
- 资源耗尽。
- 跨 Task Artifact 访问。
- 敏感字段脱敏。
- 日志数据泄漏。
- 临时目录清理。

安全测试不能仅依赖静态代码检查。

---

## 17. 测试自动化

### 17.1 Cargo 测试

```bash
cargo test --workspace
```

### 17.2 分层测试

建议通过集成测试目录和 Cargo Test Target 管理不同测试层。

```text
crates/
├── pcap-domain/
│   └── tests/
├── pcap-application/
│   └── tests/
├── pcap-adapter-tshark/
│   └── tests/
└── pcap-mcp/
    └── tests/

tests/
├── fixtures/
├── integration/
├── e2e/
├── performance/
└── security/
```

### 17.3 CI 测试阶段

```mermaid
flowchart TD
    A["Code Commit"]
    B["Format & Lint"]
    C["Unit Tests"]
    D["Component Tests"]
    E["TShark Integration Tests"]
    F["Pipeline Integration Tests"]
    G["MCP Contract Tests"]
    H["E2E Tests"]
    I["Security & Performance Tests"]
    J["Acceptance Report"]

    A --> B --> C --> D --> E --> F --> G --> H --> I --> J
```

### 17.4 测试执行策略

| 测试类型 | 执行频率 |
|---|---|
| Format / Lint | 每次提交 |
| Unit Test | 每次提交 |
| Component Test | 每次提交 |
| TShark Integration | 每次提交或受控 CI 阶段 |
| E2E | 每次合并 |
| Performance Benchmark | 关键变更及定期回归 |
| Security Test | 每次发布及安全相关变更 |
| Full Acceptance | 发布候选版本 |

### 17.5 测试结果报告

测试报告必须记录：

- Commit ID。
- Rust 版本。
- TShark 版本。
- 操作系统。
- 测试样本版本。
- 测试用例总数。
- 通过数量。
- 失败数量。
- 跳过数量。
- 性能指标。
- 安全测试结果。
- 已知问题。

---

## 18. 系统验收指标

### 18.1 功能验收

| 编号 | 验收要求 |
|---|---|
| ITE-AC-001 | 支持 PCAP 和 PCAPNG |
| ITE-AC-002 | 完成 Packet 解析和标准化 |
| ITE-AC-003 | 完成 Flow 重建 |
| ITE-AC-004 | 完成 TransportSession 重建 |
| ITE-AC-005 | 完成首期协议交互重建 |
| ITE-AC-006 | 实现 MVP 异常检测规则 |
| ITE-AC-007 | 实现故障假设生成 |
| ITE-AC-008 | 支持 Evidence 追溯 |
| ITE-AC-009 | 支持 FaultFinding 和 INDETERMINATE |
| ITE-AC-010 | 支持 Timeline |
| ITE-AC-011 | 支持 Markdown 和 JSON 报告 |
| ITE-AC-012 | 完成 12 个 MVP MCP Tools |

### 18.2 质量验收

| 编号 | 验收要求 |
|---|---|
| ITE-AC-013 | 核心领域逻辑具有单元测试 |
| ITE-AC-014 | 核心 Engine 具有组件测试 |
| ITE-AC-015 | TShark Adapter 具有集成测试 |
| ITE-AC-016 | 核心排错场景具有端到端测试 |
| ITE-AC-017 | 所有诊断结论具备 Evidence 追溯 |
| ITE-AC-018 | 捕获不完整时正确表达限制 |
| ITE-AC-019 | 资源限制不会被隐藏 |
| ITE-AC-020 | 任务取消能够释放资源 |

### 18.3 性能验收

| 编号 | 验收要求 |
|---|---|
| ITE-AC-021 | 大型 PCAP 不发生无界内存增长 |
| ITE-AC-022 | 并发受到资源预算控制 |
| ITE-AC-023 | 大型解析采用流式处理 |
| ITE-AC-024 | 性能基准可重复 |
| ITE-AC-025 | 关键性能回归可识别 |

### 18.4 安全验收

| 编号 | 验收要求 |
|---|---|
| ITE-AC-026 | 不存在任意 Shell 执行入口 |
| ITE-AC-027 | 文件访问具有明确安全边界 |
| ITE-AC-028 | Task 之间的数据隔离有效 |
| ITE-AC-029 | 敏感信息脱敏有效 |
| ITE-AC-030 | 外部进程异常能够隔离 |
| ITE-AC-031 | 关键安全测试通过 |

---

## 19. MVP 验收准入条件

系统只有满足以下条件，才能进入 MVP 验收：

1. Rust Workspace 能够正常构建。
2. TShark 能够被正确探测和调用。
3. PCAP/PCAPNG 基础解析通过。
4. Flow 和 Session 重建通过。
5. DNS、TLS、HTTP/1.x 基础交互重建通过。
6. 核心 TCP、DNS、TLS、HTTP 异常检测通过。
7. 故障假设和 Evidence 关联通过。
8. INDETERMINATE 语义通过。
9. Timeline 和 Report 通过。
10. 12 个 MVP MCP Tools 契约通过。
11. 六类端到端系统排错场景通过。
12. 资源预算与安全测试通过。
13. 关键性能基准已建立。
14. 不存在未解决的阻断级缺陷。

### 19.1 缺陷等级

| 等级 | 定义 | 验收要求 |
|---|---|---|
| P0 | 数据泄露、任意命令执行、核心服务不可用 | 不允许遗留 |
| P1 | 核心排错结果错误、证据链断裂、严重资源泄漏 | 不允许遗留 |
| P2 | 非核心功能异常或明显质量缺陷 | 需要评估并形成处置计划 |
| P3 | 文档、提示信息或轻微体验问题 | 可纳入后续迭代 |

---

## 20. 技术决策

| 编号 | 决策 | 说明 |
|---|---|---|
| SD-181 | 分层测试体系 | 单元、组件、集成、端到端分层 |
| SD-182 | 测试需求可追溯 | 测试关联设计与验收 |
| SD-183 | 真实与合成样本结合 | 同时保证真实性和确定性 |
| SD-184 | PCAP Manifest | 样本及预期结果可管理 |
| SD-185 | Packet Engine 集成测试 | 验证解析和标准化 |
| SD-186 | Flow/Session 集成测试 | 验证通信重建 |
| SD-187 | Protocol Exchange 集成测试 | 验证请求响应重建 |
| SD-188 | Rule-based Detection 测试 | 验证异常规则 |
| SD-189 | Diagnostic Correctness 测试 | 验证假设、证据和不确定性 |
| SD-190 | Evidence Traceability 测试 | 验证诊断结论可追溯 |
| SD-191 | MCP Contract Testing | 验证工具契约 |
| SD-192 | End-to-End Troubleshooting Testing | 验证真实排错工作流 |
| SD-193 | Performance Regression Testing | 验证性能稳定性 |
| SD-194 | Security Regression Testing | 验证安全边界 |
| SD-195 | Acceptance Gate | 建立 MVP 验收准入条件 |

---

## 21. 本规范明确不包含

1. 自动化生产环境部署平台。
2. 企业级测试管理系统。
3. 分布式性能测试平台。
4. 大规模公共 PCAP 数据集建设。
5. AI 模型准确率评测平台。
6. 独立的持续交付平台。
7. 自动根因正确率的统计保证。
8. 未经证实的跨网络环境通用性能承诺。

---

## 22. PCAP-SD 系列最终收敛

PCAP Software Design 详细技术设计系列至此完成。

| 编号 | 文档名称 | 状态 |
|---|---|---|
| PCAP-SD-001 | 系统排错功能技术架构设计 | 已完成 |
| PCAP-SD-002 | Packet Analysis Engine 详细技术设计 | 已完成 |
| PCAP-SD-003 | Flow & Session Engine 详细技术设计 | 已完成 |
| PCAP-SD-004 | Protocol Exchange Reconstruction Engine 详细技术设计 | 已完成 |
| PCAP-SD-005 | Anomaly Detection Engine 详细技术设计 | 已完成 |
| PCAP-SD-006 | Troubleshooting Intelligence Engine 详细技术设计 | 已完成 |
| PCAP-SD-007 | Timeline & Troubleshooting Report Engine 详细技术设计 | 已完成 |
| PCAP-SD-008 | Analysis Orchestration & Execution Engine 详细技术设计 | 已完成 |
| PCAP-SD-009 | Analysis Task Lifecycle & State Management 详细技术设计 | 已完成 |
| PCAP-SD-010 | MCP Tool Implementation & Interaction Design 详细技术设计 | 已完成 |
| PCAP-SD-011 | Evidence & Artifact Management 详细技术设计 | 已完成 |
| PCAP-SD-012 | Resource Management & Performance Engineering 详细技术设计 | 已完成 |
| PCAP-SD-013 | Security & Reliability Engineering 详细技术设计 | 已完成 |
| PCAP-SD-014 | Integration Testing & Acceptance Engineering 详细技术设计 | 已完成 |

**总计：14 份详细技术设计规范。**

本系列不再增加 SD-015 或其他扩展文档。后续实施过程中发现的问题，优先通过代码实现、测试用例和既有规范修订解决，避免无限扩展规范体系。

---

## 23. 下一阶段：Rust 工程实施

下一阶段不再继续编写架构系列规范，直接进入工程实施。

建议实施顺序：

| 阶段 | 工作内容 | 交付物 |
|---|---|---|
| P0 | Rust Workspace 初始化 | Cargo Workspace |
| P1 | 九个 Crate 骨架 | 工程目录与依赖边界 |
| P2 | Domain 与 Contracts | 领域模型和 DTO |
| P3 | TShark Adapter | 进程管理和解析适配 |
| P4 | Filesystem Adapter | PCAP 文件与 Artifact 管理 |
| P5 | Packet Analysis Engine | PacketObservation Stream |
| P6 | Flow & Session Engine | Flow/Session 重建 |
| P7 | Protocol Exchange Engine | DNS/TLS/HTTP 交互重建 |
| P8 | Anomaly Detection Engine | 异常检测规则 |
| P9 | Troubleshooting Intelligence | 故障假设和定位 |
| P10 | Timeline & Report | 时间线与报告 |
| P11 | Analysis Orchestration | Task/Stage 执行 |
| P12 | MCP Server | 12 个 MVP Tools |
| P13 | 集成测试与验收 | MVP 验收报告 |

工程实施必须遵循已有设计，不得在编码阶段无依据地重新增加 Crate、MCP Tool 或新的分析层。