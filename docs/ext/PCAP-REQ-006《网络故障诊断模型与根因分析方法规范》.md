# PCAP-REQ-006《网络故障诊断模型与根因分析方法规范》

- **规范编号**：PCAP-REQ-006
- **规范名称**：网络故障诊断模型与根因分析方法规范
- **所属系列**：PCAP-REQ 网络排错需求与能力规范
- **版本**：1.0
- **状态**：设计基线
- **适用产品**：Rust TShark PCAP Troubleshooting MCP Server

---

## 1. 规范目标

### 1.1 建设目标

建立从网络异常到故障定位的统一诊断模型，使系统能够：

1. 将多个异常关联为具有因果可能性的故障事件。
2. 根据协议交互过程识别故障发生阶段。
3. 生成多个可竞争的故障假设。
4. 使用 PCAP 证据验证或削弱故障假设。
5. 评估证据完整性、可靠性与诊断置信度。
6. 输出可解释、可追溯、可复核的故障定位结论。
7. 在证据不足时明确给出不可判定结果。

### 1.2 设计原则

| 原则 | 说明 |
|---|---|
| Evidence First | 诊断结论必须有证据支撑 |
| Hypothesis Driven | 先建立假设，再进行验证 |
| Multi-cause | 允许多个故障原因并存 |
| Negative Evidence | 记录反证与不支持信息 |
| Uncertainty Aware | 不确定性必须显式表达 |
| Capture Aware | 考虑抓包位置、丢包和观察范围 |
| Explainable | 每个结论必须可以解释 |
| Non-deterministic Boundary | 不将启发式判断包装为确定性事实 |

---

## 2. 故障诊断层次

定义四个诊断层次。

| 层次 | 名称 | 输入 | 输出 |
|---|---|---|---|
| D1 | 异常识别 | ProtocolObservation、BehaviorObservation | Anomaly |
| D2 | 异常关联 | 多个 Anomaly、TimelineEvent | FaultEvent |
| D3 | 假设评估 | FaultEvent、Evidence | FaultHypothesis |
| D4 | 故障定位 | Hypothesis、SupportingEvidence、ContradictingEvidence | FaultFinding |

D1 的检测规则由 PCAP-REQ-005 定义。本规范主要约束 D2、D3、D4。

### 2.1 诊断处理流程

```mermaid
flowchart TD
    A[Protocol Facts] --> B[Behavior Reconstruction]
    B --> C[Anomaly Detection]
    C --> D[Anomaly Correlation]
    D --> E[Fault Event]
    E --> F[Hypothesis Generation]
    F --> G[Evidence Evaluation]
    G --> H{Evidence Sufficient?}
    H -->|Yes| I[Fault Finding]
    H -->|No| J[Indeterminate Finding]
    I --> K[Troubleshooting Report]
    J --> K
```

---

## 3. 故障分类模型

### 3.1 故障分类维度

故障分类采用多维分类，不将故障原因、表现和位置混为一个分类体系。

#### 3.1.1 故障表现

| 分类编码 | 名称 | 说明 |
|---|---|---|
| CONN_FAILURE | 连接失败 | 无法建立连接 |
| CONN_RESET | 连接重置 | 连接被重置 |
| REQUEST_TIMEOUT | 请求超时 | 请求未在预期时间内完成 |
| RESPONSE_TIMEOUT | 响应超时 | 未观察到对应响应 |
| DNS_FAILURE | DNS 解析异常 | 域名解析失败 |
| TLS_FAILURE | TLS 握手异常 | TLS 建立失败 |
| HTTP_FAILURE | HTTP 请求异常 | HTTP 交互异常 |
| HIGH_LATENCY | 高延迟 | 交互耗时异常 |
| LOW_THROUGHPUT | 吞吐量不足 | 有效传输速率不足 |
| CONNECTION_DEGRADATION | 连接质量下降 | 重传、窗口或时延异常 |

#### 3.1.2 故障域

| 分类编码 | 名称 | 典型范围 |
|---|---|---|
| CLIENT | 客户端侧 | 客户端协议栈、应用行为 |
| NETWORK | 网络传输域 | 路由、链路、路径传输 |
| FIREWALL | 防火墙与访问控制域 | ACL、状态检测、策略 |
| DNS | 域名解析域 | DNS 客户端、递归解析器、权威服务器 |
| LOAD_BALANCER | 负载均衡域 | 转发、健康检查、会话保持 |
| SERVER | 服务端侧 | 服务监听、协议栈、资源状态 |
| APPLICATION | 应用服务域 | 请求处理、应用逻辑 |
| TLS_INFRASTRUCTURE | TLS 基础设施域 | 证书、密码套件、TLS 配置 |
| UNKNOWN | 未知故障域 | 当前证据不能确定 |

故障域表示可能的责任边界，不代表已经确定具体责任方。

#### 3.1.3 故障原因类别

| 分类编码 | 名称 | 说明 |
|---|---|---|
| CONFIGURATION | 配置错误 | 地址、端口、路由、协议参数等配置异常 |
| RESOURCE | 资源不足 | CPU、内存、连接数、缓冲区等资源限制 |
| REACHABILITY | 网络不可达 | 无法到达目标地址或端口 |
| POLICY_BLOCK | 策略阻断 | 防火墙、ACL 或安全策略阻止 |
| PROTOCOL_MISMATCH | 协议不匹配 | 协议版本或参数协商失败 |
| NAME_RESOLUTION | 名称解析错误 | DNS 返回异常结果 |
| CERTIFICATE | 证书问题 | 证书无效、过期或不受信任 |
| CONGESTION | 网络拥塞 | 传输路径或节点发生拥塞 |
| PACKET_LOSS | 数据传输丢失 | 数据未能成功到达预期接收方 |
| APPLICATION_ERROR | 应用处理错误 | 应用拒绝、处理失败或内部异常 |
| CAPTURE_LIMITATION | 抓包观测限制 | 抓包位置、丢包、截断或过滤导致证据不完整 |
| UNKNOWN | 未知 | 无法确定具体原因 |

注意：

- TCP 重传不能直接确定 PACKET_LOSS。
- RST 不能直接确定 FIREWALL 或 SERVER。
- DNS NXDOMAIN 不一定意味着 DNS 服务器故障。
- HTTP 5xx 不足以证明服务器基础设施故障。
- 未观察到响应不能直接证明响应没有发出。

---

## 4. 故障事件模型

### 4.1 FaultEvent

FaultEvent 是多个异常和行为观察形成的逻辑故障事件。

一个 FaultEvent 可以关联：

- 一个或多个 Anomaly。
- 一个或多个 Flow。
- 一个或多个 TransportSession。
- 一个或多个 ApplicationSession。
- 一个或多个 ProtocolExchange。
- 一个或多个 TimelineEvent。
- 一个或多个 Evidence。

### 4.2 故障事件属性

| 属性 | 类型 | 说明 |
|---|---|---|
| fault_event_id | UUID | 事件标识 |
| capture_id | UUID | 所属抓包 |
| title | String | 事件标题 |
| symptom_type | FaultSymptomType | 故障表现 |
| event_scope | EventScope | 事件范围 |
| first_observed_at | Timestamp | 首次观察时间 |
| last_observed_at | Timestamp | 最后观察时间 |
| affected_flows | Collection | 关联流 |
| anomalies | Collection | 关联异常 |
| timeline_events | Collection | 时间线事件 |
| evidence_refs | Collection | 证据引用 |
| correlation_method | CorrelationMethod | 关联方法 |
| correlation_confidence | Confidence | 关联置信度 |

### 4.3 事件关联规则

允许以下关联方式：

1. 相同五元组及时间邻近。
2. 相同 TCP 会话。
3. DNS 请求与后续目标连接的地址关联。
4. TLS 握手与应用层会话关联。
5. HTTP 请求与响应关联。
6. 相同异常在多个时间窗口内重复出现。
7. 不同连接中出现相同目标地址、端口和异常模式。

关联结果必须记录关联依据。

不得仅凭时间相邻就建立确定性因果关系。

### 4.4 多对多关联

一个异常可以属于多个 FaultEvent，一个 FaultEvent 也可以包含多个异常。

关联关系应保存：

- 关联类型。
- 关联规则。
- 时间距离。
- 共同实体。
- 关联置信度。
- 关联证据。

---

## 5. 故障假设模型

### 5.1 FaultHypothesis

FaultHypothesis 表示一个待验证的可能故障原因。

示例：

- H1：客户端未能连接目标服务端口。
- H2：中间网络设备阻断了 TCP 连接。
- H3：服务端未监听目标端口。
- H4：服务端接受连接后未及时处理请求。
- H5：抓包位置导致返回流量不可见。

多个假设可以同时存在，不要求系统在证据不足时强行选择唯一原因。

### 5.2 假设属性

| 属性 | 类型 | 说明 |
|---|---|---|
| hypothesis_id | UUID | 假设标识 |
| fault_event_id | UUID | 所属故障事件 |
| hypothesis_type | String | 假设类型 |
| fault_domain | FaultDomain | 可能故障域 |
| root_cause_category | RootCauseCategory | 原因类别 |
| description | String | 假设说明 |
| supporting_evidence | Collection | 支持证据 |
| contradicting_evidence | Collection | 反证 |
| missing_evidence | Collection | 缺失证据 |
| assumptions | Collection | 前提假设 |
| confidence | Confidence | 置信度 |
| status | HypothesisStatus | 假设状态 |

### 5.3 假设状态

| 状态 | 说明 |
|---|---|
| PROPOSED | 已提出 |
| UNDER_EVALUATION | 正在评估 |
| SUPPORTED | 获得支持 |
| WEAKENED | 被反证削弱 |
| REJECTED | 已被证据否定 |
| INCONCLUSIVE | 无法确定 |
| SUPERSEDED | 被更新假设替代 |

状态变化必须保留历史记录和理由。

---

## 6. 证据评估模型

### 6.1 Evidence 类型

| 类型 | 说明 |
|---|---|
| PACKET_EVIDENCE | 原始数据包证据 |
| FIELD_EVIDENCE | 协议字段证据 |
| SEQUENCE_EVIDENCE | TCP 序列与确认关系证据 |
| TIMING_EVIDENCE | 时间间隔与时延证据 |
| FLOW_EVIDENCE | Flow 级别行为证据 |
| SESSION_EVIDENCE | Session 级别行为证据 |
| EXCHANGE_EVIDENCE | 请求响应交互证据 |
| STATISTICAL_EVIDENCE | 统计指标证据 |
| ABSENCE_EVIDENCE | 未观察到预期行为 |
| CAPTURE_QUALITY_EVIDENCE | 抓包质量证据 |

### 6.2 证据方向

| 方向 | 说明 |
|---|---|
| SUPPORTING | 支持假设 |
| CONTRADICTING | 反驳假设 |
| NEUTRAL | 中性信息 |
| CONTEXTUAL | 提供上下文 |

### 6.3 证据可靠性

Evidence 应具有以下属性：

- evidence_id
- evidence_type
- source_refs
- observation_window
- observed_at
- reliability
- completeness
- direction
- description
- limitations

可靠性与完整性必须分开评估。

例如：

- 数据包字段解析正确，但抓包只覆盖单方向：解析可靠性高，证据完整性低。
- TCP 重传事实可靠，但无法确定丢包发生位置：事实可靠，根因解释能力有限。

### 6.4 负面证据

ABSENCE_EVIDENCE 必须定义观察条件：

1. 预期事件是什么。
2. 在什么观察窗口内期待出现。
3. 哪个抓包点应当观察到该事件。
4. 是否具备双向流量。
5. 是否存在过滤、丢包、截断或时间同步问题。

只有在观察条件充分时，未观察到某行为才具有较强的反证意义。

---

## 7. 根因分析方法

### 7.1 方法分类

| 方法 | 用途 | MVP |
|---|---|---|
| Rule-based Diagnosis | 基于规则生成诊断假设 | 必须 |
| Temporal Correlation | 基于时间线关联异常 | 必须 |
| Protocol State Diagnosis | 基于协议状态定位故障阶段 | 必须 |
| Evidence-based Evaluation | 根据证据评估假设 | 必须 |
| Fault Tree Analysis | 故障树分析 | 简化版 |
| Causal Dependency Analysis | 因果依赖分析 | 简化版 |
| Statistical Correlation | 统计相关性分析 | 后续 |
| ML-based Diagnosis | 机器学习根因分析 | 不纳入 MVP |

### 7.2 协议状态诊断

通过协议交互阶段确定异常出现的位置。

TCP 建连：

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: SYN
    S-->>C: SYN-ACK
    C->>S: ACK
```

诊断阶段：

| 观察结果 | 可形成的判断 | 不允许直接得出的结论 |
|---|---|---|
| SYN 未观察到响应 | 连接建立阶段未观察到响应 | 服务端一定宕机 |
| SYN 重传 | SYN 对应确认未及时观察到 | 网络一定丢包 |
| SYN-ACK 已观察到，最终 ACK 未观察到 | 握手未完整观察到 | 客户端一定故障 |
| RST 返回 | 观察到连接重置 | 一定由防火墙发送 |
| 握手成功 | TCP 连接已建立 | 应用服务一定正常 |

DNS 诊断阶段：

```mermaid
flowchart TD
    A[DNS Query] --> B{Response Observed?}
    B -->|No| C[Response Not Observed]
    B -->|Yes| D{Response Code}
    D -->|NOERROR| E[Successful Resolution]
    D -->|NXDOMAIN| F[Name Does Not Exist]
    D -->|SERVFAIL| G[Resolver Processing Failure]
    D -->|Other| H[Other DNS Result]
```

TLS 诊断阶段：

- ClientHello 是否观察到。
- ServerHello 是否观察到。
- 证书消息是否可见。
- Alert 是否观察到。
- 握手是否完成。
- 握手时延是否异常。

必须考虑 TLS 1.3 加密消息的可见性限制。

HTTP 诊断阶段：

- 请求是否完整。
- 响应是否关联。
- 状态码是什么。
- 响应耗时是否异常。
- 是否存在连接关闭、超时或响应不匹配。

必须考虑 HTTP/1.1 持久连接及请求响应复用语义。

### 7.3 故障树

以 TCP 连接失败为例：

```mermaid
flowchart TD
    A[TCP Connection Failure]
    A --> B{SYN Observed?}
    B -->|No| C[No Client SYN Evidence]
    B -->|Yes| D{SYN-ACK Observed?}
    D -->|No| E[No SYN-ACK Evidence]
    D -->|Yes| F{Final ACK Observed?}
    F -->|No| G[Handshake Incomplete]
    F -->|Yes| H[Handshake Completed]
    E --> I[Evaluate Capture Point and Network Domain]
    G --> J[Evaluate Client, Network and Capture Limitations]
    H --> K[Investigate Application Layer]
```

故障树节点应记录：

- 条件表达式。
- 依赖证据。
- 节点类型。
- 逻辑关系（AND / OR）。
- 结论限制。

故障树的叶子节点是候选原因，不应直接被视为最终责任认定。

---

## 8. 置信度模型

### 8.1 置信度与严重程度分离

Severity 描述故障影响程度。

Confidence 描述诊断结论可信程度。

二者不得合并。

| Confidence | 名称 | 说明 |
|---|---|---|
| 0.00–0.19 | VERY_LOW | 证据极弱 |
| 0.20–0.39 | LOW | 证据不足 |
| 0.40–0.59 | MEDIUM | 存在一定支持，但仍有明显不确定性 |
| 0.60–0.79 | HIGH | 多项证据支持，仍存在限制 |
| 0.80–1.00 | VERY_HIGH | 多项可靠、相互独立的证据支持 |

### 8.2 置信度计算约束

MVP 不要求构建具有统计学校准保证的概率模型。

可以使用规则化评分，但必须记录：

- 支持证据数量。
- 反证数量。
- 证据可靠性。
- 证据完整性。
- 证据独立性。
- 观察窗口覆盖度。
- 关键前提是否成立。
- 是否存在替代解释。

不得简单使用：

`confidence = supporting_evidence_count / total_evidence_count`

原因：

- 不同证据的重要程度不同。
- 多条证据可能来自同一个原始数据包。
- 同一异常可能被多个检测规则重复报告。
- 缺少证据不等于反证。
- 相关性不等于因果性。

### 8.3 置信度解释

每个诊断结论必须提供文字解释。

例如：

> 置信度：0.72（HIGH）。客户端 SYN 在观察窗口内出现多次重传，未观察到对应 SYN-ACK。当前抓包仅能证明客户端侧未观察到响应，尚不能区分服务端不可达、中间网络设备阻断或返回路径异常。

数值评分不能替代解释。

---

## 9. 故障定位结果模型

### 9.1 FaultFinding

FaultFinding 是一次诊断的结果对象。

| 属性 | 类型 | 说明 |
|---|---|---|
| finding_id | UUID | 结果标识 |
| fault_event_id | UUID | 关联故障事件 |
| title | String | 诊断标题 |
| symptom | String | 故障表现 |
| fault_domain | FaultDomain | 可能故障域 |
| root_cause_category | RootCauseCategory | 原因类别 |
| conclusion | String | 诊断结论 |
| confidence | Confidence | 置信度 |
| severity | Severity | 严重程度 |
| supporting_evidence | Collection | 支持证据 |
| contradicting_evidence | Collection | 反证 |
| alternative_hypotheses | Collection | 替代假设 |
| limitations | Collection | 诊断限制 |
| recommendations | Collection | 排查建议 |
| status | FindingStatus | 结果状态 |

### 9.2 Finding 状态

| 状态 | 说明 |
|---|---|
| CONFIRMED | 有充分证据支持的诊断结论 |
| PROBABLE | 较可能的故障解释 |
| POSSIBLE | 存在可能性但证据有限 |
| INDETERMINATE | 当前证据无法判定 |
| REJECTED | 已被证据否定 |

PCAP 单点观测通常不能证明完整网络路径上的责任归属。CONFIRMED 应限定为被证据直接支持的事实或诊断范围，不能滥用为最终根因认定。

### 9.3 不可判定机制

遇到以下情况，应允许返回 INDETERMINATE：

- 抓包只覆盖单方向。
- 关键握手报文缺失。
- 抓包开始时间晚于故障开始时间。
- 报文截断导致关键字段不可见。
- 目标协议加密导致信息不可见。
- 无法关联请求与响应。
- 多个假设具有相近证据支持。
- 观察窗口不足。
- 抓包文件存在损坏或明显丢包。

不可判定是有效诊断结果，不是系统执行失败。

---

## 10. 诊断建议模型

### 10.1 Recommendation

排查建议分为：

| 类型 | 说明 |
|---|---|
| VERIFY_CAPTURE | 验证抓包位置与完整性 |
| VERIFY_CLIENT | 检查客户端状态 |
| VERIFY_SERVER | 检查服务端状态 |
| VERIFY_NETWORK | 检查网络路径 |
| VERIFY_FIREWALL | 检查访问控制策略 |
| VERIFY_DNS | 检查 DNS 解析链路 |
| VERIFY_TLS | 检查证书与 TLS 配置 |
| VERIFY_APPLICATION | 检查应用日志与处理耗时 |
| COLLECT_MORE_EVIDENCE | 建议补充采集证据 |

### 10.2 建议要求

每条建议必须包含：

- 建议内容。
- 目标验证对象。
- 建议原因。
- 对应假设。
- 预期获得的证据。
- 优先级。

建议只提供检查和验证步骤，不自动执行网络配置修改。

---

## 11. MCP 应用能力映射

本规范不要求为每个诊断步骤新增 MCP Tool。

MVP 使用既定工具组合：

| MCP Tool | 诊断职责 |
|---|---|
| anomaly_detect | 识别协议异常 |
| flow_analyze | 提供流级行为 |
| session_analyze | 提供会话状态 |
| troubleshooting_analyze | 执行异常关联、假设生成与故障定位 |
| evidence_get | 获取证据详情 |
| capture_get_info | 提供抓包质量和范围信息 |

`troubleshooting_analyze` 是主要诊断入口。

其结果应包含：

- FaultEvent。
- FaultHypothesis。
- FaultFinding。
- EvidenceReference。
- TimelineEvent。
- Recommendation。
- DiagnosticLimitations。

不要求 MVP 增加独立的根因分析 Tool。

---

## 12. MVP 验收标准

| 编号 | 验收项 | 验收要求 |
|---|---|---|
| RCA-001 | 异常关联 | 能将相关异常关联为故障事件 |
| RCA-002 | 多假设生成 | 同一事件允许多个竞争假设 |
| RCA-003 | TCP 故障诊断 | 能识别建连阶段及相关证据 |
| RCA-004 | DNS 故障诊断 | 能识别 DNS 请求响应异常 |
| RCA-005 | TLS 故障诊断 | 能识别可观察到的握手异常 |
| RCA-006 | HTTP 故障诊断 | 能关联请求响应并识别异常 |
| RCA-007 | 证据追溯 | 诊断结论可以追溯到数据包或统计结果 |
| RCA-008 | 反证管理 | 能保存反驳假设的证据 |
| RCA-009 | 置信度解释 | 每个假设具有可解释置信度 |
| RCA-010 | 不可判定 | 证据不足时返回 INDETERMINATE |
| RCA-011 | 抓包限制 | 能展示观察范围和数据完整性限制 |
| RCA-012 | 排查建议 | 能根据诊断结果生成下一步检查建议 |

### 12.1 必须通过的诊断测试场景

1. 客户端 SYN 重传，未观察到 SYN-ACK。
2. TCP 握手完整，但 HTTP 请求没有可关联响应。
3. DNS 返回 NXDOMAIN。
4. DNS 请求超时，但抓包仅覆盖客户端单侧。
5. TLS Alert 导致握手失败。
6. TCP 握手成功，随后出现持续重传和高时延。
7. 服务端返回 HTTP 503。
8. 抓包从 TCP 会话中途开始。
9. 抓包文件存在截断或缺少关键报文。
10. 多个不同故障假设具有相近的证据支持。

---

## 13. 与其他规范的关系

| 规范 | 关系 |
|---|---|
| PCAP-REQ-001 | 整体功能满足性评估依据 |
| PCAP-REQ-002 | 诊断领域对象基础 |
| PCAP-REQ-003 | MCP 工具能力映射 |
| PCAP-REQ-004 | MVP 功能范围与验收边界 |
| PCAP-REQ-005 | 异常检测规则及计算方法 |
| PCAP-REQ-006 | 故障关联、假设评估与根因分析 |

REQ-005 负责回答“观察到了什么异常”。

REQ-006 负责回答“这些异常可能意味着什么，以及证据是否足以支持故障定位”。

两者不得重复定义协议异常检测算法。

---

## 14. 本规范结论

PCAP 系统排错能力必须从异常检测提升到证据驱动的故障诊断。

MVP 应采用：

- 规则驱动的异常关联。
- 协议状态驱动的故障阶段定位。
- 多假设竞争机制。
- 支持证据与反证并存。
- 可解释的置信度评估。
- 明确的不可判定机制。
- 证据驱动的排查建议。

不在 MVP 阶段引入机器学习根因分析、自动网络拓扑推断或自动修复。

本规范完成后，系统已经具备从协议事实、通信行为、异常检测到故障假设和诊断结论的完整设计路径。