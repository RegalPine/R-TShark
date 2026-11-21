# PCAP-SD-006《Troubleshooting Intelligence Engine 详细技术设计》

## 1. 文档信息

| 项目 | 内容 |
|---|---|
| 文档编号 | PCAP-SD-006 |
| 文档名称 | Troubleshooting Intelligence Engine 详细技术设计 |
| 所属产品 | PCAP Troubleshooting MCP Server |
| 文档系列 | System Design |
| 版本 | 1.0 |
| 状态 | 正式设计基线 |
| 上游规范 | PCAP-SD-001～PCAP-SD-005 |
| 下游规范 | PCAP-SD-007《Timeline & Troubleshooting Report Engine 详细技术设计》 |

## 2. 设计目标

### 2.1 核心目标

构建基于网络行为和证据的故障诊断引擎，实现：

1. 从异常检测结果中生成故障假设。
2. 将异常现象映射到候选故障域。
3. 建立故障假设与异常、会话、协议交互及原始报文之间的证据关系。
4. 同时评估支持证据和反证。
5. 对多个竞争性故障假设进行比较和排序。
6. 评估诊断可信程度与证据完整性。
7. 在证据充分时形成 FaultFinding。
8. 在证据不足时明确输出 INDETERMINATE。
9. 形成可解释、可复核、可追溯的系统排错结论。

### 2.2 非目标

TIE 不负责：

- 执行主动网络探测。
- 发起 TCP、HTTP、DNS 等测试请求。
- 修改网络设备或应用配置。
- 自动修复网络故障。
- 推断 PCAP 中不存在的网络拓扑。
- 将异常检测结果直接当作故障根因。
- 将启发式评分伪装为统计概率。
- 对多个独立 PCAP 自动进行跨文件关联。
- 使用机器学习模型替代确定性的协议事实和证据链。

## 3. 总体架构

### 3.1 引擎定位

TIE 位于 Anomaly Detection Engine 之后，负责从异常和通信行为中形成故障诊断。

```mermaid
flowchart TD
    A[PacketObservation] --> B[Flow & Session Engine]
    B --> C[Protocol Exchange Reconstruction]
    C --> D[Anomaly Detection Engine]
    D --> E[Anomaly Findings]
    E --> F[Troubleshooting Intelligence Engine]

    B --> F
    C --> F

    F --> G[Fault Hypothesis Generation]
    G --> H[Evidence Collection]
    H --> I[Hypothesis Evaluation]
    I --> J[Hypothesis Ranking]
    J --> K[Fault Finding Evaluation]

    K -->|Evidence Sufficient| L[FaultFinding]
    K -->|Evidence Insufficient| M[INDETERMINATE]

    L --> N[Diagnostic Result]
    M --> N
```

### 3.2 处理分层

| 层级 | 名称 | 主要职责 |
|---|---|---|
| L1 | Diagnostic Context | 构建诊断上下文 |
| L2 | Hypothesis Generation | 生成故障假设 |
| L3 | Evidence Evaluation | 收集并评估证据 |
| L4 | Hypothesis Competition | 竞争性假设比较与排序 |
| L5 | Fault Determination | 故障定位与结论判定 |
| L6 | Diagnostic Explanation | 形成结构化诊断解释 |

### 3.3 组件划分

| 组件 | 职责 |
|---|---|
| Diagnostic Context Builder | 构建诊断输入上下文 |
| Fault Domain Classifier | 确定候选故障域 |
| Hypothesis Generator | 生成候选故障假设 |
| Hypothesis Registry | 管理假设类型及规则 |
| Evidence Collector | 收集相关证据 |
| Evidence Evaluator | 评估支持证据和反证 |
| Hypothesis Scorer | 计算假设评价分数 |
| Hypothesis Ranker | 比较和排序假设 |
| CounterEvidence Analyzer | 识别反证与冲突 |
| Diagnostic Completeness Evaluator | 评估诊断完整性 |
| Fault Finding Evaluator | 判断能否形成故障定位 |
| Diagnostic Result Assembler | 组装最终诊断结果 |

## 4. 领域模型

### 4.1 核心对象

| 对象 | 职责 |
|---|---|
| DiagnosticContext | 一次诊断的完整上下文 |
| FaultDomain | 故障域 |
| FaultHypothesis | 候选故障假设 |
| HypothesisEvidence | 假设与证据的关联 |
| EvidenceAssessment | 证据评价 |
| CounterEvidence | 反证 |
| HypothesisEvaluation | 假设综合评价 |
| HypothesisRanking | 假设排序 |
| FaultFinding | 最终故障定位结论 |
| DiagnosticLimitation | 诊断限制 |
| DiagnosticResult | 完整诊断结果 |

### 4.2 FaultDomain

FaultDomain 表示网络通信过程中可能发生故障的逻辑边界。

建议首期定义：

| 故障域 | 标识 | 说明 |
|---|---|---|
| 客户端 | CLIENT | 客户端协议栈、连接发起行为 |
| 网络路径 | NETWORK_PATH | 两端之间的通信路径及传输行为 |
| DNS | DNS | 名称解析和 DNS 事务 |
| TLS / 安全 | TLS_SECURITY | TLS 握手、证书及安全协商 |
| 服务端 | SERVER | 服务端 TCP 行为和响应行为 |
| 应用层 | APPLICATION | HTTP 等应用协议交互 |
| 捕获质量 | CAPTURE_QUALITY | 抓包缺失、截断、方向不完整等 |
| 未知 | UNKNOWN | 当前证据无法定位的故障域 |

注意：

FaultDomain 是诊断分类，不代表已发现真实设备或基础设施边界。

例如：

- `NETWORK_PATH` 不代表已经识别出具体路由器。
- `SERVER` 不代表已经确认服务器进程异常。
- `CLIENT` 不代表已经证明客户端操作系统存在缺陷。

### 4.3 FaultHypothesis

FaultHypothesis 是一个可以被证据支持、反驳或保持未决的候选故障解释。

核心属性：

| 属性 | 类型 | 说明 |
|---|---|---|
| hypothesis_id | UUID | 假设唯一标识 |
| diagnostic_id | UUID | 所属诊断 |
| hypothesis_type | String | 假设类型 |
| fault_domain | FaultDomain | 候选故障域 |
| title | String | 假设标题 |
| description | String | 假设描述 |
| affected_entity | EntityReference | 受影响实体 |
| generation_method | Enum | 生成方式 |
| status | Enum | 假设状态 |
| priority | Integer | 初始优先级 |
| created_at | Timestamp | 创建时间 |

假设生成方式：

- RULE_BASED
- BEHAVIOR_BASED
- CORRELATION_BASED

MVP 仅要求确定性规则和行为分析，不要求引入 LLM 生成故障假设。

### 4.4 Hypothesis 状态

| 状态 | 说明 |
|---|---|
| GENERATED | 已生成 |
| EVALUATING | 正在评估 |
| SUPPORTED | 有证据支持 |
| WEAKENED | 受到反证削弱 |
| REJECTED | 已被证据排除 |
| INCONCLUSIVE | 当前无法判断 |
| SELECTED | 被选为当前主要解释 |
| SUPERSEDED | 被更新的诊断结果替代 |

状态变化不应覆盖原始评估记录，必须保留评价历史。

### 4.5 EvidenceAssessment

EvidenceAssessment 表示某一证据对某个假设的支持程度。

| 属性 | 类型 | 说明 |
|---|---|---|
| assessment_id | UUID | 评价标识 |
| hypothesis_id | UUID | 目标假设 |
| evidence_id | UUID | 关联证据 |
| assessment_type | Enum | SUPPORT / COUNTER / NEUTRAL |
| relevance | Enum | HIGH / MEDIUM / LOW |
| strength | Enum | STRONG / MODERATE / WEAK |
| explanation | String | 评价理由 |
| evaluator_version | String | 评价器版本 |

EvidenceAssessment 不直接修改 Evidence 本身。

同一个 Evidence 可以支持一个假设，同时反驳另一个假设。

### 4.6 FaultFinding

FaultFinding 表示经过竞争性假设评估后形成的诊断结论。

| 属性 | 类型 | 说明 |
|---|---|---|
| finding_id | UUID | 结论标识 |
| diagnostic_id | UUID | 所属诊断 |
| finding_type | Enum | 结论类型 |
| fault_domain | FaultDomain | 定位故障域 |
| primary_hypothesis_id | UUID | 主要假设 |
| title | String | 结论标题 |
| description | String | 结论描述 |
| confidence_level | Enum | 可信程度 |
| evidence_completeness | Enum | 证据完整程度 |
| limitations | List | 诊断限制 |
| created_at | Timestamp | 创建时间 |

finding_type：

- CONFIRMED_WITHIN_CAPTURE：在当前捕获证据范围内得到充分支持的结论。
- STRONGLY_SUPPORTED：具有较强证据支持，但仍存在重要不确定性。
- INDETERMINATE：无法形成可靠故障定位。

这里的 CONFIRMED_WITHIN_CAPTURE 仅表示结论在当前捕获范围内得到充分证据支持，不代表已经通过独立手段验证现实环境中的根因。

## 5. 诊断上下文构建

### 5.1 DiagnosticContext

每次诊断必须创建独立的 DiagnosticContext。

包含：

```text
DiagnosticContext
├── diagnostic_id
├── capture_reference
├── capture_metadata
├── analysis_scope
├── packet_observations
├── flow_references
├── transport_sessions
├── application_sessions
├── protocol_exchanges
├── anomaly_findings
├── detection_coverage
├── capture_quality
└── diagnostic_limitations
```

### 5.2 诊断范围

诊断范围可以是：

- Capture 全局。
- 单个 Flow。
- 单个 TransportSession。
- 单个 ApplicationSession。
- 单个 ProtocolExchange。
- 指定时间窗口。

诊断结果必须记录其范围，不能将单个会话的结论无条件扩展到整个网络。

### 5.3 输入完整性

上下文构建时必须识别：

1. 是否存在双向通信。
2. 是否存在截断报文。
3. 是否存在时间戳异常。
4. 是否存在缺失的协议层。
5. 是否存在解析失败记录。
6. 是否存在未执行的异常检测规则。
7. 是否存在加密协议的可见性限制。
8. 是否存在无法关联的请求或响应。

任何影响诊断的限制都应进入 DiagnosticLimitation。

## 6. 故障假设生成

### 6.1 生成原则

假设生成必须基于可观察的协议行为、通信状态和异常结果。

禁止仅根据异常名称直接生成根因结论。

例如：

TCP Retransmission 是一种异常观察，不等同于网络链路丢包。

可以生成的候选假设包括：

- 通信路径存在丢包或拥塞。
- 对端响应延迟。
- 对端接收能力受限。
- 抓包点未观察到完整通信。
- 报文重传由其他传输层行为引起。

这些假设必须通过后续证据评价进行区分。

### 6.2 假设生成流程

```mermaid
flowchart TD
    A[Diagnostic Context] --> B[Identify Anomalies]
    B --> C[Extract Behavioral Observations]
    C --> D[Identify Affected Entities]
    D --> E[Match Hypothesis Rules]
    E --> F[Generate Candidate Hypotheses]
    F --> G[Merge Equivalent Hypotheses]
    G --> H[Assign Fault Domains]
    H --> I[Register Hypotheses]
```

### 6.3 假设生成规则

建议采用独立规则定义：

| 规则编号 | 触发条件 | 候选假设 |
|---|---|---|
| HYP-TCP-001 | SYN 重传且未观察到 SYN-ACK | 对端未及时响应或连接路径存在问题 |
| HYP-TCP-002 | 多次数据重传 | 数据传输过程存在异常 |
| HYP-TCP-003 | 持续 Zero Window | 接收端接收能力受限 |
| HYP-TCP-004 | 连接建立后出现 RST | 连接被异常终止 |
| HYP-DNS-001 | DNS 请求无匹配响应 | DNS 响应不可观察或事务未完成 |
| HYP-DNS-002 | DNS 返回 SERVFAIL | DNS 解析服务处理失败 |
| HYP-TLS-001 | TLS 握手未完成 | TLS 协商过程失败或中断 |
| HYP-HTTP-001 | HTTP 请求无响应 | 应用响应未在观察范围内出现 |
| HYP-HTTP-002 | HTTP 5xx | 服务端或上游处理出现错误 |
| HYP-CAP-001 | 单向抓包 | 当前证据可能不足以定位通信故障 |

以上均为候选解释，不是自动成立的故障结论。

### 6.4 假设合并

不同异常可能指向同一个潜在问题。

例如：

- SYN 重传。
- 连接建立超时。
- HTTP 请求未出现。

可能共同指向连接建立阶段异常。

假设合并需要同时满足：

1. 受影响实体一致或存在明确关联。
2. 时间范围具有合理重叠关系。
3. 假设类型兼容。
4. 不会丢失不同故障域之间的重要区别。

合并后保留原始异常与假设来源。

## 7. 证据收集与评价

### 7.1 Evidence 来源

TIE 复用 Anomaly Detection Engine 的 Evidence 对象，并允许补充诊断级证据引用。

证据类型：

| 类型 | 来源 |
|---|---|
| PACKET_REFERENCE | 原始报文 |
| FLOW_REFERENCE | 网络流 |
| TRANSPORT_SESSION | 传输会话 |
| APPLICATION_SESSION | 应用会话 |
| PROTOCOL_EXCHANGE | 协议交互 |
| ANOMALY_FINDING | 异常发现 |
| DERIVED_METRIC | 派生统计指标 |
| CAPTURE_QUALITY | 捕获质量信息 |

证据必须能追溯到原始报文或明确的数据处理结果。

### 7.2 支持证据

支持证据表明观察结果与某个故障假设相符。

例如：

假设：接收端接收能力受限。

支持证据：

- 接收窗口持续下降。
- 出现 Zero Window。
- 后续发送端停止发送新数据。
- 接收窗口长时间未恢复。

### 7.3 反证

反证用于削弱或排除某个假设。

例如：

假设：DNS 服务端没有响应。

可能的反证：

- 已观察到对应 DNS 响应。
- 响应时间在正常观察范围内。
- 请求与响应能够完成事务关联。

反证必须与具体假设关联，不允许仅根据某个异常不存在就排除所有相关假设。

### 7.4 证据相关性

证据评价维度：

| 维度 | 说明 |
|---|---|
| Relevance | 是否与目标假设相关 |
| Strength | 对假设的支持或反驳力度 |
| Directness | 是直接观察还是间接推导 |
| Completeness | 证据是否完整 |
| Reliability | 数据本身是否可靠 |
| Independence | 是否与其他证据存在重复依赖 |

### 7.5 证据权重

MVP 采用规则化评分，不采用未经校准的概率模型。

建议：

| 等级 | 基础权重 |
|---|---:|
| STRONG | 3 |
| MODERATE | 2 |
| WEAK | 1 |

评价结果：

```text
support_score =
    Σ(support_evidence_weight × relevance_factor)

counter_score =
    Σ(counter_evidence_weight × relevance_factor)
```

其中：

```text
relevance_factor:
    HIGH   = 1.0
    MEDIUM = 0.6
    LOW    = 0.3
```

最终：

```text
net_score = support_score - counter_score
```

重要约束：

1. 评分仅用于同一诊断范围内的假设比较。
2. 相同源头的重复证据不得重复累加。
3. 派生指标与其原始报文证据存在依赖关系时，应避免重复计权。
4. 缺失证据不能自动作为反证。
5. 分数不是故障发生概率。
6. 评分结果必须保留各项证据贡献明细。

## 8. 多假设竞争与排序

### 8.1 设计目标

同一异常现象可能存在多种解释。

例如 TCP 重传可能来自：

- 网络路径丢包。
- 网络拥塞。
- 对端接收处理延迟。
- 报文捕获不完整。
- 重传判定中的观察歧义。

因此系统必须保留竞争性假设，而不是直接选择第一个匹配规则。

### 8.2 HypothesisEvaluation

评价属性：

| 属性 | 说明 |
|---|---|
| hypothesis_id | 假设标识 |
| support_score | 支持证据分数 |
| counter_score | 反证分数 |
| net_score | 净评分 |
| direct_evidence_count | 直接证据数量 |
| counter_evidence_count | 反证数量 |
| evidence_completeness | 证据完整度 |
| unresolved_questions | 未解决问题 |
| evaluation_status | 评价状态 |

### 8.3 排序维度

建议按以下维度进行比较：

1. 证据直接性。
2. 支持证据强度。
3. 反证强度。
4. 证据完整性。
5. 对异常现象的解释覆盖程度。
6. 与观察行为的一致程度。

不能仅依据 net_score 排序。

### 8.4 排序结果

```text
HypothesisRanking
├── diagnostic_id
├── ranked_hypotheses
│   ├── hypothesis_id
│   ├── rank
│   ├── evaluation
│   └── selection_status
└── ranking_explanation
```

当多个假设的评价结果接近，必须保留并列或竞争关系。

不得为了产生单一答案而强行确定根因。

## 9. 可信程度与诊断完整性

### 9.1 ConfidenceLevel

建议采用：

| 等级 | 说明 |
|---|---|
| HIGH | 多项可靠证据相互印证，关键反证已处理 |
| MEDIUM | 存在明确支持证据，但仍有重要不确定性 |
| LOW | 只有有限或间接证据 |
| UNASSESSABLE | 当前证据无法合理评价 |

ConfidenceLevel 表示证据支持程度，不表示统计学意义上的概率。

### 9.2 EvidenceCompleteness

| 等级 | 说明 |
|---|---|
| COMPLETE | 关键通信阶段和相关方向均有足够观察 |
| PARTIAL | 部分关键阶段或方向缺失 |
| INSUFFICIENT | 缺少形成诊断所需的核心证据 |
| UNKNOWN | 无法评价完整性 |

### 9.3 诊断限制

以下情况必须影响置信程度：

- 只有单向报文。
- 抓包从通信中途开始。
- 抓包在关键响应前结束。
- 存在报文截断。
- 时间戳质量不足。
- 存在明显报文缺失或解析失败。
- TLS 加密导致应用层内容不可见。
- 请求和响应无法可靠关联。

不得将捕获不完整直接解释为网络通信失败。

## 10. 故障定位与结论判定

### 10.1 FaultFinding 形成条件

形成有效 FaultFinding 必须满足：

1. 至少存在一个具有明确依据的候选假设。
2. 存在能够追溯的支持证据。
3. 关键反证已经评价。
4. 诊断范围明确。
5. 证据质量达到要求。
6. 不存在足以推翻主要结论的未解决冲突。
7. 结论的表达范围没有超出观察范围。

### 10.2 判定策略

```mermaid
flowchart TD
    A[Hypothesis Evaluation] --> B{Evidence Available?}
    B -->|No| X[INDETERMINATE]
    B -->|Yes| C{Direct Evidence?}
    C -->|No| D{Multiple Independent Supporting Observations?}
    D -->|No| X
    D -->|Yes| E{Critical Counter Evidence?}
    C -->|Yes| E
    E -->|Yes| F[Reevaluate Competing Hypotheses]
    E -->|No| G{Capture Quality Sufficient?}
    F --> G
    G -->|No| X
    G -->|Yes| H{Conclusion Threshold Met?}
    H -->|No| X
    H -->|Yes| I[Create FaultFinding]
```

### 10.3 INDETERMINATE

以下情况必须支持 INDETERMINATE：

- 关键报文缺失。
- 只有单向抓包且缺少必要响应证据。
- 多个假设无法有效区分。
- 主要证据之间存在无法解释的冲突。
- 观察到异常但无法定位故障域。
- 证据只支持现象，不能支持根因。
- 加密或协议不可见性导致关键交互无法确认。

INDETERMINATE 不是分析失败，而是符合证据边界的诊断结果。

### 10.4 结论范围

必须区分以下表达：

| 表达 | 含义 |
|---|---|
| 观察到连接超时 | 现象事实 |
| 连接建立阶段未完成 | 行为结论 |
| 客户端 SYN 未观察到对应响应 | 捕获范围内的协议事实 |
| 对端未响应是候选原因 | 故障假设 |
| 当前证据支持连接建立阶段存在异常 | 诊断结论 |
| 已确认某台路由器丢包 | 需要额外证据，不能仅凭普通 PCAP 推断 |

## 11. 典型故障诊断场景

### 11.1 TCP 连接失败

输入：

- SYN 重传。
- 未观察到 SYN-ACK。
- 连接建立超时。

候选假设：

1. 服务端未响应连接请求。
2. 通信路径存在丢包或过滤。
3. 抓包点无法观察到返回方向。
4. 捕获开始时间或结束时间不完整。

诊断策略：

- 检查双向捕获情况。
- 检查 SYN 重传时间间隔。
- 检查是否存在其他同目标连接。
- 检查是否存在 ICMP 错误。
- 检查捕获质量。

如果只有客户端方向的报文，不能确认服务端没有收到 SYN。

### 11.2 DNS 查询异常

输入：

- DNS Query。
- 未观察到匹配 Response。

候选假设：

1. DNS 响应未返回。
2. DNS 响应在抓包点不可见。
3. DNS 事务关联失败。
4. 捕获窗口不完整。

如果观察到 SERVFAIL，则应优先形成 DNS 服务处理失败的诊断假设，而不是简单归类为网络丢包。

### 11.3 TLS 握手失败

输入：

- ClientHello。
- 未观察到完整握手过程。

候选假设：

1. TLS 协商未完成。
2. 服务端未及时响应。
3. TLS Alert 导致协商中断。
4. 加密协议可见性限制。
5. 抓包不完整。

如果 TLS 1.3 后续握手消息不可见，不得仅凭缺少明文握手字段认定握手失败。

### 11.4 HTTP 请求超时

输入：

- HTTP Request。
- 未观察到匹配 Response。

候选假设：

1. 应用响应延迟。
2. 服务端未完成请求处理。
3. TCP 传输异常影响请求交付。
4. 请求响应关联失败。
5. 捕获窗口不完整。

必须结合 TCP、HTTP 会话和观察时间窗口综合判断。

### 11.5 TCP Zero Window

输入：

- 接收窗口变为零。
- 持续存在 Zero Window。
- 后续出现 Window Update 或连接结束。

候选假设：

1. 接收端暂时无法继续接收数据。
2. 接收端应用消费速度不足。
3. 接收端资源或缓冲区受限。

仅凭 PCAP 不得直接确定具体应用进程或主机资源瓶颈。

## 12. 诊断时间线

TIE 应提供诊断事件的时间顺序，但不负责完整报告排版。

TimelineEvent 最低字段：

| 属性 | 说明 |
|---|---|
| event_id | 事件标识 |
| diagnostic_id | 诊断标识 |
| timestamp | 事件时间 |
| event_type | 事件类型 |
| entity_reference | 关联实体 |
| evidence_references | 证据引用 |
| description | 事件说明 |
| confidence_level | 可信程度 |

事件类型包括：

- CONNECTION_ATTEMPT
- CONNECTION_ESTABLISHED
- CONNECTION_FAILED
- DNS_QUERY
- DNS_RESPONSE
- TLS_HANDSHAKE_STARTED
- TLS_HANDSHAKE_FAILED
- HTTP_REQUEST
- HTTP_RESPONSE
- TCP_RETRANSMISSION
- TCP_ZERO_WINDOW
- CONNECTION_RESET
- ANOMALY_DETECTED
- HYPOTHESIS_GENERATED
- HYPOTHESIS_EVALUATED
- FAULT_FINDING_CREATED

时间线事件必须保留来源，不得把推断事件伪装成原始报文事实。

## 13. 诊断结果模型

### 13.1 DiagnosticResult

```text
DiagnosticResult
├── diagnostic_id
├── analysis_scope
├── overall_status
├── primary_finding
├── fault_findings[]
├── hypotheses[]
├── hypothesis_ranking
├── supporting_evidence[]
├── counter_evidence[]
├── timeline_events[]
├── diagnostic_limitations[]
├── detection_coverage
└── generated_at
```

### 13.2 overall_status

- FAULT_IDENTIFIED
- ANOMALIES_IDENTIFIED
- NO_ANOMALY_OBSERVED
- INDETERMINATE
- PARTIAL_ANALYSIS
- ANALYSIS_FAILED

特别说明：

NO_ANOMALY_OBSERVED 不等于网络没有故障，只表示当前检测范围和规则下未观察到符合条件的异常。

### 13.3 结果解释

诊断结果应包含：

1. 主要观察现象。
2. 影响的通信对象。
3. 候选故障域。
4. 主要故障假设。
5. 支持证据。
6. 反证。
7. 竞争性假设。
8. 诊断可信程度。
9. 捕获质量和分析限制。
10. 后续建议的验证方向。

后续建议可以提出需要进一步检查的证据或开展的外部验证，但不能由 TIE 自动执行主动探测或配置修改。

## 14. 与现有 Crate 的职责分配

继续沿用 PCAP-SD-001 定义的九个 Crate，不新增 Crate。

| Crate | 本次设计中的职责 |
|---|---|
| pcap-mcp-server | 装配和启动 |
| pcap-mcp | 暴露诊断工具 |
| pcap-application | 诊断用例编排 |
| pcap-domain | 假设、证据评价、故障结论领域模型 |
| pcap-ports | 证据查询、诊断策略等抽象 |
| pcap-adapter-tshark | 不直接承担诊断逻辑 |
| pcap-adapter-filesystem | PCAP 文件访问 |
| pcap-infrastructure | 规则注册、评分策略实现、资源管理 |
| pcap-contracts | 诊断输入输出 DTO |

### 14.1 Domain

负责：

- FaultDomain。
- FaultHypothesis。
- EvidenceAssessment。
- HypothesisEvaluation。
- HypothesisRanking。
- FaultFinding。
- DiagnosticResult。

Domain 不依赖 Tokio、rmcp、TShark 或具体序列化实现。

### 14.2 Application

负责：

- 构建 DiagnosticContext。
- 触发假设生成。
- 组织证据收集。
- 执行假设评价。
- 处理竞争性假设。
- 调用结论判定。
- 返回 DiagnosticResult。

### 14.3 Ports

定义：

- AnomalyFindingProvider。
- EvidenceProvider。
- SessionProvider。
- ProtocolExchangeProvider。
- HypothesisRuleProvider。
- DiagnosticPolicyProvider。

### 14.4 Infrastructure

负责规则注册、规则执行支持、评分配置、诊断缓存和资源控制。

不得将诊断业务规则全部放入 Infrastructure。

## 15. MCP 工具边界

MVP 保留现有 12 个 MCP Tools。

其中：

### 15.1 troubleshooting_analyze

负责：

- 创建诊断任务。
- 执行故障假设生成。
- 执行证据评价。
- 比较竞争性假设。
- 形成 FaultFinding 或 INDETERMINATE。
- 返回结构化 DiagnosticResult。

建议输出：

```json
{
  "diagnostic_id": "uuid",
  "overall_status": "INDETERMINATE",
  "primary_finding": null,
  "hypotheses": [],
  "hypothesis_ranking": [],
  "supporting_evidence": [],
  "counter_evidence": [],
  "diagnostic_limitations": [],
  "detection_coverage": {}
}
```

### 15.2 evidence_get

负责按 Evidence ID 获取证据详情及其原始报文引用。

### 15.3 工具边界约束

不为每一种故障类型创建单独 MCP Tool。

故障诊断属于 Application Service 的统一用例，不应由 MCP Handler 直接实现。

报告内容暂时包含在 DiagnosticResult 中。完整时间线和报告呈现将在 PCAP-SD-007 中进一步规范。

## 16. 性能与资源管理

### 16.1 性能要求

- 假设生成必须采用规则索引，避免全量规则逐一匹配。
- 证据收集优先按 Flow、Session、ProtocolExchange 建立关联索引。
- 重复证据必须去重。
- 单次诊断必须具有最大假设数量限制。
- 单个假设必须具有最大证据数量限制。
- 诊断执行必须支持取消和超时。
- 大型 PCAP 不得将全部报文复制到诊断上下文。

### 16.2 资源保护

建议配置：

```toml
[diagnostic]
max_hypotheses = 100
max_evidence_per_hypothesis = 100
max_timeline_events = 10000
max_diagnostic_duration_seconds = 300
max_concurrent_diagnostics = 2
```

以上为初始工程默认值，最终值应通过基准测试调整。

### 16.3 确定性

相同输入、规则版本和诊断配置应产生可重复的诊断结果。

必须记录：

- 规则版本。
- 诊断策略版本。
- 评分配置版本。
- 分析范围。
- 输入数据指纹。
- 引擎版本。

## 17. 错误处理

| 错误 | 处理 |
|---|---|
| CONTEXT_BUILD_FAILED | 诊断上下文构建失败 |
| EVIDENCE_QUERY_FAILED | 证据查询失败 |
| HYPOTHESIS_GENERATION_FAILED | 假设生成失败 |
| EVALUATION_FAILED | 证据评价失败 |
| RANKING_FAILED | 假设排序失败 |
| INSUFFICIENT_EVIDENCE | 证据不足，正常诊断结果 |
| DIAGNOSTIC_TIMEOUT | 诊断超时 |
| DIAGNOSTIC_CANCELLED | 诊断取消 |
| PARTIAL_DIAGNOSTIC | 部分诊断结果 |

INSUFFICIENT_EVIDENCE 不应作为系统内部异常处理，它是合法的业务诊断状态。

## 18. 测试设计

### 18.1 单元测试

| 编号 | 测试内容 |
|---|---|
| TIE-UT-001 | FaultHypothesis 创建 |
| TIE-UT-002 | FaultDomain 分类 |
| TIE-UT-003 | Hypothesis 状态变化 |
| TIE-UT-004 | 支持证据评价 |
| TIE-UT-005 | 反证评价 |
| TIE-UT-006 | 重复证据去重 |
| TIE-UT-007 | 证据权重计算 |
| TIE-UT-008 | 假设排序 |
| TIE-UT-009 | 并列假设处理 |
| TIE-UT-010 | INDETERMINATE 判定 |
| TIE-UT-011 | FaultFinding 创建 |
| TIE-UT-012 | DiagnosticResult 组装 |

### 18.2 场景测试

| 编号 | 场景 | 预期 |
|---|---|---|
| TIE-SC-001 | TCP SYN 重传 | 生成多个竞争性假设 |
| TIE-SC-002 | TCP Zero Window | 识别接收端接收能力受限 |
| TIE-SC-003 | DNS 无响应 | 区分服务未响应和捕获不完整 |
| TIE-SC-004 | DNS SERVFAIL | 形成 DNS 处理失败假设 |
| TIE-SC-005 | TLS Alert | 识别 TLS 协商异常 |
| TIE-SC-006 | HTTP 5xx | 识别应用响应错误 |
| TIE-SC-007 | HTTP 无响应 | 区分应用异常和证据不足 |
| TIE-SC-008 | 单向抓包 | 降低诊断完整度 |
| TIE-SC-009 | 多假设冲突 | 不强制选择单一根因 |
| TIE-SC-010 | 捕获窗口不完整 | 返回 INDETERMINATE |
| TIE-SC-011 | 重复证据 | 不重复累计权重 |
| TIE-SC-012 | 证据充分 | 形成可追溯 FaultFinding |

### 18.3 验收标准

1. 能够根据异常和行为观察生成候选故障假设。
2. 每个假设都能够关联至少一个来源或说明缺少证据的原因。
3. 支持证据和反证能够分别记录。
4. 同一证据能够对不同假设产生不同评价。
5. 重复证据不会无条件重复累计。
6. 能够比较多个竞争性假设。
7. 诊断可信程度与证据完整程度分别表达。
8. 不能确认根因时能够返回 INDETERMINATE。
9. 所有诊断结论均可追溯至证据。
10. 不得把 TCP 重传直接解释为网络丢包。
11. 不得把未观察到响应直接解释为服务端故障。
12. 单向抓包和捕获窗口不完整必须进入诊断限制。
13. 相同输入和规则配置具有确定性。
14. 不增加新的 Rust Crate。
15. 不增加超出 MVP 范围的 MCP Tools。

## 19. 技术决策记录

| 决策编号 | 决策名称 | 决策内容 |
|---|---|---|
| PCAP-SD-TD-061 | 诊断引擎独立 | 将故障诊断与异常检测分离 |
| PCAP-SD-TD-062 | 假设驱动诊断 | 采用 FaultHypothesis 组织候选根因 |
| PCAP-SD-TD-063 | 故障域模型 | 使用统一 FaultDomain |
| PCAP-SD-TD-064 | 证据独立评价 | Evidence 与 EvidenceAssessment 分离 |
| PCAP-SD-TD-065 | 支持与反证并存 | 同时评价正向和反向证据 |
| PCAP-SD-TD-066 | 多假设竞争 | 不强制只保留一个候选原因 |
| PCAP-SD-TD-067 | 规则化评分 | MVP 不引入概率模型 |
| PCAP-SD-TD-068 | 可信程度独立 | Confidence 与 EvidenceCompleteness 分离 |
| PCAP-SD-TD-069 | 不确定性优先 | 支持 INDETERMINATE |
| PCAP-SD-TD-070 | 结论范围约束 | 诊断结论不得超出 PCAP 观察范围 |
| PCAP-SD-TD-071 | 证据可追溯 | 所有结论可追溯到原始报文或派生结果 |
| PCAP-SD-TD-072 | 捕获质量参与诊断 | 捕获质量影响证据完整度和结论 |
| PCAP-SD-TD-073 | 时间线事件独立 | 诊断事件与原始报文事实分离 |
| PCAP-SD-TD-074 | 不新增 Crate | 沿用现有九个 Crate |
| PCAP-SD-TD-075 | MCP 统一诊断入口 | 使用 troubleshooting_analyze 作为诊断入口 |

## 20. 本规范完成定义

本规范完成后，系统具备从异常检测结果向结构化故障诊断结论转换的技术设计基础。

核心处理链：

```text
PacketObservation
    ↓
Flow / Session Reconstruction
    ↓
Protocol Exchange
    ↓
Anomaly Detection
    ↓
Diagnostic Context
    ↓
Fault Hypothesis Generation
    ↓
Evidence Collection
    ↓
Evidence Evaluation
    ↓
Hypothesis Competition
    ↓
Fault Finding / INDETERMINATE
    ↓
Diagnostic Result
```

本规范不扩展系统产品边界，不引入主动探测和自动修复，不新增 Rust Crate，也不新增独立 MCP Tool。

下一规范：PCAP-SD-007《Timeline & Troubleshooting Report Engine 详细技术设计》。
