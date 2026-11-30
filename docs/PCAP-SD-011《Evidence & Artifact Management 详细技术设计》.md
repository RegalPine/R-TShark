# PCAP-SD-011《Evidence & Artifact Management 详细技术设计》

- **规范编号**：PCAP-SD-011
- **规范名称**：Evidence & Artifact Management 详细技术设计
- **所属产品**：PCAP Troubleshooting MCP Server
- **所属系列**：PCAP Software Design
- **版本**：1.0
- **状态**：设计基线

## 1. 设计目标

本规范定义 PCAP 系统排错过程中的证据（Evidence）与分析产物（AnalysisArtifact）的管理机制。

系统排错不仅需要输出异常和故障判断，还必须能够说明：

- 结论来自哪些原始报文？
- 哪些结论来自跨报文重建？
- 哪些数据是统计计算得到的？
- 哪些证据支持某个故障假设？
- 是否存在反向证据？
- 当前证据是否完整？
- 分析任务完成后，相关证据是否仍然可查询？

本规范建立统一的证据引用、产物登记、来源追踪、生命周期管理和清理机制。

## 2. 核心设计原则

### 2.1 Evidence 与 Artifact 分离

Evidence 是支持分析判断的证据对象。

Artifact 是分析过程中产生、需要被后续阶段使用或查询的数据产物。

两者不能混为一体。

例如：

| 对象 | 类型 | 说明 |
|---|---|---|
| TCP SYN 报文 | Evidence | 原始协议事实 |
| TCP 重传观察 | Evidence | 跨报文行为证据 |
| 重传率 | Evidence | 派生指标证据 |
| PacketObservation Stream | Artifact | 标准化报文产物 |
| Flow Index | Artifact | Flow 重建产物 |
| AnomalyFinding | Artifact | 异常检测产物 |
| TroubleshootingReport | Artifact | 最终分析报告 |

同一个 Artifact 可以被多个 Evidence 引用。

### 2.2 证据不可被结论覆盖

故障假设、异常发现、故障定位结论不能修改或覆盖原始 Evidence。

证据与解释分离，保证结论可复核。

### 2.3 来源必须可追溯

每个 Evidence 必须能够说明：

- 来源类型。
- 来源对象。
- 来源范围。
- 生成方式。
- 生成时间。
- 质量状态。
- 已知限制。

### 2.4 MVP 采用本地资源管理

首期使用内存索引和受控临时文件，不引入数据库、对象存储或分布式 Artifact 服务。

## 3. 领域对象模型

### 3.1 Evidence

Evidence 是用于支持或反驳分析判断的最小可引用证据对象。

建议字段：

| 字段 | 类型 | 说明 |
|---|---|---|
| evidence_id | EvidenceId | 证据标识 |
| capture_id | CaptureId | 所属 Capture |
| task_id | Option<TaskId> | 产生证据的任务 |
| evidence_type | EvidenceType | 证据类型 |
| source_ref | EvidenceSourceRef | 来源引用 |
| observed_at | Option<Timestamp> | 观察时间 |
| description | String | 证据描述 |
| quality | EvidenceQuality | 证据质量 |
| derivation | Option<DerivationInfo> | 派生过程 |
| limitations | Vec<EvidenceLimitation> | 证据限制 |

Evidence 不直接保存完整报文内容，而是优先保存来源引用。

### 3.2 EvidenceType

定义以下类型：

| 类型 | 说明 |
|---|---|
| PACKET_REFERENCE | 原始报文引用 |
| PROTOCOL_OBSERVATION | 协议观察事实 |
| FLOW_OBSERVATION | Flow 行为观察 |
| SESSION_OBSERVATION | Session 行为观察 |
| PROTOCOL_EXCHANGE | 请求响应交互观察 |
| ANOMALY_FINDING | 异常检测结果 |
| DERIVED_METRIC | 派生统计指标 |
| TIMELINE_EVENT | 时间线事件 |
| DIAGNOSTIC_OBSERVATION | 诊断层观察 |

### 3.3 EvidenceSourceRef

来源引用必须带有类型信息。

```rust
pub enum EvidenceSourceRef {
    Packet {
        capture_id: CaptureId,
        packet_number: u64,
    },
    Flow {
        flow_id: FlowId,
    },
    TransportSession {
        session_id: TransportSessionId,
    },
    ApplicationSession {
        session_id: ApplicationSessionId,
    },
    ProtocolExchange {
        exchange_id: ProtocolExchangeId,
    },
    Anomaly {
        anomaly_id: AnomalyId,
    },
    Artifact {
        artifact_id: ArtifactId,
    },
}
```

来源引用必须在当前 Capture 或 Task 上下文中有效。

### 3.4 EvidenceQuality

| 状态 | 含义 |
|---|---|
| COMPLETE | 证据来源和必要字段完整 |
| PARTIAL | 部分来源或字段缺失 |
| LIMITED | 证据受到捕获条件限制 |
| INVALID | 来源不可验证或证据无效 |

INVALID Evidence 不允许作为有效支持证据参与故障结论形成。

### 3.5 EvidenceRole

证据在诊断上下文中的角色：

- SUPPORTING
- COUNTER
- CONTEXTUAL
- NEUTRAL

Evidence 本身不固定角色。同一证据在不同 FaultHypothesis 下可能承担不同角色。

## 4. AnalysisArtifact 模型

### 4.1 Artifact 定义

AnalysisArtifact 是分析阶段生成并向其他阶段或查询接口提供的数据产物。

字段：

| 字段 | 类型 | 说明 |
|---|---|---|
| artifact_id | ArtifactId | 产物标识 |
| task_id | TaskId | 所属任务 |
| capture_id | CaptureId | 所属 Capture |
| artifact_type | ArtifactType | 产物类型 |
| producer_stage | StageId | 生产阶段 |
| producer_version | String | 生产组件版本 |
| storage_ref | ArtifactStorageRef | 存储位置 |
| content_hash | Option<String> | 内容摘要 |
| size_bytes | Option<u64> | 产物大小 |
| created_at | Timestamp | 创建时间 |
| quality | ArtifactQuality | 产物质量 |

### 4.2 ArtifactType

MVP 定义：

| 类型 | 说明 |
|---|---|
| PACKET_OBSERVATION_STREAM | 标准化报文流 |
| PACKET_DETAIL | 报文详细解析 |
| FLOW_INDEX | Flow 索引 |
| SESSION_INDEX | Session 索引 |
| PROTOCOL_EXCHANGE_INDEX | 协议交互索引 |
| ANOMALY_FINDINGS | 异常发现集合 |
| FAULT_HYPOTHESES | 故障假设集合 |
| FAULT_FINDINGS | 故障定位结论 |
| TIMELINE | 排错时间线 |
| TROUBLESHOOTING_REPORT | 排错报告 |
| STATISTICS | 流量统计结果 |

### 4.3 ArtifactStorageRef

```rust
pub enum ArtifactStorageRef {
    Memory {
        key: String,
    },
    TemporaryFile {
        relative_path: String,
    },
}
```

MVP 不暴露任意绝对文件路径。

Artifact 的实际存储由 Infrastructure 层实现。

### 4.4 ArtifactQuality

- COMPLETE
- PARTIAL
- INCOMPLETE
- INVALID

产物质量必须与 Task 状态分开。

例如，Task 可以成功完成，但某个非关键 Artifact 质量为 PARTIAL。

## 5. Evidence 与 Artifact 的关系

```mermaid
flowchart TD
    P["Packet References"]
    O["Protocol Observations"]
    F["Flow / Session"]
    X["Protocol Exchange"]
    A["Anomaly Finding"]
    M["Derived Metrics"]
    E["Evidence"]
    H["Fault Hypothesis"]
    D["Fault Finding"]
    R["Troubleshooting Report"]

    P --> O
    O --> F
    F --> X
    O --> A
    F --> M
    X --> E
    A --> E
    M --> E
    E --> H
    H --> D
    E --> D
    D --> R
```

关系约束：

1. Evidence 可以引用一个或多个 Packet Reference。
2. Evidence 可以引用 Flow、Session 或 ProtocolExchange。
3. Evidence 可以引用 AnomalyFinding。
4. 派生指标必须记录计算来源。
5. FaultHypothesis 必须引用 Evidence。
6. FaultFinding 必须引用支持证据和反证。
7. Report 引用诊断结果，不复制或改写原始证据。

## 6. Evidence 生成机制

### 6.1 原始证据

原始证据来源于 PacketObservation。

例如：

- TCP SYN。
- TCP RST。
- DNS NXDOMAIN。
- TLS Alert。
- HTTP 5xx。

原始证据必须保留 Packet Reference。

### 6.2 行为证据

行为证据来自 Flow、Session 和 ProtocolExchange 重建。

例如：

- TCP 三次握手未完成。
- DNS 请求未匹配到响应。
- HTTP 请求与响应未能关联。
- TLS 握手停滞。

行为证据必须记录所依赖的观察范围。

### 6.3 派生指标证据

派生指标必须记录：

- 指标名称。
- 计算公式或算法版本。
- 输入范围。
- 输入 Evidence 或 Artifact。
- 计算时间。
- 单位。
- 质量和精度。

例如：

```json
{
  "metric": "tcp_retransmission_rate",
  "value": 0.12,
  "unit": "ratio",
  "algorithm_version": "1.0",
  "input_scope": {
    "start_time": "2026-11-21T10:00:00Z",
    "end_time": "2026-11-21T10:05:00Z"
  },
  "limitations": [
    "Retransmission classification may be affected by capture loss."
  ]
}
```

不得把计算结果表达成未经计算的协议事实。

## 7. Evidence 关联与引用管理

### 7.1 Evidence Reference

统一使用 EvidenceId 引用证据。

FaultHypothesis、FaultFinding、TimelineEvent 和 TroubleshootingReport 均使用 EvidenceId。

### 7.2 支持与反证

每个 FaultHypothesis 至少区分：

- supporting_evidence
- counter_evidence
- contextual_evidence

反证不能因为权重较低而从结果中消失。

### 7.3 Evidence 质量约束

以下情况必须降低证据质量或添加限制：

- 单向抓包。
- 报文丢失。
- 时间戳异常。
- Capture 截断。
- 协议解析失败。
- TLS 加密导致内容不可见。
- 关键响应未被捕获。

### 7.4 引用完整性

引用必须验证：

1. Evidence 是否存在。
2. Evidence 是否属于指定 Capture。
3. Evidence 的来源对象是否存在。
4. Artifact 是否可读取。
5. Evidence 是否已失效。

引用失效时应返回明确错误，不允许静默返回空证据。

## 8. Artifact 生命周期

### 8.1 生命周期状态

| 状态 | 说明 |
|---|---|
| CREATED | 产物已创建 |
| AVAILABLE | 可以被读取 |
| IN_USE | 正被执行阶段使用 |
| EXPIRED | 超过保留期限 |
| DELETED | 已删除 |

### 8.2 生命周期流程

```mermaid
stateDiagram-v2
    [*] --> CREATED
    CREATED --> AVAILABLE
    AVAILABLE --> IN_USE
    IN_USE --> AVAILABLE
    AVAILABLE --> EXPIRED
    EXPIRED --> DELETED
```

产物状态由 Artifact Manager 管理。

### 8.3 引用计数

MVP 可以采用内部引用计数，避免在阶段运行时提前删除 Artifact。

引用计数只用于资源生命周期控制，不代表业务证据的重要程度。

### 8.4 删除约束

1. IN_USE 产物不能删除。
2. 被未完成任务引用的产物不能删除。
3. 终态任务进入保留期后才允许清理。
4. 删除前必须释放文件句柄。
5. 删除失败必须记录日志。
6. 删除 Artifact 不得误删原始 PCAP 文件。

## 9. Artifact 存储策略

### 9.1 内存存储

适用于：

- 小型统计结果。
- 少量 Evidence。
- 小型 AnomalyFinding 集合。
- Task 状态快照。
- 小型诊断结果。

### 9.2 临时文件存储

适用于：

- 大型 PacketObservation Stream。
- 大型 Flow/Session 索引。
- 大型时间线。
- 大型分析中间结果。

### 9.3 不采用的存储方案

MVP 不引入：

- PostgreSQL。
- SQLite。
- Redis。
- Kafka。
- S3。
- 分布式对象存储。
- 外部搜索集群。

### 9.4 临时目录隔离

每个 Task 使用独立工作目录：

```text
workspace/
└── tasks/
    └── {task_id}/
        ├── artifacts/
        ├── indexes/
        ├── reports/
        └── temp/
```

要求：

- 目录由系统创建。
- 文件名由系统生成。
- 禁止用户通过参数指定任意 Artifact 路径。
- 防止路径穿越。
- 文件创建采用安全方式。
- 清理仅限于系统管理目录。

## 10. 数据完整性

### 10.1 内容摘要

大型 Artifact 可以计算 SHA-256 内容摘要。

摘要用于：

- 内容完整性验证。
- 重复产物识别。
- 产物损坏检测。

不能将 SHA-256 作为 Artifact 身份标识的唯一依据。

### 10.2 来源版本

Evidence 和 Artifact 必须保留：

- 生产组件版本。
- 规则版本（如适用）。
- 算法版本（如适用）。
- Capture 标识。
- Task 标识。

同一 PCAP 使用不同规则版本分析，产生的异常和证据应能区分。

### 10.3 不可变原则

Evidence 和已发布 Artifact 默认不可变。

如需重新计算：

1. 创建新 Artifact。
2. 创建新 Evidence。
3. 保留旧产物引用。
4. 记录版本关系。

不允许静默覆盖已有证据。

## 11. MCP 接口协作

继续使用既有 MCP Tools，不增加新工具。

### 11.1 evidence_get

负责查询 Evidence。

应支持：

- Evidence 基本信息。
- 来源引用。
- 支持或反证角色（在具体诊断上下文中）。
- Packet References。
- 关联实体。
- 派生算法和限制。

### 11.2 packet_get_detail

负责获取原始报文解析详情。

Evidence 查询不直接返回大量完整报文内容。

### 11.3 troubleshooting_analyze

返回：

- Evidence Summary。
- Supporting Evidence References。
- Counter Evidence References。
- FaultHypothesis。
- FaultFinding。

### 11.4 产物不可用

Artifact 不存在或已经过期时，返回：

- ARTIFACT_NOT_FOUND
- ARTIFACT_EXPIRED
- ARTIFACT_CORRUPTED
- EVIDENCE_REFERENCE_INVALID

不得将不可用产物解释为“没有发现异常”。

## 12. Crate 归属

继续使用既有九个 Crate。

| Crate | 职责 |
|---|---|
| pcap-domain | Evidence、Artifact 领域模型 |
| pcap-ports | EvidenceRepository、ArtifactStore 抽象 |
| pcap-application | Evidence 与 Artifact 生命周期协调 |
| pcap-infrastructure | 内存索引、临时文件存储、清理 |
| pcap-contracts | Evidence DTO、Artifact DTO |
| pcap-mcp | evidence_get Handler |
| pcap-adapter-tshark | 提供原始解析来源 |
| pcap-adapter-filesystem | PCAP 文件和临时文件访问 |
| pcap-mcp-server | 依赖装配 |

禁止在 `pcap-mcp` 中直接实现 Artifact 存储。

## 13. 资源与性能控制

必须配置：

- 单 Task 最大 Artifact 数量。
- 单 Artifact 最大字节数。
- 单 Task 最大临时存储空间。
- 单 Task 最大 Evidence 数量。
- 单个 Finding 最大 Evidence 引用数。
- 最大引用深度。
- Artifact 最大保留时间。
- 临时文件最大数量。

资源耗尽时：

1. 停止创建新的非必要产物。
2. 保留关键诊断产物。
3. 记录资源限制事件。
4. 根据 FailurePolicy 决定阶段继续或失败。
5. 将结果完整度标记为 PARTIAL（如适用）。

不得因清理临时文件而删除仍被运行阶段使用的 Artifact。

## 14. 测试设计

### 14.1 Evidence Tests

| 编号 | 测试内容 |
|---|---|
| EAM-UT-001 | Evidence 创建 |
| EAM-UT-002 | Evidence 来源引用 |
| EAM-UT-003 | Evidence 质量状态 |
| EAM-UT-004 | Supporting/Counter 关联 |
| EAM-UT-005 | 无效 Evidence 拒绝 |
| EAM-UT-006 | Packet Reference 追溯 |
| EAM-UT-007 | 派生指标来源追溯 |

### 14.2 Artifact Tests

| 编号 | 测试内容 |
|---|---|
| EAM-AT-001 | Memory Artifact 创建 |
| EAM-AT-002 | Temporary File Artifact 创建 |
| EAM-AT-003 | Artifact 读取 |
| EAM-AT-004 | Artifact Hash 验证 |
| EAM-AT-005 | 引用计数 |
| EAM-AT-006 | IN_USE 产物禁止删除 |
| EAM-AT-007 | 过期产物清理 |
| EAM-AT-008 | 路径穿越防护 |

### 14.3 Integration Tests

| 编号 | 测试内容 |
|---|---|
| EAM-IT-001 | Packet 到 Evidence 追溯 |
| EAM-IT-002 | Anomaly 到 Evidence 追溯 |
| EAM-IT-003 | FaultFinding 到 Evidence 追溯 |
| EAM-IT-004 | Report 到 Evidence 追溯 |
| EAM-IT-005 | Task 完成后的产物查询 |
| EAM-IT-006 | Task 取消后的资源清理 |
| EAM-IT-007 | Artifact 损坏检测 |
| EAM-IT-008 | Evidence 引用失效处理 |

## 15. 验收标准

| 编号 | 验收要求 |
|---|---|
| EAM-AC-001 | Evidence 与 Artifact 模型分离 |
| EAM-AC-002 | Evidence 来源可追溯 |
| EAM-AC-003 | Supporting 与 Counter Evidence 可区分 |
| EAM-AC-004 | 派生指标保留算法及输入来源 |
| EAM-AC-005 | Artifact 生命周期可管理 |
| EAM-AC-006 | 内存和临时文件两种存储可用 |
| EAM-AC-007 | 运行中产物不会被提前删除 |
| EAM-AC-008 | Artifact 完整性可以验证 |
| EAM-AC-009 | 不可用 Evidence 明确报告 |
| EAM-AC-010 | Task 完成后关键结果可查询 |
| EAM-AC-011 | 临时文件清理安全 |
| EAM-AC-012 | 不引入数据库和分布式存储 |

## 16. 技术决策

| 编号 | 决策 | 说明 |
|---|---|---|
| SD-136 | Evidence 与 Artifact 分离 | 区分证据语义与数据产物 |
| SD-137 | Evidence 引用优先 | 不重复保存完整报文 |
| SD-138 | Evidence 来源类型化 | 支持多类分析对象 |
| SD-139 | Evidence 质量显式化 | 不完整证据不能伪装完整 |
| SD-140 | Supporting 与 Counter 分离 | 支持多假设竞争 |
| SD-141 | Artifact 类型注册 | 统一管理中间产物 |
| SD-142 | Memory 与 Temporary File 双存储 | 适应 MVP 资源需求 |
| SD-143 | Artifact 默认不可变 | 保证历史分析可追溯 |
| SD-144 | 内容摘要完整性校验 | 发现产物损坏 |
| SD-145 | 任务隔离工作目录 | 防止资源与路径混淆 |
| SD-146 | Artifact 生命周期管理 | 防止过早释放 |
| SD-147 | 引用计数仅用于资源控制 | 不混淆业务重要性 |
| SD-148 | 证据查询与报文详情分离 | 避免 MCP 响应过大 |
| SD-149 | 产物清理受任务状态保护 | 避免删除运行中资源 |
| SD-150 | MVP 不引入外部存储 | 保持部署和运维简单 |

## 17. 本规范明确不包含

1. 数据库持久化 Evidence。
2. 跨任务长期证据仓库。
3. 分布式 Artifact 存储。
4. 跨 PCAP 证据关联。
5. 企业级数据血缘平台。
6. 外部对象存储服务。
7. 证据数字签名和第三方公证。
8. 用户自定义 Artifact 存储后端。

## 18. 下一篇规范

**PCAP-SD-012《Resource Management & Performance Engineering 详细技术设计》**

重点设计：

- PCAP 文件和报文处理资源预算。
- TShark 进程与并发控制。
- 内存、CPU、临时磁盘限制。
- 有界流式处理和背压。
- 大文件分析性能。
- 超时和取消传播。
- 资源耗尽降级策略。
- 性能基准与容量验收。

SD-014 完成后，详细技术设计系列正式收敛。