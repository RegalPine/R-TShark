# PCAP-SD-012《Resource Management & Performance Engineering 详细技术设计》

- **规范编号**：PCAP-SD-012
- **规范名称**：Resource Management & Performance Engineering 详细技术设计
- **所属产品**：PCAP Troubleshooting MCP Server
- **所属系列**：PCAP Software Design
- **版本**：1.0
- **状态**：设计基线

---

## 1. 设计目标

本规范定义 PCAP Troubleshooting MCP Server 在大型 PCAP/PCAPNG 文件分析场景下的资源管理、并发控制、流式处理、性能优化和资源耗尽保护机制。

本系统的主要性能挑战包括：

1. 大型 PCAP 文件的顺序读取和解析。
2. TShark 子进程的 CPU、内存及文件句柄占用。
3. PacketObservation Stream 的流式传递。
4. Flow、Session 和 ProtocolExchange 重建所需的状态缓存。
5. 异常检测规则的执行开销。
6. 故障诊断阶段的证据关联和多假设评估。
7. Timeline 和 Report 的生成。
8. 多个 AnalysisTask 并发运行时的资源竞争。

设计目标不是追求无约束的最大吞吐量，而是在有限资源下实现：

- 资源可预测。
- 处理有界化。
- 并发可控制。
- 超时可终止。
- 大文件可处理。
- 资源耗尽可降级。
- 分析结果质量可说明。

## 2. 设计原则

### 2.1 资源预算优先

所有 AnalysisTask 必须受到资源预算约束。

不得因为 MCP 请求数量增加而无限创建 TShark 进程、线程、缓存和临时文件。

### 2.2 有界流式处理

大型数据不得在多个阶段之间无限制地复制和缓存。

数据处理优先采用：

- Stream。
- Bounded Channel。
- Incremental Processing。
- Temporary Artifact。
- Reference-based Transfer。

### 2.3 背压优先于无限缓冲

下游处理速度不足时，上游必须降低生产速度。

不得通过持续增加内存缓存掩盖处理能力不足。

### 2.4 资源限制与分析质量分离

资源不足可能导致分析不完整，但不能将资源限制伪装成分析正常完成。

必须明确标记：

- PARTIAL。
- INCOMPLETE。
- RESOURCE_LIMITED。
- ANALYSIS_NOT_EXECUTED。

### 2.5 优先保障核心诊断能力

资源不足时，优先保障：

1. Capture 基本验证。
2. Packet 基础解析。
3. Flow 和 Session 核心重建。
4. 核心异常检测。
5. Evidence 保留。
6. FaultFinding 和 INDETERMINATE 判断。
7. 完整报告中的关键限制说明。

---

## 3. 资源分类

### 3.1 资源类型

| 资源 | 主要消耗模块 | 典型风险 |
|---|---|---|
| CPU | TShark、重建、检测、诊断 | CPU 饱和 |
| Memory | Packet、Flow、Session、索引 | OOM |
| Disk | 临时 Artifact、索引、报告 | 磁盘耗尽 |
| Process | TShark 子进程 | 进程数量失控 |
| File Descriptor | PCAP、Pipe、临时文件 | 文件句柄耗尽 |
| Channel Buffer | 流式阶段 | 内存放大 |
| Task Slot | Task Scheduler | 任务积压 |
| Cache | 协议状态和索引 | 缓存膨胀 |
| Execution Time | 全部分析阶段 | 长时间占用资源 |

### 3.2 资源管理组件

```mermaid id="pcap-rm-001"
flowchart TB
    A["AnalysisTask"]
    B["Resource Budget Manager"]
    C["Task Admission Controller"]
    D["Concurrency Controller"]
    E["Memory Manager"]
    F["Disk Quota Manager"]
    G["Process Manager"]
    H["Channel Backpressure"]
    I["Resource Monitor"]
    J["Analysis Engines"]

    A --> C
    C --> B
    B --> D
    B --> E
    B --> F
    B --> G
    J --> H
    I --> B
    D --> J
    E --> J
    F --> J
    G --> J
```

组件职责：

| 组件 | 职责 |
|---|---|
| Resource Budget Manager | 管理 Task 资源预算 |
| Task Admission Controller | 决定是否接受新任务 |
| Concurrency Controller | 控制任务和阶段并发 |
| Memory Manager | 管理内存预算 |
| Disk Quota Manager | 管理临时磁盘预算 |
| Process Manager | 管理外部进程 |
| Channel Backpressure | 控制数据流速 |
| Resource Monitor | 采集资源使用情况 |

---

## 4. Resource Budget 模型

### 4.1 TaskResourceBudget

每个 Task 创建时获得独立预算。

```rust
pub struct TaskResourceBudget {
    pub max_memory_bytes: u64,
    pub max_disk_bytes: u64,
    pub max_packet_count: Option<u64>,
    pub max_runtime: Duration,
    pub max_processes: u32,
    pub max_open_files: u32,
    pub max_concurrent_stages: u32,
    pub max_evidence_count: u64,
    pub max_artifact_count: u64,
}
```

预算来源：

- 系统默认配置。
- AnalysisProfile。
- 用户授权的受限配置。
- 服务当前资源状态。

最终预算不得超过系统级上限。

### 4.2 系统级资源预算

系统级预算定义服务进程能够分配的总资源。

```rust
pub struct SystemResourceBudget {
    pub max_concurrent_tasks: u32,
    pub max_total_memory_bytes: u64,
    pub max_total_disk_bytes: u64,
    pub max_total_tshark_processes: u32,
    pub max_total_open_files: u32,
    pub max_queued_tasks: u32,
}
```

Task 预算之和不能突破系统预算。

### 4.3 Profile 资源等级

| Profile | 资源策略 | 使用场景 |
|---|---|---|
| QUICK | 低资源预算，优先摘要和核心规则 | 快速初筛 |
| STANDARD | 平衡解析范围与诊断深度 | 常规排错 |
| DEEP | 较高资源预算和更完整的检测 | 深度分析 |

DEEP 不代表无限制资源使用。

### 4.4 预算申请与释放

```text
创建 Task
    ↓
申请系统资源
    ↓
预算可用？
    ├── 否：拒绝或进入有界队列
    └── 是：分配 Task Budget
              ↓
          执行分析
              ↓
          释放资源
              ↓
          更新资源统计
```

资源申请和释放必须具备幂等性。

---

## 5. Task Admission Control

### 5.1 任务准入

新任务提交时必须执行资源准入判断。

检查内容：

- 当前运行任务数量。
- 当前排队任务数量。
- 可用内存预算。
- 可用磁盘预算。
- TShark 进程配额。
- 预计执行时间。
- Capture 文件大小。
- AnalysisProfile。

### 5.2 准入结果

| 结果 | 说明 |
|---|---|
| ACCEPTED | 立即接受 |
| QUEUED | 进入有界等待队列 |
| REJECTED | 资源不足或超出限制 |

MVP 不采用无限排队。

### 5.3 队列策略

建议：

- FIFO 为默认策略。
- 队列长度可配置。
- 排队时间受 Task Deadline 限制。
- 超过排队期限可进入 TIMED_OUT。
- 取消排队任务应立即释放已申请资源。

不引入复杂的分布式优先级调度。

---

## 6. 并发控制

### 6.1 并发层次

并发控制分为：

1. Task 并发。
2. Stage 并发。
3. TShark Process 并发。
4. Rule Execution 并发。
5. Artifact I/O 并发。

### 6.2 Task 并发

通过全局 Semaphore 控制并发任务数。

每个 Task 获得有限的资源配额，不允许无限并发。

### 6.3 Stage 并发

沿用 PCAP-SD-008 的依赖驱动 Stage Scheduler。

Stage 并发必须同时满足：

- 依赖已经满足。
- Stage 本身允许并行。
- Task 资源预算充足。
- 系统资源预算充足。

### 6.4 TShark 并发

TShark 是外部进程，必须单独控制。

约束：

- 一个解析任务原则上使用一个长期运行的 TShark 进程。
- 不允许为每个 Packet 启动独立进程。
- 大文件默认采用流式解析。
- 单进程执行时间受限。
- 进程退出必须回收。

### 6.5 Rule Execution 并发

规则执行根据规则类型选择：

- CPU 密集型规则：受限并发。
- I/O 密集型规则：异步执行。
- 需要共享 Session 状态的规则：按状态所有权协调。

不能为了增加规则并行度而破坏同一会话内的事件顺序。

---

## 7. 内存管理

### 7.1 内存消耗来源

| 模块 | 内存对象 |
|---|---|
| Packet Engine | 当前报文、解析记录 |
| Flow Engine | Flow 状态 |
| Session Engine | TCP 状态、应用会话 |
| Protocol Exchange | 请求响应关联状态 |
| Anomaly Engine | 检测窗口和 Finding |
| Diagnostic Engine | Hypothesis 和 Evidence |
| Artifact Manager | 内存 Artifact |
| MCP | 请求参数和响应 DTO |

### 7.2 内存管理原则

1. 避免全量缓存 Packet。
2. 避免重复保存 TShark JSON。
3. PacketObservation 使用流式传递。
4. Flow/Session 状态按生命周期管理。
5. Evidence 使用引用而不是复制原始内容。
6. 大型索引优先使用受控临时文件。
7. MCP 输出按大小限制序列化。

### 7.3 流式处理

```mermaid id="pcap-rm-002"
flowchart LR
    A["TShark Output"]
    B["Output Reader"]
    C["Packet Normalizer"]
    D["Bounded Channel"]
    E["Flow / Session Engine"]
    F["Anomaly Engine"]
    G["Artifact Manager"]

    A --> B --> C --> D --> E --> F --> G
```

Channel 必须配置容量上限。

容量达到上限时：

- 生产者等待。
- 消费者继续处理。
- 取消信号可以打断等待。
- 不允许转为无界缓存。

### 7.4 内存超限处理

当 Task 接近内存预算时：

1. 触发资源告警。
2. 限制新阶段启动。
3. 释放可回收缓存。
4. 将非必要 Artifact 转移至临时文件。
5. 必要时终止任务并标记 PARTIAL 或 FAILED。

不能在内存超限时静默丢弃关键证据。

---

## 8. Flow / Session 状态管理

### 8.1 状态膨胀问题

大型 PCAP 可能包含大量短连接和长期连接。

Flow、TransportSession、ApplicationSession 的状态规模与流量规模相关。

### 8.2 生命周期管理

状态清理必须区分：

- 已完成会话。
- 超时会话。
- 长时间无活动会话。
- 未完成会话。
- 仍有待处理数据的会话。

EOF 不能直接解释为所有会话正常关闭。

### 8.3 超时清理

超时策略由协议类型和状态决定。

不能使用单一固定超时清理所有协议状态。

清理后的对象应保留必要摘要及质量标记，以支持后续诊断。

### 8.4 状态上限

配置：

- 最大 Flow 数量。
- 最大 TransportSession 数量。
- 最大 ApplicationSession 数量。
- 单会话最大缓存字节数。
- 最大未完成 ProtocolExchange 数量。

达到上限时必须记录资源限制及受影响范围。

---

## 9. 磁盘资源管理

### 9.1 临时存储

沿用 PCAP-SD-011 的 Task 工作目录。

```text
workspace/
└── tasks/
    └── {task_id}/
        ├── artifacts/
        ├── indexes/
        ├── reports/
        └── temp/
```

### 9.2 磁盘预算

必须设置：

- 单 Task 最大磁盘占用。
- 系统临时目录最大占用。
- 单 Artifact 最大尺寸。
- 临时文件最大数量。
- 最低可用磁盘空间阈值。

### 9.3 磁盘耗尽处理

当磁盘空间不足：

1. 停止创建非关键临时产物。
2. 取消可安全取消的非必要阶段。
3. 保留已经完成的关键报告和证据摘要。
4. 将 Task 标记为 PARTIAL 或 FAILED。
5. 记录磁盘资源限制。
6. 执行安全清理。

禁止直接删除其他运行任务的工作目录。

---

## 10. TShark 进程资源管理

### 10.1 进程预算

每个 TShark 子进程必须关联：

- task_id
- stage_id
- process_id
- started_at
- deadline
- memory_budget
- output_budget

### 10.2 输出限制

必须限制：

- stdout 总量。
- stderr 缓冲区大小。
- 单条记录最大长度。
- 单次解析最大报文数（若配置）。
- 输出读取等待时间。

### 10.3 进程终止

取消或超时发生时：

1. 发送终止信号。
2. 等待有限时间。
3. 必要时强制终止。
4. 调用 wait 回收。
5. 关闭管道和文件句柄。
6. 记录退出状态。

### 10.4 进程异常

进程异常退出应记录：

- Exit Code。
- Stderr 摘要。
- 执行时间。
- 输入文件信息。
- 解析模式。
- 对应 Task 和 Stage。

不得直接将 TShark 的错误输出作为 MCP 最终错误消息。

---

## 11. 性能优化策略

### 11.1 解析策略

沿用 PCAP-SD-002：

| 模式 | 用途 |
|---|---|
| Fields | 默认摘要解析 |
| JSON | 单包详细解析 |
| EK | 大型数据流式解析 |

默认不使用全量 JSON 输出处理大型文件。

### 11.2 过滤下推

在语义不变的前提下，尽可能使用 TShark Display Filter 减少数据量。

过滤必须经过验证。

不得为了性能优化而遗漏系统排错所需的关联报文。

### 11.3 避免重复解析

同一 Task 内：

- 复用 PacketObservation。
- 复用 Flow/Session 重建结果。
- 复用协议交互结果。
- 复用 AnomalyFinding。
- 复用 Evidence Reference。

不允许每个 MCP Tool 都重新启动完整分析流水线。

### 11.4 增量计算

支持的统计指标应尽量增量计算。

例如：

- Packet Count。
- Byte Count。
- Protocol Distribution。
- Flow Count。
- Retransmission Count。
- RTT 样本统计。

对于无法可靠增量计算的指标，应明确标注计算范围和近似性。

### 11.5 避免无效并行

CPU 密集型任务的并发数量不得超过有效 CPU 预算。

过度并行可能导致：

- 上下文切换增加。
- 内存竞争。
- 缓存命中率下降。
- TShark 与 Rust 处理器争抢 CPU。

---

## 12. 资源监控

### 12.1 监控指标

| 指标 | 说明 |
|---|---|
| active_tasks | 当前运行任务 |
| queued_tasks | 当前排队任务 |
| active_tshark_processes | TShark 进程数 |
| memory_used_bytes | 当前内存使用 |
| disk_used_bytes | 临时磁盘占用 |
| open_file_descriptors | 文件句柄数量 |
| packet_processing_rate | 报文处理速率 |
| channel_backpressure_time | Channel 背压时间 |
| stage_duration | 阶段执行耗时 |
| artifact_count | Artifact 数量 |
| resource_limit_events | 资源限制事件 |

### 12.2 监控原则

- 监控数据不应无限增长。
- 指标标签避免包含高基数的 Packet ID。
- 不默认采集原始载荷。
- 资源指标与业务诊断结果分离。
- 监控故障不能导致分析任务失控。

---

## 13. 资源降级策略

### 13.1 降级等级

| 等级 | 触发条件 | 处理策略 |
|---|---|---|
| NORMAL | 资源正常 | 完整执行 |
| DEGRADED | 接近预算 | 限制并发、释放缓存 |
| RESTRICTED | 资源紧张 | 停止非核心阶段 |
| EXHAUSTED | 资源耗尽 | 终止任务或输出部分结果 |

### 13.2 降级原则

不能简单地跳过任意阶段。

必须根据阶段依赖关系判断：

- 是否允许继续后续阶段。
- 是否可以形成部分结果。
- 是否需要返回 INDETERMINATE。
- 是否必须终止任务。

### 13.3 诊断可信度

资源降级可能降低检测覆盖率。

必须将以下信息传递到最终报告：

- 被限制的阶段。
- 未执行的规则。
- 未完成的数据范围。
- 被释放或无法生成的 Artifact。
- 对故障判断的影响。

---

## 14. 初始资源配置建议

以下数值是首轮工程基准配置，不是对所有硬件环境的固定要求。

| 配置项 | 初始建议 |
|---|---:|
| 最大并发 Task | 2 |
| 最大排队 Task | 8 |
| 最大 TShark 进程 | 2 |
| 单 Task 最大内存 | 1 GiB |
| 单 Task 临时磁盘预算 | 4 GiB |
| 单 Task 最大并发 Stage | 2 |
| Packet Channel 容量 | 1024 |
| 单次 MCP 默认列表上限 | 50 |
| 单次 MCP 最大列表上限 | 500 |
| 单任务默认执行期限 | 10 分钟 |

工程实现后必须根据实际测试数据调整。

配置必须支持 TOML 文件管理，不要求用户修改代码。

---

## 15. 性能基准测试

### 15.1 测试数据集

建立可重复使用的 PCAP 测试数据集：

| 数据集 | 特征 |
|---|---|
| PCAP-BENCH-001 | 小型 TCP 通信 |
| PCAP-BENCH-002 | 大量短 TCP 连接 |
| PCAP-BENCH-003 | 长连接与持续流量 |
| PCAP-BENCH-004 | DNS 高并发请求 |
| PCAP-BENCH-005 | TLS 握手密集 |
| PCAP-BENCH-006 | HTTP 请求密集 |
| PCAP-BENCH-007 | TCP 重传与异常窗口 |
| PCAP-BENCH-008 | 大型混合协议流量 |
| PCAP-BENCH-009 | 单向抓包 |
| PCAP-BENCH-010 | 大量异常和高状态基数 |

### 15.2 性能指标

- Parse Throughput：报文解析速率。
- Packet Normalization Throughput：标准化速率。
- Flow Reconstruction Throughput：Flow 重建速率。
- Session Reconstruction Throughput：Session 重建速率。
- Detection Throughput：异常检测速率。
- End-to-End Latency：端到端耗时。
- Peak Memory：峰值内存。
- Temporary Disk Usage：临时磁盘使用。
- Cancellation Latency：取消到资源释放的时间。

### 15.3 基准测试方法

每次测试记录：

- CPU 型号与核心数。
- 内存容量。
- 存储介质。
- 操作系统。
- Rust 版本。
- TShark 版本。
- 测试文件大小。
- 报文数量。
- 协议分布。
- 分析 Profile。
- 并发任务数量。

不能只报告报文/秒而忽略硬件和分析范围。

### 15.4 性能验收基线

MVP 不预设脱离硬件的绝对报文速率。

先建立基准数据，再制定目标：

1. 大型 PCAP 不发生无界内存增长。
2. 并发任务不突破资源预算。
3. TShark 子进程可以可靠回收。
4. Channel 背压能够生效。
5. 资源不足时能够返回明确部分结果。
6. 相同测试环境下性能回归可检测。
7. 取消和超时不会造成持续资源泄漏。

---

## 16. Crate 归属

继续沿用现有九个 Crate，不增加新 Crate。

| Crate | 职责 |
|---|---|
| pcap-domain | 资源预算相关领域约束 |
| pcap-ports | ResourceManager、ProcessManager 抽象 |
| pcap-application | 准入控制和资源预算协调 |
| pcap-infrastructure | Semaphore、资源监控、配额实现 |
| pcap-adapter-tshark | TShark 进程资源控制 |
| pcap-adapter-filesystem | 临时文件与磁盘配额 |
| pcap-contracts | ResourceUsage、ResourceLimit DTO |
| pcap-mcp | 资源限制错误响应 |
| pcap-mcp-server | 资源管理组件装配 |

Domain 不应直接依赖操作系统资源采集 API。

---

## 17. 测试设计

### 17.1 Resource Budget Tests

| 编号 | 测试内容 |
|---|---|
| RPE-UT-001 | Task Budget 创建 |
| RPE-UT-002 | 系统级预算校验 |
| RPE-UT-003 | 资源申请 |
| RPE-UT-004 | 资源释放 |
| RPE-UT-005 | 重复释放幂等性 |
| RPE-UT-006 | 预算超限拒绝 |

### 17.2 Concurrency Tests

| 编号 | 测试内容 |
|---|---|
| RPE-CC-001 | Task 并发上限 |
| RPE-CC-002 | Stage 并发上限 |
| RPE-CC-003 | TShark 进程并发上限 |
| RPE-CC-004 | Rule 并发限制 |
| RPE-CC-005 | 有界队列行为 |
| RPE-CC-006 | 并发任务资源隔离 |

### 17.3 Streaming Tests

| 编号 | 测试内容 |
|---|---|
| RPE-ST-001 | Bounded Channel 容量 |
| RPE-ST-002 | 背压生效 |
| RPE-ST-003 | 取消传播 |
| RPE-ST-004 | 大文件流式解析 |
| RPE-ST-005 | 消费者失败后生产者停止 |
| RPE-ST-006 | 大记录尺寸限制 |

### 17.4 Resource Exhaustion Tests

| 编号 | 测试内容 |
|---|---|
| RPE-RE-001 | 内存预算耗尽 |
| RPE-RE-002 | 磁盘预算耗尽 |
| RPE-RE-003 | TShark 异常退出 |
| RPE-RE-004 | 文件句柄接近上限 |
| RPE-RE-005 | Task Deadline 到期 |
| RPE-RE-006 | 临时文件清理失败 |
| RPE-RE-007 | 降级后结果质量标记 |

### 17.5 Performance Tests

| 编号 | 测试内容 |
|---|---|
| RPE-PF-001 | Packet Parsing Benchmark |
| RPE-PF-002 | Flow Reconstruction Benchmark |
| RPE-PF-003 | Session Reconstruction Benchmark |
| RPE-PF-004 | Anomaly Detection Benchmark |
| RPE-PF-005 | End-to-End Benchmark |
| RPE-PF-006 | 多任务并发 Benchmark |
| RPE-PF-007 | 大文件峰值内存测试 |
| RPE-PF-008 | 取消资源回收测试 |

---

## 18. 验收标准

| 编号 | 验收要求 |
|---|---|
| RPE-AC-001 | 所有 Task 具有明确资源预算 |
| RPE-AC-002 | 系统资源预算能够统一约束 |
| RPE-AC-003 | Task 并发受到限制 |
| RPE-AC-004 | TShark 进程数量受到限制 |
| RPE-AC-005 | 大型 PCAP 使用流式处理 |
| RPE-AC-006 | 所有关键 Channel 有容量上限 |
| RPE-AC-007 | 内存和磁盘资源有上限 |
| RPE-AC-008 | 取消和超时能释放资源 |
| RPE-AC-009 | 资源耗尽能够降级或终止 |
| RPE-AC-010 | 降级信息进入最终报告 |
| RPE-AC-011 | 不发生无界队列和无界缓存 |
| RPE-AC-012 | 建立可重复性能基准 |
| RPE-AC-013 | 性能测试覆盖大型及异常流量 |

---

## 19. 技术决策

| 编号 | 决策 | 说明 |
|---|---|---|
| SD-151 | Task 资源预算独立 | 每个 Task 有独立上限 |
| SD-152 | 系统级资源预算 | 防止任务总量突破资源限制 |
| SD-153 | 准入控制 | 资源不足时拒绝或有界排队 |
| SD-154 | 多层并发控制 | 分别控制 Task、Stage、Process、Rule |
| SD-155 | 有界流式处理 | 避免大型 PCAP 全量驻留内存 |
| SD-156 | Channel 背压 | 下游慢时限制上游 |
| SD-157 | 状态生命周期清理 | 限制 Flow 和 Session 状态规模 |
| SD-158 | 临时磁盘配额 | 防止 Artifact 占满磁盘 |
| SD-159 | TShark 进程预算 | 限制外部进程资源 |
| SD-160 | 增量统计优先 | 减少重复遍历和存储 |
| SD-161 | 分析降级显式化 | 不隐瞒分析覆盖率损失 |
| SD-162 | 核心证据优先保留 | 保障诊断可追溯 |
| SD-163 | 资源监控独立 | 避免与诊断结果混淆 |
| SD-164 | 性能基准可复现 | 性能指标绑定测试环境 |
| SD-165 | 不引入分布式资源平台 | MVP 保持单机架构 |

---

## 20. 本规范明确不包含

1. Kubernetes 资源调度。
2. 分布式任务调度。
3. GPU 计算。
4. 分布式 PCAP 分片分析。
5. 跨机器内存管理。
6. 自动弹性扩容。
7. 复杂优先级抢占调度。
8. 企业级资源计费。
9. 多租户资源隔离平台。

---

## 21. 下一篇规范

**PCAP-SD-013《Security & Reliability Engineering 详细技术设计》**

重点设计：

- PCAP 文件与路径安全。
- TShark 子进程安全边界。
- MCP 输入与参数安全。
- 文件系统隔离。
- 错误隔离与故障恢复。
- 任务取消和进程清理可靠性。
- 敏感数据保护。
- 依赖版本与供应链安全。
- 安全测试和可靠性验收。

PCAP-SD-014 完成后，详细技术设计系列正式结束，进入工程实施阶段。