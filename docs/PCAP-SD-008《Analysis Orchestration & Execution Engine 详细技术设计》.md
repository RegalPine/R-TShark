# PCAP-SD-008《Analysis Orchestration & Execution Engine 详细技术设计》

## 1. 文档信息

| 项目 | 内容 |
|---|---|
| 文档编号 | PCAP-SD-008 |
| 文档名称 | Analysis Orchestration & Execution Engine 详细技术设计 |
| 所属产品 | PCAP Troubleshooting MCP Server |
| 文档系列 | System Design |
| 版本 | 1.0 |
| 状态 | 正式设计基线 |
| 上游规范 | PCAP-SD-001 ～ PCAP-SD-007 |
| 下游规范 | PCAP-SD-009《Analysis Task Lifecycle & State Management 详细技术设计》 |

## 2. 设计目标

### 2.1 核心目标

构建统一的分析任务编排引擎（Analysis Orchestration & Execution Engine，AOEE），协调系统排错过程中各个分析引擎的执行。

实现：

1. 统一分析任务创建与执行。
2. 分析阶段依赖管理。
3. 分析执行计划构建。
4. 阶段调度与并发控制。
5. 阶段状态跟踪。
6. 超时、取消与失败处理。
7. 部分分析结果保留。
8. 分析任务资源管理。
9. 分析过程可追踪。
10. 向 MCP 层提供统一任务执行接口。

### 2.2 非目标

AOEE 不负责：

- 实现具体协议解析。
- 实现 TCP/DNS/TLS/HTTP 异常检测规则。
- 实现故障假设评分。
- 实现报告 Markdown 排版。
- 构建分布式任务调度系统。
- 使用 Kafka 等消息基础设施。
- 实现跨机器分析任务调度。
- 在 MVP 中实现任务持久化与断点恢复。
- 提供 GUI 任务管理界面。
- 将分析任务作为独立微服务部署。

## 3. 核心设计原则

### 3.1 编排与分析分离

AOEE 只负责控制分析过程，不负责分析业务本身。

```text
Analysis Orchestrator
    │
    ├── Packet Analysis Engine
    ├── Flow & Session Engine
    ├── Anomaly Detection Engine
    ├── Troubleshooting Intelligence Engine
    └── Timeline & Report Engine
```

### 3.2 阶段化执行

整个分析过程必须拆分为具有明确输入、输出、状态、依赖和失败策略的阶段。

### 3.3 有界执行

所有分析阶段必须遵循：

- 最大并发限制。
- 最大运行时间限制。
- 最大数据量限制。
- 有界内存使用。
- 可传播的取消信号。

### 3.4 部分结果优先保留

分析任务失败时，应尽可能保留已完成的有效阶段结果。

例如：

```text
Packet Analysis          SUCCESS
Flow Reconstruction     SUCCESS
Anomaly Detection      SUCCESS
Troubleshooting        FAILED
Report Generation      PARTIAL
```

不能因为诊断阶段失败而删除已经完成的协议解析、通信重建和异常检测结果。

### 3.5 失败语义明确

必须区分：

- Task Failure
- Stage Failure
- Stage Timeout
- Stage Cancellation
- Partial Analysis
- Diagnostic Indeterminate
- Report Failure

证据不足属于诊断结果，不属于任务执行失败。

---

## 4. 总体架构

### 4.1 组件结构

```mermaid
flowchart TD
    A[MCP Tool Handler] --> B[Analysis Application Service]
    B --> C[Execution Plan Builder]
    C --> D[Analysis Orchestrator]
    D --> E[Stage Scheduler]
    E --> F[Execution Runtime]
    F --> G[Stage Executor]

    G --> H[Packet Analysis]
    G --> I[Flow & Session]
    G --> J[Anomaly Detection]
    G --> K[Troubleshooting Intelligence]
    G --> L[Timeline & Report]

    D --> M[Task State Manager]
    D --> N[Cancellation Manager]
    D --> O[Execution Resource Manager]
    D --> P[Result Aggregator]

    M --> Q[Task Result]
    P --> Q
    Q --> B
```

### 4.2 组件职责

| 组件 | 职责 |
|---|---|
| Analysis Application Service | 统一分析任务用例入口 |
| Execution Plan Builder | 构建分析执行计划 |
| Analysis Orchestrator | 协调任务执行 |
| Stage Scheduler | 阶段依赖调度 |
| Stage Executor | 执行具体阶段 |
| Execution Runtime | 执行上下文和运行环境 |
| Task State Manager | 任务状态管理 |
| Cancellation Manager | 取消信号传播 |
| Execution Resource Manager | 资源分配与限制 |
| Result Aggregator | 阶段结果汇总 |
| Execution Event Collector | 采集任务与阶段事件 |

---

## 5. Analysis Execution Model

### 5.1 AnalysisTask

AnalysisTask 表示用户发起的一次完整 PCAP 排错任务。

| 属性 | 类型 | 说明 |
|---|---|---|
| task_id | UUID | 任务标识 |
| capture_id | UUID | PCAP 标识 |
| analysis_profile | AnalysisProfile | 分析配置 |
| execution_plan | ExecutionPlan | 执行计划 |
| status | TaskStatus | 任务状态 |
| stage_results | List | 阶段结果 |
| created_at | Timestamp | 创建时间 |
| started_at | Timestamp | 开始时间 |
| completed_at | Timestamp | 完成时间 |
| cancellation_requested | Boolean | 是否请求取消 |
| failure | TaskFailure | 任务失败信息 |

### 5.2 AnalysisProfile

AnalysisProfile 用于控制分析任务执行范围。

```text
AnalysisProfile
├── analysis_scope
├── protocol_scope
├── display_filter
├── parsing_mode
├── anomaly_detection_enabled
├── troubleshooting_enabled
├── report_enabled
├── timeout_policy
├── resource_policy
└── output_policy
```

默认 Profile：

```text
FULL_TROUBLESHOOTING
```

支持逻辑分析范围：

- CAPTURE_OVERVIEW
- PACKET_ANALYSIS
- FLOW_ANALYSIS
- SESSION_ANALYSIS
- ANOMALY_ANALYSIS
- TROUBLESHOOTING
- FULL_TROUBLESHOOTING

上述范围表示分析目标，不代表每个范围都必须重新执行全部阶段。

### 5.3 AnalysisStage

AnalysisStage 是可调度的最小分析单元。

| 属性 | 说明 |
|---|---|
| stage_id | 阶段标识 |
| stage_type | 阶段类型 |
| dependencies | 前置阶段 |
| input_contract | 输入契约 |
| output_contract | 输出契约 |
| execution_policy | 执行策略 |
| timeout | 阶段超时 |
| resource_requirement | 资源需求 |
| failure_policy | 失败策略 |

---

## 6. Analysis Stage 定义

### 6.1 MVP 阶段列表

| 阶段编号 | Stage | 职责 |
|---|---|---|
| STG-001 | CAPTURE_VALIDATION | PCAP 文件验证 |
| STG-002 | PACKET_ANALYSIS | 报文解析 |
| STG-003 | FLOW_RECONSTRUCTION | Flow 重建 |
| STG-004 | SESSION_RECONSTRUCTION | Session 重建 |
| STG-005 | PROTOCOL_EXCHANGE | 协议交互重建 |
| STG-006 | ANOMALY_DETECTION | 异常检测 |
| STG-007 | TROUBLESHOOTING | 故障诊断 |
| STG-008 | TIMELINE_BUILDING | 时间线构建 |
| STG-009 | REPORT_GENERATION | 报告生成 |

### 6.2 阶段依赖

```mermaid
flowchart TD
    A[Capture Validation] --> B[Packet Analysis]
    B --> C[Flow Reconstruction]
    C --> D[Session Reconstruction]
    D --> E[Protocol Exchange]
    E --> F[Anomaly Detection]
    F --> G[Troubleshooting]
    G --> H[Timeline Building]
    H --> I[Report Generation]
```

### 6.3 依赖约束

1. Capture Validation 必须先于 Packet Analysis。
2. Flow Reconstruction 依赖 PacketObservation。
3. Session Reconstruction 依赖 Flow。
4. Protocol Exchange 依赖相关协议观察与会话。
5. Anomaly Detection 依赖相关通信行为及协议交互。
6. Troubleshooting 依赖异常检测和可用行为观察。
7. Timeline Building 依赖分析事件。
8. Report Generation 依赖可用分析结果。

阶段依赖描述的是数据和语义上的依赖，不代表所有阶段都必须串行执行。

### 6.4 并行执行

当依赖已经满足时，允许并行执行。

例如：

- Capture Metadata 提取与文件指纹计算可并行。
- 不同协议的部分统计计算可并行。
- 独立 Flow 的局部分析可并行。
- 不同报告章节的聚合可并行。

但涉及共享 TShark 子进程、共享流状态、全局排序或有序流输入时，必须通过明确的资源和数据一致性策略控制。

---

## 7. Execution Plan

### 7.1 ExecutionPlan

ExecutionPlan 表示一次任务的执行计划。

```text
ExecutionPlan
├── plan_id
├── task_id
├── stages[]
│   ├── stage_id
│   ├── stage_type
│   ├── dependencies[]
│   ├── execution_order
│   ├── execution_policy
│   ├── timeout
│   └── resource_requirement
├── plan_version
├── created_at
└── plan_validation
```

### 7.2 Plan Builder

职责：

1. 根据 AnalysisProfile 选择分析阶段。
2. 根据阶段输入要求建立依赖。
3. 校验依赖完整性。
4. 检查循环依赖。
5. 计算可执行阶段。
6. 分配阶段执行策略。
7. 生成稳定 ExecutionPlan。

### 7.3 Plan Validation

必须验证：

- 所有 Stage ID 唯一。
- 所有依赖均存在。
- 不存在循环依赖。
- 依赖阶段必须先于后继阶段。
- 输入输出契约兼容。
- 所有阶段具有有效资源策略。
- 所有阶段具有有效超时策略。
- ExecutionPlan 与 AnalysisProfile 一致。

### 7.4 Plan Execution

调度器不得依赖固定阶段编号判断执行关系。

应根据 ExecutionPlan 的依赖关系动态判断：

```text
Stage Ready
    =
All Dependencies Completed Successfully
```

对于允许使用部分输入的阶段，应显式声明 `PartialInputPolicy`，不能绕过依赖检查。

---

## 8. Stage Scheduler

### 8.1 调度职责

Stage Scheduler 负责：

- 识别 Ready Stage。
- 执行阶段依赖检查。
- 分配并发资源。
- 提交阶段执行。
- 收集阶段结果。
- 更新阶段状态。
- 释放资源。
- 触发后续阶段。

### 8.2 Stage 状态

| 状态 | 说明 |
|---|---|
| PENDING | 尚未执行 |
| READY | 已满足依赖条件 |
| RUNNING | 正在执行 |
| COMPLETED | 成功完成 |
| COMPLETED_WITH_WARNINGS | 完成但存在警告 |
| PARTIAL | 部分完成 |
| FAILED | 执行失败 |
| TIMED_OUT | 超时 |
| CANCELLED | 已取消 |
| SKIPPED | 被跳过 |

### 8.3 Ready Stage 识别

```text
Ready(Stage) =
    Stage.Status == PENDING
    AND AllRequiredDependenciesCompleted(Stage)
    AND ResourceAvailable(Stage)
    AND TaskAcceptsExecution
```

### 8.4 调度循环

```mermaid id="m2vyzq"
flowchart TD
    A[Scheduler Start] --> B[Evaluate Stage Dependencies]
    B --> C[Identify Ready Stages]
    C --> D{Ready Stage Exists?}
    D -->|Yes| E[Acquire Resources]
    E --> F[Execute Stage]
    F --> G[Collect Stage Result]
    G --> H[Update Stage State]
    H --> B
    D -->|No| I{All Stages Terminal?}
    I -->|No| J[Wait for Stage Event]
    J --> B
    I -->|Yes| K[Finalize Task]
```

禁止使用无限循环轮询来等待阶段完成，应通过事件、通知或有界等待机制驱动调度。

---

## 9. Stage Executor

### 9.1 执行接口

逻辑接口：

```rust
#[async_trait]
pub trait StageExecutor {
    async fn execute(
        &self,
        context: StageExecutionContext,
    ) -> Result<StageExecutionResult, StageExecutionError>;
}
```

实际接口设计需遵循 Rust 项目的异步 trait 和对象安全约束，并结合 Workspace 版本进行最终实现。

### 9.2 StageExecutionContext

```text
StageExecutionContext
├── task_id
├── stage_id
├── stage_type
├── input_artifacts
├── task_configuration
├── resource_limits
├── cancellation_token
├── deadline
└── execution_metadata
```

### 9.3 StageExecutionResult

```text
StageExecutionResult
├── task_id
├── stage_id
├── stage_status
├── output_artifacts
├── statistics
├── warnings
├── execution_duration
└── completion_metadata
```

阶段执行结果必须与阶段状态一致。

例如：

- `COMPLETED`：输出完整且通过验证。
- `COMPLETED_WITH_WARNINGS`：输出有效但存在限制。
- `PARTIAL`：仅部分输出有效。
- `FAILED`：无法产生可接受结果。

---

## 10. Stage Input / Output Artifact

### 10.1 Artifact 模型

分析阶段之间通过 Artifact 传递结果引用。

```text
AnalysisArtifact
├── artifact_id
├── task_id
├── stage_id
├── artifact_type
├── content_reference
├── content_metadata
├── integrity_metadata
└── lifecycle
```

Artifact 不意味着将所有数据序列化成独立文件。

可以使用：

- 内存对象引用。
- 有界 Channel。
- 临时文件引用。
- 索引或数据句柄。

### 10.2 Artifact 类型

| Artifact | 生产阶段 |
|---|---|
| CaptureMetadata | Capture Validation |
| PacketObservationStream | Packet Analysis |
| FlowIndex | Flow Reconstruction |
| SessionIndex | Session Reconstruction |
| ProtocolExchangeIndex | Protocol Exchange |
| AnomalyFindingSet | Anomaly Detection |
| DiagnosticResult | Troubleshooting |
| Timeline | Timeline Building |
| TroubleshootingReport | Report Generation |

### 10.3 Artifact 生命周期

Artifact 具有：

- CREATED
- ACTIVE
- COMPLETED
- PARTIAL
- INVALID
- RELEASED

生命周期由 Task 和 Stage 执行策略管理。

### 10.4 数据传递策略

小型结果：

- 直接内存对象传递。

流式结果：

- 有界 Channel。

大型中间结果：

- 索引与引用传递。
- 临时存储。
- 分批读取。

不允许在各阶段之间无约束复制完整 PacketObservation 数据集。

---

## 11. Task Execution Runtime

### 11.1 Runtime 职责

Runtime 提供单个 AnalysisTask 的执行环境。

```text
TaskRuntime
├── TaskContext
├── StageRuntimeRegistry
├── ResourceBudget
├── CancellationToken
├── Deadline
├── ArtifactRegistry
├── ExecutionEventChannel
└── ResultAggregator
```

### 11.2 Runtime 隔离

每个 Task：

- 独立 Task ID。
- 独立 Cancellation Token。
- 独立 Deadline。
- 独立 Resource Budget。
- 独立 Artifact Registry。
- 独立 Stage State。
- 独立结果汇总。

共享资源通过 Resource Manager 控制，不能由 Task 随意创建无限数量的进程或线程。

---

## 12. Task 与 Stage 超时

### 12.1 超时层级

| 超时 | 说明 |
|---|---|
| Task Timeout | 整个任务最大执行时间 |
| Stage Timeout | 单个阶段最大执行时间 |
| Process Timeout | TShark 进程执行时间 |
| Operation Timeout | 单次受控操作时间 |

### 12.2 Deadline

采用 Deadline 传递，而不是各阶段独立重置全局任务时长。

```text
RemainingTime =
    TaskDeadline - CurrentTime
```

Stage Timeout 不得超过当前 Task 剩余时间。

### 12.3 超时处理

1. 记录超时事件。
2. 更新 Stage 状态。
3. 传播 Cancellation Token。
4. 终止相关子进程或操作。
5. 等待资源清理。
6. 保存已有有效输出。
7. 依据 Failure Policy 决定后续阶段。
8. 生成 Partial Result 或 Task Timeout。

---

## 13. Cancellation Management

### 13.1 取消来源

- 用户主动取消。
- MCP 客户端取消请求。
- Task Timeout。
- Stage Timeout。
- 系统资源保护。
- 应用关闭。

### 13.2 取消传播

```mermaid id="yq2vxo"
flowchart TD
    A[Cancellation Request] --> B[Task Cancellation Token]
    B --> C[Scheduler]
    B --> D[Stage Executors]
    B --> E[TShark Process]
    B --> F[Streaming Readers]
    B --> G[Artifact Producers]
    C --> H[Stop Scheduling New Stages]
    D --> I[Cooperative Cancellation]
    E --> J[Process Termination]
    F --> K[Stop Reading]
    G --> L[Stop Producing]
```

### 13.3 取消语义

取消任务：

- 不再调度新的阶段。
- 请求正在执行的阶段停止。
- 取消信号必须传播到 TShark。
- 等待子进程退出。
- 释放资源。
- 保留可用的已完成结果。
- 将任务标记为 CANCELLED 或 PARTIAL，依据已完成内容和取消语义决定。

取消不等于删除任务结果。

---

## 14. Failure Policy

### 14.1 阶段失败策略

```text
StageFailurePolicy
├── FAIL_TASK
├── SKIP_DEPENDENTS
├── CONTINUE_WITH_PARTIAL_INPUT
└── RETRY
```

### 14.2 默认策略

| 阶段 | 默认失败策略 |
|---|---|
| Capture Validation | FAIL_TASK |
| Packet Analysis | FAIL_TASK |
| Flow Reconstruction | SKIP_DEPENDENTS |
| Session Reconstruction | SKIP_DEPENDENTS |
| Protocol Exchange | CONTINUE_WITH_PARTIAL_INPUT（仅在明确支持时） |
| Anomaly Detection | CONTINUE_WITH_PARTIAL_INPUT（有可用输入时） |
| Troubleshooting | SKIP_DEPENDENTS |
| Timeline Building | CONTINUE_WITH_PARTIAL_INPUT |
| Report Generation | CONTINUE_WITH_PARTIAL_INPUT |

### 14.3 失败传播

阶段失败不意味着所有后续阶段必须失败。

例如：

```text
Packet Analysis       SUCCESS
Flow Reconstruction  SUCCESS
Session Reconstruction PARTIAL
Protocol Exchange    PARTIAL
Anomaly Detection    SUCCESS
Troubleshooting      PARTIAL
Timeline Building    SUCCESS
Report Generation   SUCCESS
```

前提是后续阶段声明支持相应的部分输入。

### 14.4 Retry

MVP 默认不自动重试整个分析阶段。

允许的重试必须满足：

- 阶段可安全重复执行。
- 输入没有被破坏。
- 资源清理已完成。
- 重试次数有上限。
- 重试原因已记录。

重试创建新的 Stage Execution Attempt，不覆盖历史执行记录。

---

## 15. Task Result Aggregation

### 15.1 TaskResult

```text
TaskResult
├── task_id
├── final_status
├── analysis_coverage
├── stage_results[]
├── available_artifacts[]
├── analysis_summary
├── diagnostic_result
├── troubleshooting_report
├── errors[]
├── warnings[]
└── completed_at
```

### 15.2 结果完整度

| 等级 | 说明 |
|---|---|
| COMPLETE | 所有必要阶段成功完成 |
| PARTIAL | 主要阶段完成，但存在缺失结果 |
| MINIMAL | 仅产生基础解析或有限结果 |
| NONE | 未产生可用分析结果 |

### 15.3 Final Task Status

| 状态 | 说明 |
|---|---|
| COMPLETED | 完整任务成功 |
| COMPLETED_WITH_WARNINGS | 完成但存在限制 |
| PARTIAL | 部分结果可用 |
| FAILED | 未产生可用分析结果 |
| CANCELLED | 任务被取消 |
| TIMED_OUT | 整体任务超时 |

NO_ANOMALY_OBSERVED 和 INDETERMINATE 是分析结果状态，不是 Task Status。

---

## 16. Execution Event

### 16.1 TaskEvent

任务事件用于观察任务生命周期。

事件类型：

- TASK_CREATED
- TASK_STARTED
- TASK_STAGE_READY
- TASK_STAGE_STARTED
- TASK_STAGE_COMPLETED
- TASK_STAGE_FAILED
- TASK_STAGE_TIMED_OUT
- TASK_STAGE_CANCELLED
- TASK_WARNING
- TASK_CANCELLATION_REQUESTED
- TASK_COMPLETED
- TASK_PARTIAL
- TASK_FAILED
- TASK_CANCELLED
- TASK_TIMED_OUT

### 16.2 StageExecutionEvent

每次阶段执行必须产生事件。

```text
StageExecutionEvent
├── event_id
├── task_id
├── stage_id
├── attempt_id
├── event_type
├── timestamp
├── duration
├── status
└── metadata
```

### 16.3 事件用途

- 任务状态追踪。
- 执行耗时统计。
- 错误诊断。
- 测试断言。
- 日志关联。
- MCP 任务状态查询。

事件本身不是持久化任务存储的替代品。

---

## 17. 并发与资源管理

### 17.1 Resource Manager

管理：

- 最大并发 AnalysisTask。
- 最大并发 Stage。
- 最大 TShark 子进程。
- 最大内存预算。
- 最大 Artifact 数量。
- 最大临时存储空间。
- CPU 使用限制。
- 单任务运行时间。

### 17.2 资源模型

```text
ResourceBudget
├── max_concurrent_stages
├── max_tshark_processes
├── memory_budget
├── temp_storage_budget
├── max_artifact_count
├── max_packet_count
└── execution_deadline
```

### 17.3 初始配置

```toml
[execution]
max_concurrent_tasks = 2
max_concurrent_stages = 4
max_tshark_processes = 2
default_task_timeout_seconds = 300
default_stage_timeout_seconds = 120

[execution.resources]
max_memory_mb = 2048
max_temp_storage_mb = 4096
max_artifacts = 1000
```

配置值是初始基线，应根据实际运行环境和性能测试调整。

### 17.4 资源公平性

- 单任务不得占用全部并发执行资源。
- 长时间任务不得无限阻塞短任务。
- TShark 子进程数量受到统一限制。
- 资源不足时阶段应进入等待状态，而不是立即失败。
- 等待时间受任务 Deadline 约束。

---

## 18. Analysis Application Service

### 18.1 用例入口

Application Service：

```text
AnalysisApplicationService
├── create_analysis_task
├── execute_analysis
├── get_analysis_result
├── get_task_status
└── cancel_analysis
```

### 18.2 执行流程

```mermaid id="81m2ru"
sequenceDiagram
    participant MCP
    participant App as Application Service
    participant Plan as Plan Builder
    participant Orch as Orchestrator
    participant Scheduler
    participant Engine as Analysis Engines

    MCP->>App: troubleshooting_analyze
    App->>Plan: Build Execution Plan
    Plan-->>App: Valid Plan
    App->>Orch: Submit Task
    Orch->>Scheduler: Start Scheduling
    Scheduler->>Engine: Execute Stage
    Engine-->>Scheduler: Stage Result
    Scheduler->>Scheduler: Update Stage State
    Scheduler->>Engine: Execute Next Stage
    Engine-->>Scheduler: Result
    Scheduler-->>Orch: Task Completion
    Orch-->>App: TaskResult
    App-->>MCP: Analysis Response
```

### 18.3 MCP 与异步任务

当任务可以在 MCP 请求时间预算内完成：

- 直接返回分析结果。

当任务需要异步执行：

- 返回 Task ID。
- 提供任务状态查询。
- 支持取消任务。
- 支持获取已完成阶段的结果。

异步执行必须由 MCP 工具契约明确支持，不能将同步请求隐式变成无期限等待。

---

## 19. Crate 职责

继续沿用既定九个 Crate，不新增 Crate。

| Crate | 职责 |
|---|---|
| pcap-mcp-server | Runtime 装配 |
| pcap-mcp | MCP 工具调用 |
| pcap-application | Task Orchestration |
| pcap-domain | AnalysisTask、Stage、TaskResult 等领域模型 |
| pcap-ports | Engine、Executor、Resource 等抽象 |
| pcap-adapter-tshark | TShark 子进程适配 |
| pcap-adapter-filesystem | PCAP 文件访问 |
| pcap-infrastructure | Scheduler、Runtime、Resource Manager |
| pcap-contracts | Task、Stage、Result DTO |

### 19.1 Application

负责：

- 分析用例。
- Execution Plan 调用。
- Task Orchestration。
- 分析阶段协调。
- Result Aggregation。

### 19.2 Domain

负责：

- AnalysisTask。
- AnalysisStage。
- ExecutionPlan。
- StageState。
- TaskState。
- TaskResult。
- FailurePolicy。
- StageExecutionResult。

### 19.3 Infrastructure

负责：

- Stage Scheduler。
- Stage Executor Registry。
- Task Runtime。
- Resource Manager。
- Cancellation Manager。
- Event Collector。
- Artifact Registry。

---

## 20. 测试设计

### 20.1 单元测试

| 编号 | 测试内容 |
|---|---|
| AOEE-UT-001 | ExecutionPlan 构建 |
| AOEE-UT-002 | Plan Validation |
| AOEE-UT-003 | 循环依赖检测 |
| AOEE-UT-004 | Ready Stage 识别 |
| AOEE-UT-005 | Stage 状态变化 |
| AOEE-UT-006 | Stage Scheduler |
| AOEE-UT-007 | 并发限制 |
| AOEE-UT-008 | Task Deadline |
| AOEE-UT-009 | Stage Timeout |
| AOEE-UT-010 | Cancellation Propagation |
| AOEE-UT-011 | Failure Policy |
| AOEE-UT-012 | Retry Attempt |
| AOEE-UT-013 | Artifact Lifecycle |
| AOEE-UT-014 | Result Aggregation |
| AOEE-UT-015 | Partial Result Preservation |

### 20.2 场景测试

| 编号 | 场景 | 预期 |
|---|---|---|
| AOEE-SC-001 | 正常全流程 | 所有必要阶段完成 |
| AOEE-SC-002 | PCAP 验证失败 | Task 终止 |
| AOEE-SC-003 | TShark 进程失败 | 阶段失败并清理 |
| AOEE-SC-004 | Session 重建部分失败 | 后续阶段按策略执行 |
| AOEE-SC-005 | Anomaly Detection 失败 | 保留前序结果 |
| AOEE-SC-006 | Troubleshooting 失败 | 保留异常结果 |
| AOEE-SC-007 | Report Generation 失败 | 保留诊断结果 |
| AOEE-SC-008 | Task Timeout | 停止执行并汇总部分结果 |
| AOEE-SC-009 | 用户取消 | 传播取消并释放资源 |
| AOEE-SC-010 | 并发任务 | 资源限制生效 |
| AOEE-SC-011 | 资源不足 | 等待资源或受控失败 |
| AOEE-SC-012 | Stage Retry | 新 Attempt，不覆盖历史 |
| AOEE-SC-013 | 部分输入 | 仅执行支持部分输入的阶段 |
| AOEE-SC-014 | 多阶段并行 | 依赖和资源约束正确 |
| AOEE-SC-015 | 大型 PCAP | 有界资源运行 |

### 20.3 验收标准

1. 统一管理 AnalysisTask。
2. 能够构建并验证 ExecutionPlan。
3. 阶段依赖关系正确。
4. Ready Stage 能够自动调度。
5. 支持依赖满足后的并行执行。
6. Task、Stage、Process Timeout 独立管理。
7. Cancellation 能够传播至子进程和数据流。
8. 支持部分结果保留。
9. 失败阶段不会无条件导致全部阶段失败。
10. Artifact 生命周期受控。
11. 资源使用有界。
12. 执行事件可追踪。
13. 重试具有独立 Attempt。
14. 同一任务不重复执行已完成阶段，除非明确重执行。
15. 不新增 Crate。
16. 不引入分布式调度。
17. 不引入 DB。
18. 不改变既定 MCP Tool 范围。

---

## 21. 技术决策记录

| 决策编号 | 决策名称 | 决策内容 |
|---|---|---|
| PCAP-SD-TD-090 | 统一任务编排 | 所有分析统一由 AOEE 管理 |
| PCAP-SD-TD-091 | 阶段化执行 | 分析拆分为独立 Stage |
| PCAP-SD-TD-092 | 依赖驱动调度 | 依据 ExecutionPlan 调度 |
| PCAP-SD-TD-093 | 并发执行 | 允许依赖满足后的阶段并行 |
| PCAP-SD-TD-094 | Executor 抽象 | 阶段执行通过 StageExecutor |
| PCAP-SD-TD-095 | Artifact 数据传递 | 阶段间使用 Artifact 引用 |
| PCAP-SD-TD-096 | Task Runtime 隔离 | 每任务独立 Runtime |
| PCAP-SD-TD-097 | Deadline 传递 | 任务 Deadline 统一控制 |
| PCAP-SD-TD-098 | 取消传播 | Task Cancellation 向下传播 |
| PCAP-SD-TD-099 | Failure Policy | 阶段失败依据策略处理 |
| PCAP-SD-TD-100 | 部分结果保留 | 失败不删除已完成结果 |
| PCAP-SD-TD-101 | Retry Attempt 独立 | 重试保留执行历史 |
| PCAP-SD-TD-102 | 资源统一管理 | 并发、进程、内存和存储有界 |
| PCAP-SD-TD-103 | 执行事件 | Task 与 Stage 执行可追踪 |
| PCAP-SD-TD-104 | MVP 本地执行 | 不引入分布式任务系统 |
| PCAP-SD-TD-105 | 无 DB 执行基线 | MVP 不引入任务数据库 |
| PCAP-SD-TD-106 | MCP 统一入口 | MCP 调用 Analysis Application Service |

---

## 22. 本规范完成定义

PCAP-SD-008 完成后，系统拥有统一的分析任务执行和阶段编排技术设计。

整体执行链：

```text
MCP Request
    │
    ▼
Analysis Application Service
    │
    ▼
Execution Plan
    │
    ▼
Analysis Orchestrator
    │
    ├── Capture Validation
    ├── Packet Analysis
    ├── Flow Reconstruction
    ├── Session Reconstruction
    ├── Protocol Exchange
    ├── Anomaly Detection
    ├── Troubleshooting Intelligence
    ├── Timeline Building
    └── Report Generation
    │
    ▼
Task Result Aggregation
    │
    ├── Complete Result
    ├── Partial Result
    ├── Failure
    ├── Timeout
    └── Cancellation
```

本规范完成后不新增分析引擎、不扩展产品边界、不新增 Crate、不引入数据库或分布式基础设施。

后续设计必须优先解决现有执行模型的生命周期、状态一致性和运行可靠性，而不是继续扩展分析阶段。

---

**下一规范：PCAP-SD-009《Analysis Task Lifecycle & State Management 详细技术设计》**

重点设计任务状态机、阶段状态机、状态迁移合法性、终态约束、任务取消与终止语义、状态一致性、执行历史和本地任务生命周期管理，避免任务编排模型出现状态混乱和无限扩展。
