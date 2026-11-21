# PCAP-SD-009《Analysis Task Lifecycle & State Management 详细技术设计》

- **规范编号**：PCAP-SD-009
- **规范名称**：Analysis Task Lifecycle & State Management 详细技术设计
- **所属产品**：PCAP Troubleshooting MCP Server
- **所属系列**：PCAP Software Design
- **版本**：1.0
- **状态**：设计基线
- **前置规范**：
  - PCAP-SD-001《系统排错功能技术架构设计》
  - PCAP-SD-008《Analysis Orchestration & Execution Engine 详细技术设计》

---

## 1. 设计目标

本规范定义 PCAP 分析任务及其阶段执行的生命周期管理机制。

重点解决：

1. AnalysisTask 的创建、启动、运行、终止与完成。
2. AnalysisStage 的状态迁移和执行历史。
3. Task 与 Stage 状态之间的一致性。
4. 取消、超时、失败和部分完成的语义。
5. 任务状态查询与状态快照。
6. Task Attempt 和 Stage Attempt 的历史记录。
7. 本地内存型 Task Registry 的管理。
8. 任务终态不可逆及资源清理。

本规范不重新定义任务调度算法、阶段执行器和分析流水线，这些内容由 PCAP-SD-008 负责。

## 2. 设计原则

### 2.1 状态与执行分离

任务状态描述任务生命周期，不直接代表操作系统进程状态。

例如：

- Task 为 RUNNING，不代表每个 Stage 都在 RUNNING。
- Stage 为 FAILED，不意味着 Task 必须立即 FAILED。
- TShark 进程退出，不意味着 AnalysisTask 已完成状态归档。
- Task 为 CANCELLED，不代表子进程已经完成清理。

### 2.2 终态不可逆

Task 进入终态后，不允许直接修改回运行状态。

终态包括：

- COMPLETED
- COMPLETED_WITH_WARNINGS
- PARTIAL
- FAILED
- CANCELLED
- TIMED_OUT

重新分析必须创建新的 Task。

### 2.3 状态变化必须可追溯

所有有效状态变化必须产生 ExecutionEvent。

状态快照用于快速查询，事件历史用于追溯和诊断。

### 2.4 MVP 本地管理

首期采用进程内 Task Registry，不引入数据库、消息队列或分布式任务系统。

服务进程退出后，未持久化的任务历史不保证恢复。

## 3. Task 生命周期模型

### 3.1 Task 状态定义

| 状态 | 含义 | 终态 |
|---|---|---|
| CREATED | 任务已创建，尚未启动 | 否 |
| QUEUED | 已进入本地执行队列 | 否 |
| RUNNING | 正在执行 | 否 |
| CANCELLING | 已请求取消，正在清理 | 否 |
| COMPLETED | 全部必要阶段成功 | 是 |
| COMPLETED_WITH_WARNINGS | 核心分析完成，但存在警告 | 是 |
| PARTIAL | 部分分析结果可用，但未完成全部目标 | 是 |
| FAILED | 任务无法形成有效结果 | 是 |
| CANCELLED | 任务已按取消请求终止 | 是 |
| TIMED_OUT | 超过任务总执行期限 | 是 |

### 3.2 状态机

```mermaid
stateDiagram-v2
    [*] --> CREATED
    CREATED --> QUEUED
    CREATED --> CANCELLED
    QUEUED --> RUNNING
    QUEUED --> CANCELLED
    RUNNING --> CANCELLING
    RUNNING --> COMPLETED
    RUNNING --> COMPLETED_WITH_WARNINGS
    RUNNING --> PARTIAL
    RUNNING --> FAILED
    RUNNING --> TIMED_OUT
    CANCELLING --> CANCELLED
    CANCELLING --> TIMED_OUT
```

说明：

- CREATED 可以直接取消。
- QUEUED 可以直接取消。
- RUNNING 取消时必须先进入 CANCELLING。
- CANCELLING 必须等待阶段执行器和外部资源清理。
- 超时可以在 RUNNING 或 CANCELLING 阶段发生。
- 终态不允许继续迁移。

### 3.3 状态迁移约束

| 当前状态 | 目标状态 | 条件 |
|---|---|---|
| CREATED | QUEUED | 任务成功提交 |
| CREATED | CANCELLED | 尚未启动即取消 |
| QUEUED | RUNNING | 调度器取得执行权 |
| QUEUED | CANCELLED | 队列任务取消 |
| RUNNING | CANCELLING | 收到有效取消请求 |
| RUNNING | COMPLETED | 必要阶段全部成功 |
| RUNNING | COMPLETED_WITH_WARNINGS | 核心目标完成且存在警告 |
| RUNNING | PARTIAL | 形成部分有效结果 |
| RUNNING | FAILED | 无法形成有效结果 |
| RUNNING | TIMED_OUT | 超过总 Deadline |
| CANCELLING | CANCELLED | 清理完成 |
| CANCELLING | TIMED_OUT | 取消清理超过任务 Deadline |

所有未列出的状态迁移均视为非法迁移。

## 4. Stage 生命周期模型

### 4.1 Stage 状态定义

| 状态 | 含义 | 终态 |
|---|---|---|
| PENDING | 等待依赖满足 | 否 |
| READY | 依赖满足，可以执行 | 否 |
| RUNNING | 正在执行 | 否 |
| RETRYING | 正在进行下一次执行尝试 | 否 |
| SUCCEEDED | 阶段成功 | 是 |
| SUCCEEDED_WITH_WARNINGS | 阶段成功但存在警告 | 是 |
| FAILED | 阶段执行失败 | 是 |
| SKIPPED | 根据失败策略跳过 | 是 |
| CANCELLED | 阶段被取消 | 是 |
| TIMED_OUT | 阶段超时 | 是 |

### 4.2 Stage 状态机

```mermaid
stateDiagram-v2
    [*] --> PENDING
    PENDING --> READY
    PENDING --> SKIPPED
    PENDING --> CANCELLED
    READY --> RUNNING
    READY --> CANCELLED
    RUNNING --> SUCCEEDED
    RUNNING --> SUCCEEDED_WITH_WARNINGS
    RUNNING --> FAILED
    RUNNING --> RETRYING
    RUNNING --> CANCELLED
    RUNNING --> TIMED_OUT
    RETRYING --> RUNNING
    RETRYING --> CANCELLED
    RETRYING --> TIMED_OUT
```

### 4.3 Stage 状态约束

1. PENDING 只能在依赖条件满足后进入 READY。
2. READY 才能进入 RUNNING。
3. RUNNING 可以成功、失败、超时或取消。
4. RETRYING 表示当前阶段存在后续 Attempt，不表示任务整体重试。
5. SKIPPED 必须记录跳过原因。
6. SUCCEEDED、SUCCEEDED_WITH_WARNINGS、FAILED、SKIPPED、CANCELLED、TIMED_OUT 均为阶段终态。
7. 阶段终态不能直接回到 READY 或 RUNNING。

阶段重试应创建新的 StageAttempt，不能覆盖旧 Attempt。

## 5. Task 与 Stage 状态一致性

### 5.1 状态汇总原则

Task 状态由任务生命周期控制器根据阶段状态、失败策略和任务终止原因汇总。

不得简单使用：

```text
TaskStatus = max(StageStatus)
```

因为不同 Stage 可能并行执行，且状态语义不同。

### 5.2 汇总规则

| 条件 | Task 结果 |
|---|---|
| 所有必要阶段成功 | COMPLETED |
| 所有必要阶段完成，存在非阻断警告 | COMPLETED_WITH_WARNINGS |
| 存在失败或跳过阶段，但已有有效部分结果 | PARTIAL |
| 核心分析阶段失败且无法形成有效结果 | FAILED |
| 用户取消且清理完成 | CANCELLED |
| 总 Deadline 到期 | TIMED_OUT |

### 5.3 任务状态与诊断状态分离

Task 生命周期状态与排错结论状态是两个独立维度。

例如：

```json
{
  "task_status": "COMPLETED",
  "diagnostic_status": "INDETERMINATE",
  "result_completeness": "COMPLETE"
}
```

这表示：

- 分析任务完整执行成功。
- 分析过程没有足够证据定位故障。
- 不代表系统没有故障。

同样，`NO_ANOMALY_OBSERVED` 不代表网络绝对正常。

### 5.4 部分结果规则

Task 进入 PARTIAL 时必须满足：

1. 至少存在一个有效分析产物。
2. 明确标记未完成的阶段。
3. 记录阶段失败或跳过原因。
4. 报告中明确指出结果完整度。
5. 不允许将部分结果包装为完整诊断。

## 6. 取消、超时和失败语义

### 6.1 取消流程

取消请求执行以下步骤：

1. 验证 Task 是否存在。
2. 检查 Task 是否已经终止。
3. 设置 CancellationToken。
4. Task 状态迁移为 CANCELLING。
5. 通知 Stage Scheduler 停止派发新阶段。
6. 向运行中的 Stage 传播取消信号。
7. 终止相关 TShark 子进程。
8. 等待子进程退出并回收。
9. 清理临时文件和运行资源。
10. 归档阶段执行状态。
11. Task 进入 CANCELLED。

取消操作必须幂等。

### 6.2 超时语义

沿用 PCAP-SD-008 的 Deadline 模型。

| 超时类型 | 责任层 |
|---|---|
| Task Timeout | Task Lifecycle Manager |
| Stage Timeout | Stage Runtime |
| Process Timeout | TShark Process Manager |
| Operation Timeout | 具体操作执行器 |

超时优先级：

- Task Deadline 是整体执行上限。
- Stage Deadline 不能超过 Task Deadline。
- Process Deadline 不能超过其所属 Stage Deadline。
- Operation Deadline 不能超过所属执行上下文 Deadline。

### 6.3 取消与超时竞争

如果取消请求与超时同时发生：

1. 使用状态版本号和原子迁移保证只发生一次有效迁移。
2. 若 Task 已经进入 TIMED_OUT，不得再变为 CANCELLED。
3. 若取消已经进入 CANCELLING，之后发生总 Deadline 超时，则允许进入 TIMED_OUT。
4. 记录取消请求与超时事件的实际顺序。

### 6.4 失败处理

失败分为：

- VALIDATION_FAILURE
- INPUT_FAILURE
- PARSING_FAILURE
- RECONSTRUCTION_FAILURE
- DETECTION_FAILURE
- DIAGNOSTIC_FAILURE
- RESOURCE_FAILURE
- INTERNAL_FAILURE

失败信息必须包含：

- error_code
- error_message
- stage_id
- attempt_id
- retryable
- occurred_at

不得将原始异常堆栈直接暴露给 MCP 调用者。

## 7. Attempt 执行历史

### 7.1 TaskAttempt

TaskAttempt 表示一次完整任务执行过程。

字段：

| 字段 | 类型 | 说明 |
|---|---|---|
| attempt_id | UUID | 执行尝试标识 |
| task_id | UUID | 所属任务 |
| attempt_number | u32 | 尝试序号 |
| started_at | Timestamp | 开始时间 |
| finished_at | Option<Timestamp> | 结束时间 |
| status | TaskStatus | 结束状态 |
| failure | Option<TaskFailure> | 失败信息 |

MVP 不提供已终结 Task 的自动重开能力，因此通常一个 Task 只有一个 TaskAttempt。

### 7.2 StageAttempt

StageAttempt 表示一个阶段的一次具体执行。

字段：

| 字段 | 类型 | 说明 |
|---|---|---|
| attempt_id | UUID | 阶段尝试标识 |
| task_id | UUID | 任务标识 |
| stage_id | StageId | 阶段标识 |
| attempt_number | u32 | 尝试序号 |
| started_at | Timestamp | 开始时间 |
| finished_at | Option<Timestamp> | 结束时间 |
| status | StageStatus | 执行状态 |
| failure | Option<StageFailure> | 失败信息 |
| artifact_refs | Vec<ArtifactRef> | 产物引用 |

同一阶段可以存在多个 StageAttempt。

历史 Attempt 不允许被新 Attempt 覆盖。

## 8. 状态事件模型

### 8.1 TaskExecutionEvent

```rust
pub struct TaskExecutionEvent {
    pub event_id: String,
    pub task_id: String,
    pub attempt_id: String,
    pub event_type: TaskEventType,
    pub previous_status: Option<TaskStatus>,
    pub current_status: Option<TaskStatus>,
    pub occurred_at: Timestamp,
    pub sequence: u64,
    pub reason: Option<String>,
}
```

### 8.2 StageExecutionEvent

```rust
pub struct StageExecutionEvent {
    pub event_id: String,
    pub task_id: String,
    pub stage_id: String,
    pub attempt_id: Option<String>,
    pub previous_status: Option<StageStatus>,
    pub current_status: StageStatus,
    pub occurred_at: Timestamp,
    pub sequence: u64,
    pub reason: Option<String>,
}
```

### 8.3 事件类型

Task 事件：

- TASK_CREATED
- TASK_QUEUED
- TASK_STARTED
- TASK_CANCELLATION_REQUESTED
- TASK_COMPLETED
- TASK_FAILED
- TASK_CANCELLED
- TASK_TIMED_OUT

Stage 事件：

- STAGE_READY
- STAGE_STARTED
- STAGE_RETRYING
- STAGE_SUCCEEDED
- STAGE_FAILED
- STAGE_SKIPPED
- STAGE_CANCELLED
- STAGE_TIMED_OUT

### 8.4 事件顺序

每个 Task 维护独立单调递增的 sequence。

事件记录必须满足：

```text
event[n].sequence < event[n+1].sequence
```

不同 Stage 并行时，不保证各 Stage 的实际完成顺序与计划顺序一致。

时间戳用于时间线展示，sequence 用于任务内部事件顺序判断。

## 9. 状态快照模型

TaskStatusSnapshot 用于快速响应任务状态查询。

建议字段：

```rust
pub struct TaskStatusSnapshot {
    pub task_id: String,
    pub status: TaskStatus,
    pub version: u64,
    pub created_at: Timestamp,
    pub started_at: Option<Timestamp>,
    pub finished_at: Option<Timestamp>,
    pub updated_at: Timestamp,
    pub current_stages: Vec<StageStatusSummary>,
    pub completed_stage_count: u32,
    pub total_stage_count: u32,
    pub result_completeness: Option<ResultCompleteness>,
    pub diagnostic_status: Option<DiagnosticStatus>,
    pub latest_error: Option<TaskFailure>,
}
```

状态快照必须与状态迁移在同一同步边界内更新。

`version` 每次有效状态变化递增，用于防止并发覆盖。

## 10. Task Registry

### 10.1 组件职责

Task Registry 负责：

- 注册新任务。
- 保存 Task 状态快照。
- 保存 Stage 状态快照。
- 管理 Attempt 历史。
- 提供任务状态查询。
- 管理任务事件历史。
- 维护任务资源引用。
- 执行终态任务清理。

不负责：

- 阶段调度。
- TShark 进程管理。
- 网络协议解析。
- 异常检测。
- 故障诊断。

### 10.2 MVP 实现

采用进程内数据结构：

```rust
pub struct InMemoryTaskRegistry {
    // task_id -> task state
    tasks: DashMap<TaskId, Arc<TaskRecord>>,
}
```

每个 TaskRecord 包含：

- TaskStatusSnapshot
- TaskAttempt
- StageStatusSnapshot
- StageAttempt History
- ExecutionEvent History
- Artifact References

允许使用 Tokio Mutex、RwLock 或原子变量，但应统一封装并避免对外暴露同步实现细节。

### 10.3 并发一致性

状态迁移应遵循：

```text
读取当前状态
    ↓
校验目标状态是否合法
    ↓
校验版本号
    ↓
更新状态与版本
    ↓
追加状态事件
    ↓
发布状态变化通知
```

状态更新与事件追加必须具备原子性语义。

若采用分片锁或单任务锁，应确保同一 Task 的状态更新串行化。

### 10.4 清理策略

MVP 配置：

- 最大保留任务数量。
- 终态任务保留时间。
- 最大事件历史数量。
- 最大 Attempt 历史数量。
- 临时文件保留时间。
- 单任务最大结果引用数量。

清理规则：

1. 运行中的 Task 不允许清理。
2. CANCELLING 状态的 Task 不允许清理。
3. 优先清理过期终态任务。
4. 删除任务记录前先释放临时资源。
5. 外部仍在使用的 Artifact 不得提前删除。
6. 清理失败必须记录日志。

## 11. 状态查询接口

### 11.1 task_get_status

沿用现有 MCP Tool，不增加新工具。

建议返回：

```json
{
  "task_id": "task-uuid",
  "status": "RUNNING",
  "version": 12,
  "created_at": "2026-11-21T10:00:00Z",
  "started_at": "2026-11-21T10:00:02Z",
  "updated_at": "2026-11-21T10:00:15Z",
  "progress": {
    "completed": 4,
    "total": 9
  },
  "stages": [
    {
      "stage_id": "STG-001",
      "status": "SUCCEEDED"
    },
    {
      "stage_id": "STG-002",
      "status": "SUCCEEDED"
    },
    {
      "stage_id": "STG-003",
      "status": "RUNNING"
    }
  ]
}
```

进度仅用于展示，不代表剩余时间估算。

### 11.2 task_cancel

沿用现有 MCP Tool。

返回内容应包含：

- task_id
- accepted
- current_status
- cancellation_requested_at

`accepted=true` 只表示取消请求被接受，不代表任务已经完成取消。

### 11.3 错误情况

- TASK_NOT_FOUND
- TASK_ALREADY_TERMINAL
- TASK_NOT_CANCELLABLE
- INVALID_STATE_TRANSITION
- TASK_REGISTRY_CAPACITY_EXCEEDED

错误响应不得泄露本地绝对路径、系统内部堆栈或敏感配置。

## 12. Crate 归属

继续沿用现有九个 Crate，不增加新 Crate。

| Crate | 职责 |
|---|---|
| pcap-domain | Task、Stage、Status、Attempt、状态迁移规则 |
| pcap-ports | TaskRegistry、Clock、EventPublisher 抽象 |
| pcap-application | Task Lifecycle Manager、状态协调 |
| pcap-infrastructure | InMemoryTaskRegistry、事件缓存 |
| pcap-contracts | TaskStatus DTO、StageStatus DTO、TaskEvent DTO |
| pcap-mcp | task_get_status、task_cancel Handler |
| pcap-adapter-tshark | 配合取消和子进程终止 |
| pcap-adapter-filesystem | 配合临时文件清理 |
| pcap-mcp-server | 组合装配 |

### 12.1 依赖约束

- Domain 不依赖 Tokio、DashMap、Serde、rmcp。
- Application 通过 Ports 操作 Task Registry。
- Infrastructure 实现 Registry。
- MCP 只调用 Application Service。
- TShark Adapter 只响应执行上下文中的取消信号，不自行修改 Task 状态。

## 13. 测试设计

### 13.1 状态机单元测试

| 测试编号 | 测试内容 |
|---|---|
| TLM-UT-001 | CREATED 到 QUEUED |
| TLM-UT-002 | QUEUED 到 RUNNING |
| TLM-UT-003 | RUNNING 到 COMPLETED |
| TLM-UT-004 | RUNNING 到 CANCELLING |
| TLM-UT-005 | CANCELLING 到 CANCELLED |
| TLM-UT-006 | RUNNING 到 TIMED_OUT |
| TLM-UT-007 | 终态不可逆 |
| TLM-UT-008 | 非法状态迁移拒绝 |
| TLM-UT-009 | Stage 状态迁移合法性 |
| TLM-UT-010 | Task 与 Stage 状态汇总 |

### 13.2 并发测试

| 测试编号 | 测试内容 |
|---|---|
| TLM-CC-001 | 并发取消同一任务 |
| TLM-CC-002 | 取消与完成竞争 |
| TLM-CC-003 | 取消与超时竞争 |
| TLM-CC-004 | 多 Stage 并行状态更新 |
| TLM-CC-005 | 快照版本号单调递增 |
| TLM-CC-006 | 状态事件不重复归档 |
| TLM-CC-007 | Registry 并发查询与更新 |

### 13.3 生命周期集成测试

| 测试编号 | 测试内容 |
|---|---|
| TLM-IT-001 | 完整分析任务生命周期 |
| TLM-IT-002 | 部分分析结果形成 |
| TLM-IT-003 | 用户取消任务及资源回收 |
| TLM-IT-004 | TShark 子进程取消 |
| TLM-IT-005 | Task Deadline 超时 |
| TLM-IT-006 | Stage 失败后的状态汇总 |
| TLM-IT-007 | 终态任务清理 |
| TLM-IT-008 | task_get_status 查询一致性 |
| TLM-IT-009 | task_cancel 幂等性 |

## 14. 验收标准

| 验收编号 | 验收要求 |
|---|---|
| TLM-AC-001 | Task 状态机完整实现 |
| TLM-AC-002 | Stage 状态机完整实现 |
| TLM-AC-003 | 非法迁移全部拒绝 |
| TLM-AC-004 | Task 终态不可逆 |
| TLM-AC-005 | Stage Attempt 历史可追溯 |
| TLM-AC-006 | Task 与 Stage 状态一致 |
| TLM-AC-007 | 取消能够传播到 TShark |
| TLM-AC-008 | 超时状态正确区分 |
| TLM-AC-009 | 状态快照版本单调递增 |
| TLM-AC-010 | 并发更新无状态覆盖 |
| TLM-AC-011 | 终态任务能够安全清理 |
| TLM-AC-012 | 不引入数据库和分布式调度依赖 |

## 15. 技术决策

| 编号 | 决策 | 说明 |
|---|---|---|
| SD-106 | 独立 Task 状态机 | 任务状态与阶段执行状态分离 |
| SD-107 | 独立 Stage 状态机 | 阶段拥有自己的生命周期 |
| SD-108 | 终态不可逆 | 重新分析必须创建新任务 |
| SD-109 | 状态迁移白名单 | 仅允许显式定义的迁移 |
| SD-110 | Task/Stage 状态分离 | 不使用简单最大状态汇总 |
| SD-111 | 取消采用 CANCELLING 中间态 | 保证资源清理完成后再终止 |
| SD-112 | 超时语义分层 | Task、Stage、Process、Operation 分离 |
| SD-113 | Attempt 历史保留 | 新执行尝试不覆盖旧记录 |
| SD-114 | 状态快照版本化 | 解决并发更新问题 |
| SD-115 | 事件顺序编号 | 提供任务内部稳定顺序 |
| SD-116 | 内存型 Task Registry | MVP 不引入数据库 |
| SD-117 | 状态事件与快照一致性 | 防止状态更新与事件记录分离 |
| SD-118 | 取消请求幂等 | 重复请求不产生非法状态 |
| SD-119 | 任务清理受生命周期保护 | 运行中任务禁止清理 |
| SD-120 | 沿用既有 MCP 工具 | 不增加重复的状态管理工具 |

## 16. 本规范明确不包含

1. 数据库持久化任务管理。
2. 跨进程任务恢复。
3. 分布式任务调度。
4. 多节点任务迁移。
5. 已完成任务重新启动。
6. 面向用户的任务管理 UI。
7. 复杂任务优先级调度。
8. 长期审计日志平台。

这些内容不属于 MVP 必要能力。

## 17. 下一篇规范

**PCAP-SD-010《MCP Tool Implementation & Interaction Design 详细技术设计》**

重点设计：

- 12 个 MVP MCP Tools 的实现结构。
- Tool Handler 与 Application Service 的调用边界。
- 输入参数校验及错误映射。
- 同步与异步任务交互。
- 大型分析结果的分页、截断与引用。
- MCP 响应结构和 AI Agent 可用性。
- Tool 的安全边界和验收测试。

完成 SD-014 后，PCAP 详细技术设计系列正式收敛，进入 Rust 工程实施阶段。