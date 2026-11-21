# PCAP-APP-002《分析流程与任务执行规范》

| 文档属性 | 内容 |
|---|---|
| 文档编号 | PCAP-APP-002 |
| 文档名称 | 分析流程与任务执行规范 |
| 所属系列 | PCAP-APP 应用架构与用例设计 |
| 文档版本 | 1.0.0 |
| 文档状态 | 正式规范 |
| 技术基线 | Rust Stable + Tokio + TShark |
| 架构基线 | Layered Architecture + Hexagonal Architecture |
| 上游规范 | PCAP-ARCH-002、PCAP-ARCH-003、PCAP-DOM-003、PCAP-APP-001 |

---

## 1. 文档目的

本规范定义 PCAP MCP Server 的分析流程和任务执行机制，解决以下问题：

1. 如何组织单阶段和多阶段分析。
2. 如何管理分析任务的完整生命周期。
3. 如何控制分析任务的并发和资源消耗。
4. 如何管理 TShark 子进程及其 I/O 生命周期。
5. 如何实现任务取消、超时和异常恢复。
6. 如何表达部分成功和结果完整性。
7. 如何处理任务执行与分析结果之间的一致性。
8. 如何支持大规模 PCAP/PCAPNG 文件的流式分析。

本规范不重新定义领域任务状态，不规定具体 MCP Tool Schema，也不规定 TShark 协议解析字段的映射规则。

## 2. 设计原则

### 2.1 任务与执行实例分离

AnalysisTask 表示业务分析任务，Execution 表示任务的一次实际执行过程。

二者不能混为一谈。

- AnalysisTask 具有稳定的业务身份。
- Execution 具有独立的执行身份。
- 一次任务可以关联多个执行记录，但每个执行记录必须具有明确的归属。
- 终态任务不得通过重置状态实现重新执行。
- 对终态任务重新分析，应创建新的 AnalysisTask。

首期不要求实现复杂的自动重试系统，但必须保留任务与执行记录分离的设计空间。

### 2.2 任务状态与进程状态分离

业务任务状态由领域模型管理。

TShark 子进程状态由执行适配器管理。

不得把操作系统进程状态直接映射为完整的业务任务状态。

### 2.3 流式优先

对于大文件分析：

- 优先采用流式读取。
- 优先采用批次处理。
- 避免全量加载数据包。
- 避免无界队列。
- 对下游处理速度实施背压。
- 对中间结果实施大小限制。

### 2.4 资源受控

所有分析任务必须受到统一资源预算控制。

任务不能无限占用 CPU、内存、文件描述符、进程数量和磁盘空间。

### 2.5 可取消、可超时、可追溯

每个可执行任务都必须具有：

- 执行截止时间。
- 取消信号。
- 资源预算。
- 执行记录。
- 结果完整性。
- 可追溯的失败原因。

---

## 3. 任务执行模型

### 3.1 核心概念

| 概念 | 定义 |
|---|---|
| AnalysisTask | 表示用户提交的一项分析业务任务 |
| Execution | 表示任务的一次实际执行过程 |
| ExecutionStage | 表示执行过程中的一个阶段 |
| ExecutionPlan | 表示任务执行阶段及其依赖关系 |
| ExecutionContext | 表示单次执行的上下文 |
| ResourceBudget | 表示任务可使用的资源上限 |
| CancellationToken | 表示任务取消信号 |
| ProgressSnapshot | 表示任务执行进度快照 |
| ExecutionArtifact | 表示执行产生的中间或最终产物 |

### 3.2 概念关系

```mermaid
classDiagram
    class AnalysisTask {
        +AnalysisTaskId id
        +TaskStatus status
        +DateTime createdAt
    }

    class Execution {
        +ExecutionId id
        +ExecutionStatus status
        +DateTime startedAt
        +DateTime finishedAt
    }

    class ExecutionPlan {
        +PlanId id
        +PlanStatus status
    }

    class ExecutionStage {
        +StageId id
        +StageStatus status
    }

    class ResourceBudget {
        +Duration timeout
        +u64 maxOutputBytes
        +u64 maxRecords
        +u64 maxMemoryBytes
    }

    AnalysisTask "1" --> "1..*" Execution
    Execution "1" --> "1" ExecutionPlan
    ExecutionPlan "1" --> "1..*" ExecutionStage
    Execution "1" --> "1" ResourceBudget
```

说明：

- 一个 AnalysisTask 可以关联多次执行记录。
- 每次 Execution 必须有独立的执行标识。
- ExecutionPlan 描述执行结构，不直接取代任务状态。
- ExecutionStage 用于记录阶段执行情况。
- ResourceBudget 是执行约束，不属于领域任务状态。

### 3.3 执行状态与领域状态

领域任务状态继续遵循 PCAP-DOM-003：

`Pending`、`Running`、`Completed`、`PartiallyCompleted`、`Failed`、`Cancelled`、`TimedOut`。

Execution 可以使用独立的技术执行状态：

| Execution 状态 | 含义 |
|---|---|
| Created | 执行实例已创建 |
| Queued | 等待调度 |
| Starting | 正在准备执行 |
| Running | 正在执行 |
| Finalizing | 正在完成结果和资源收尾 |
| Succeeded | 执行成功 |
| PartiallySucceeded | 执行产生有效部分结果 |
| Failed | 执行失败 |
| Cancelled | 执行被取消 |
| TimedOut | 执行超时 |

Execution 状态仅用于执行协调和技术诊断，不得替代 AnalysisTask 的领域状态。

---

## 4. 分析执行流程

### 4.1 标准执行流程

```mermaid
flowchart TD
    A["接收分析请求"]
    B["请求校验"]
    C["资源授权与可用性检查"]
    D["创建 AnalysisTask"]
    E["创建 Execution"]
    F["构建 ExecutionPlan"]
    G["获取资源预算"]
    H["等待调度"]
    I["执行分析阶段"]
    J["结果验证"]
    K["持久化或发布结果"]
    L["执行收尾"]
    M["确定最终任务状态"]
    N["返回结果或任务标识"]

    A --> B --> C --> D --> E --> F --> G --> H --> I --> J --> K --> L --> M --> N
```

每个阶段都必须具有明确的失败处理策略。

### 4.2 阶段职责

| 阶段 | 主要职责 | 失败处理 |
|---|---|---|
| RequestValidation | 校验请求参数 | 拒绝请求 |
| ResourceValidation | 验证资源可访问性 | 任务失败或请求拒绝 |
| TaskCreation | 创建分析任务 | 不进入执行 |
| ExecutionPlanning | 构建执行计划 | 任务失败 |
| Scheduling | 获取并发执行配额 | 等待或拒绝 |
| Execution | 执行分析计划 | 失败、取消或部分成功 |
| ResultValidation | 验证结果和完整性 | 标记无效或部分结果 |
| ResultCommit | 保存最终结果 | 按提交策略处理 |
| Finalization | 清理资源和回收进程 | 记录清理失败 |
| TaskCompletion | 更新最终任务状态 | 进入合法终态 |

### 4.3 执行上下文

每个 Execution 必须拥有独立的 ExecutionContext。

建议包含：

```rust
pub struct ExecutionContext {
    pub task_id: AnalysisTaskId,
    pub execution_id: ExecutionId,
    pub deadline: Deadline,
    pub cancellation: CancellationToken,
    pub budget: ResourceBudget,
    pub progress: ProgressReporter,
}
```

说明：

- `Deadline` 表示执行绝对截止时间。
- `CancellationToken` 用于传播取消信号。
- `ResourceBudget` 表示资源约束。
- `ProgressReporter` 用于上报阶段进度。
- 上述类型是应用层执行抽象，不要求直接采用某个具体第三方库类型。

ExecutionContext 不得在不同任务之间共享可变执行状态。

---

## 5. 多阶段分析计划

### 5.1 分析计划定义

ExecutionPlan 用于组织多个分析阶段。

一个分析计划可以包含：

- 串行阶段。
- 并行阶段。
- 条件阶段。
- 汇总阶段。
- 结果校验阶段。

首期只要求支持串行和有限并行，不要求实现通用工作流引擎或任意 DAG 执行平台。

### 5.2 典型分析计划

以完整流量分析为例：

```mermaid
flowchart TD
    A["捕获文件检查"]
    B["数据包摘要提取"]
    C["协议统计"]
    D["端点统计"]
    E["通信流提取"]
    F["TCP 会话分析"]
    G["结果关联"]
    H["结果完整性验证"]
    I["最终分析结果"]

    A --> B
    B --> C
    B --> D
    B --> E
    E --> F
    C --> G
    D --> G
    F --> G
    G --> H
    H --> I
```

该计划体现了不同分析阶段的依赖关系。

例如：

- 协议统计和端点统计可以并行。
- TCP 会话分析依赖通信流提取结果。
- 最终结果关联依赖前置阶段结果。

### 5.3 阶段定义

每个 ExecutionStage 至少定义：

| 属性 | 说明 |
|---|---|
| stage_id | 阶段标识 |
| stage_type | 阶段类型 |
| dependencies | 前置阶段 |
| input_contract | 输入契约 |
| output_contract | 输出契约 |
| execution_mode | 串行或并行 |
| timeout | 阶段超时 |
| failure_policy | 失败策略 |
| resource_budget | 阶段资源预算 |

### 5.4 阶段依赖规则

1. 不允许循环依赖。
2. 依赖的阶段必须存在。
3. 阶段只能在所有必要前置阶段满足条件后执行。
4. 并行阶段不得共享未定义的可变状态。
5. 阶段输出必须符合约定的数据契约。
6. 失败阶段不得被误判为成功阶段。
7. 被跳过的阶段必须记录跳过原因。

### 5.5 失败传播

阶段失败时，应区分：

- 关键阶段失败。
- 非关键阶段失败。
- 可恢复阶段失败。
- 不可恢复阶段失败。

| 失败类型 | 后续处理 |
|---|---|
| 关键阶段不可恢复失败 | 终止依赖链 |
| 非关键阶段失败 | 允许其他独立分支继续 |
| 可恢复失败 | 按明确策略重试 |
| 不可恢复失败 | 结束对应执行 |
| 部分输出 | 进入结果完整性评估 |

不得因为某个阶段失败，就无条件丢弃其他独立阶段已产生的有效结果。

---

## 6. TShark 执行管理

### 6.1 执行边界

TShark 是外部分析引擎。

应用层负责提交分析请求，TShark Adapter 负责实际进程执行。

```mermaid
flowchart LR
    A["Application"]
    B["AnalysisEnginePort"]
    C["TShark Adapter"]
    D["Command Builder"]
    E["Process Supervisor"]
    F["TShark Process"]

    A --> B --> C
    C --> D
    C --> E
    D --> E
    E --> F
```

### 6.2 命令构建约束

必须通过参数数组构建命令，不得拼接 Shell 命令。

示意：

```rust
let mut command = tokio::process::Command::new("tshark");

command
    .arg("-n")
    .arg("-r")
    .arg(capture_path)
    .arg("-T")
    .arg("fields");
```

约束：

- 不使用 `sh -c` 或 `cmd /c` 执行动态命令。
- 用户输入不能直接成为任意命令参数。
- 文件路径必须经过资源访问校验。
- Display Filter 与 Capture Filter 分开处理。
- 参数值必须根据具体 TShark 选项进行校验。
- 命令参数应支持可审计的安全摘要。

### 6.3 输出格式选择

| 输出模式 | 用途 | 使用原则 |
|---|---|---|
| fields | 数据包摘要和字段提取 | 默认选择 |
| json | 单包详细协议树 | 适合有限范围深度分析 |
| ek | 大规模结构化输出 | 适合流式处理 |
| text | 人工诊断 | 不作为稳定业务接口 |

具体字段、输出格式和解析器实现由 TShark Adapter 规范约束。

### 6.4 子进程生命周期

子进程必须具有明确的生命周期：

```mermaid
stateDiagram-v2
    [*] --> Created
    Created --> Starting
    Starting --> Running
    Running --> Terminating
    Running --> Exited
    Running --> Failed
    Terminating --> Exited
    Terminating --> Killed
    Exited --> Reaped
    Failed --> Reaped
    Killed --> Reaped
    Reaped --> [*]
```

执行适配器必须：

1. 创建子进程。
2. 启动 stdout 和 stderr 并行读取。
3. 处理退出状态。
4. 处理读取错误。
5. 在超时或取消时终止子进程。
6. 等待子进程退出。
7. 回收进程资源。
8. 清理临时资源。

仅丢弃 Child 句柄或 Future 不构成可靠的进程终止和回收策略。

### 6.5 stdout 与 stderr

stdout 和 stderr 必须并行消费。

| 流 | 职责 |
|---|---|
| stdout | 结构化分析输出 |
| stderr | 诊断信息和警告 |

必须避免以下问题：

- stdout 未读取导致缓冲区阻塞。
- stderr 未读取导致进程无法继续。
- stderr 被无限量缓存。
- stdout 被无界收集到内存。
- 输出解析失败后未继续处理进程收尾。

stderr 应采用有界缓存或有界日志策略。

---

## 7. 流式处理与背压

### 7.1 流式执行模型

```mermaid
flowchart LR
    A["TShark stdout"]
    B["Output Decoder"]
    C["Record Normalizer"]
    D["Batch Builder"]
    E["Application Consumer"]
    F["Aggregator"]
    G["Result Writer"]

    A --> B --> C --> D --> E --> F --> G
```

各阶段应采用有界缓冲区，避免生产速度长期超过消费速度。

### 7.2 批次处理

应用层应支持按批次消费数据。

批次大小应通过配置控制，并考虑：

- 单条记录大小。
- 解析复杂度。
- 内存预算。
- 下游聚合速度。
- 任务截止时间。

不得仅根据固定记录数量推断批次内存占用。

### 7.3 背压规则

当下游处理速度不足时：

1. 暂停读取或降低消费速度。
2. 保持缓冲区有界。
3. 不创建无界任务队列。
4. 必要时终止超出资源预算的任务。
5. 记录背压持续时间和相关指标。

### 7.4 大文件处理

对于大规模捕获文件：

- 不允许默认将全部数据包加载至内存。
- 统计分析应尽量采用增量聚合。
- 结果应采用分页或分块读取。
- 中间数据应使用受控的临时存储。
- 对中间文件设置大小和生命周期限制。

---

## 8. 并发与资源预算

### 8.1 并发控制层次

并发控制分为三个层次：

| 层次 | 控制内容 |
|---|---|
| Server 级 | 全局并发任务上限 |
| Execution 级 | 单个执行计划的并行阶段数 |
| Process 级 | 单个任务允许启动的子进程数量 |

必须避免多个层次分别控制并发，导致实际进程数量超出全局预算。

### 8.2 资源预算

ResourceBudget 至少包含：

| 资源 | 控制内容 |
|---|---|
| wall_clock_time | 最大运行时间 |
| cpu_time | 可选 CPU 时间预算 |
| memory_bytes | 内存预算 |
| process_count | 子进程数量 |
| output_bytes | 输出字节数 |
| record_count | 最大记录数量 |
| temporary_storage_bytes | 临时存储预算 |
| concurrency | 最大并行阶段数 |

不同操作可以采用不同预算策略。

### 8.3 预算分配

全局预算与单任务预算必须保持一致。

例如：

```text
Server Resource Budget
    ├── Task A Budget
    │     ├── Process Budget
    │     └── Stage Budget
    ├── Task B Budget
    │     ├── Process Budget
    │     └── Stage Budget
    └── Task C Budget
          ├── Process Budget
          └── Stage Budget
```

子预算不得突破父级预算。

### 8.4 并发调度

首期建议采用：

- 全局 Semaphore 限制并发任务。
- 执行计划内部 Semaphore 限制并行阶段。
- Process Supervisor 统一限制外部子进程。
- 有界 Channel 传递批次数据。

不引入独立分布式调度系统或消息队列。

---

## 9. 超时与取消机制

### 9.1 超时分类

| 超时类型 | 说明 |
|---|---|
| RequestTimeout | 请求处理等待超时 |
| QueueTimeout | 等待执行资源超时 |
| ExecutionTimeout | 整体执行超时 |
| StageTimeout | 单阶段执行超时 |
| ProcessTimeout | 子进程执行超时 |
| ShutdownTimeout | 服务关闭时的任务收尾超时 |

超时必须具有明确的优先级。

单阶段截止时间不得突破整体 Execution 截止时间。

### 9.2 截止时间传播

所有执行阶段应共享整体执行截止时间。

阶段截止时间取以下两者中更早者：

- 整体 Execution 截止时间。
- 阶段自身的截止时间。

避免每进入一个阶段就重新获得完整任务超时时间，造成整体运行时间无限延长。

### 9.3 取消传播

```mermaid
sequenceDiagram
    participant Caller
    participant App as Application
    participant Context as ExecutionContext
    participant Supervisor as Process Supervisor
    participant Child as TShark
    participant Store as Result Store

    Caller->>App: 取消任务
    App->>Context: 发送取消信号
    Context->>Supervisor: 传播取消
    Supervisor->>Child: 终止子进程
    Child-->>Supervisor: 退出
    Supervisor->>Supervisor: 回收进程与管道
    Supervisor->>Store: 提交有效部分结果或清理未提交结果
    App->>App: 更新任务终态
    App-->>Caller: 返回取消结果
```

### 9.4 取消行为约束

任务取消必须：

1. 设置取消标志。
2. 阻止尚未启动的阶段。
3. 通知正在运行的阶段。
4. 终止相关子进程。
5. 关闭或回收输出管道。
6. 等待子进程退出并回收。
7. 清理临时文件。
8. 根据结果提交策略处理已完成数据。
9. 更新任务状态。

取消不等于删除任务。

取消后已经形成的有效结果可以保留，但必须明确其完整性和来源。

### 9.5 服务关闭

Server 关闭时：

- 停止接收新的分析任务。
- 不再调度尚未启动的任务。
- 对运行中的任务执行有序关闭策略。
- 在配置的关闭宽限时间内等待收尾。
- 对未能正常退出的子进程执行强制终止。
- 记录未完成任务的最终状态和清理情况。

首期单进程服务不要求在进程崩溃后自动恢复所有运行中任务，但不得把崩溃后的残留执行记录伪装成成功任务。

---

## 10. 部分成功与结果完整性

### 10.1 结果完整性

结果完整性遵循 PCAP-DOM-003 的定义：

- Draft
- Available
- Partial
- Invalidated

本规范不得另外建立冲突的领域结果状态。

### 10.2 部分成功场景

| 场景 | 处理方式 |
|---|---|
| 部分数据包解析失败 | 保留有效结果并声明覆盖范围 |
| 输出达到记录上限 | 标记结果不完整 |
| 超时前已完成部分批次 | 按提交策略保留 |
| 非关键阶段失败 | 允许其他独立阶段完成 |
| 关键阶段失败 | 终止依赖链并评估已有结果 |
| 用户主动取消 | 保留已提交的有效结果 |

### 10.3 覆盖范围

部分结果必须声明：

- 输入文件标识。
- 实际处理的数据范围。
- 时间窗口。
- 已处理记录数量。
- 已跳过或失败记录数量（可统计时）。
- 未完成阶段。
- 终止原因。
- 结果生成时间。

不得将未处理的数据范围描述为已经分析。

### 10.4 统计结果约束

统计结果必须明确：

- 统计口径。
- 时间窗口。
- 长度字段含义。
- 过滤条件。
- 解析失败记录的处理方式。
- 截断记录的处理方式。
- 方向判定规则。
- 是否存在采样或提前终止。

零值和未知值必须区分。

---

## 11. 结果提交与一致性

### 11.1 结果提交原则

分析结果采用阶段性提交和最终提交相结合的方式。

必须区分：

- 临时输出。
- 阶段结果。
- 最终有效结果。
- 未提交的失败结果。

### 11.2 提交流程

```mermaid
flowchart TD
    A["阶段输出"]
    B["格式校验"]
    C["完整性校验"]
    D["暂存结果"]
    E["执行成功？"]
    F["提交最终结果"]
    G["提交部分结果"]
    H["清理无效结果"]

    A --> B --> C --> D --> E
    E -->|是| F
    E -->|部分成功| G
    E -->|无有效结果| H
```

### 11.3 一致性要求

1. 结果必须关联 AnalysisTask。
2. 结果必须关联对应 Execution。
3. 结果必须关联捕获资源。
4. 结果提交前必须经过必要校验。
5. 任务终态与结果完整性必须一致。
6. 未完成的临时结果不能被当作最终结果。
7. 任务终态不可通过重复提交改变为其他终态。

### 11.4 幂等性

对于任务创建、结果提交和任务取消，应明确幂等策略。

| 操作 | 幂等要求 |
|---|---|
| 创建任务 | 支持请求幂等键或明确的重复请求策略 |
| 启动执行 | 同一 Execution 不得重复启动 |
| 提交结果 | 同一结果版本不得重复产生副作用 |
| 取消任务 | 重复取消应返回稳定状态 |
| 查询任务 | 只读且无副作用 |

幂等键应具有明确作用域和有效期，不得将文件路径直接作为全局唯一键。

---

## 12. 任务进度管理

### 12.1 进度信息

ProgressSnapshot 至少支持：

| 字段 | 说明 |
|---|---|
| task_id | 任务标识 |
| execution_id | 执行标识 |
| current_stage | 当前阶段 |
| completed_stages | 已完成阶段数量 |
| total_stages | 阶段总数 |
| processed_records | 已处理记录数 |
| processed_bytes | 已处理字节数 |
| elapsed_time | 已运行时间 |
| estimated_remaining | 可选剩余时间估计 |
| updated_at | 更新时间 |

### 12.2 进度准确性

必须区分：

- 已完成工作量。
- 当前阶段工作量。
- 估算工作量。
- 未知工作量。

如果无法准确估算总量，不得伪造精确百分比。

### 12.3 进度更新

进度更新应具备节流机制，避免每条数据包都触发持久化或外部通知。

---

## 13. 执行可观测性

### 13.1 日志

每次 Execution 必须能够通过以下标识关联日志：

- task_id
- execution_id
- stage_id
- process_id（适用时）

日志应记录：

- 任务创建与启动。
- 阶段开始与结束。
- 子进程启动与退出。
- 超时和取消事件。
- 资源预算触发。
- 结果提交。
- 最终执行状态。

默认不得记录原始 Payload 或完整敏感内容。

### 13.2 指标

至少应提供：

| 指标 | 说明 |
|---|---|
| analysis_tasks_total | 分析任务总数 |
| analysis_tasks_running | 运行中任务数量 |
| analysis_tasks_failed_total | 失败任务数量 |
| analysis_tasks_cancelled_total | 取消任务数量 |
| execution_duration_seconds | 执行耗时 |
| tshark_processes_running | 运行中的 TShark 数量 |
| tshark_process_failures_total | TShark 执行失败次数 |
| analysis_output_bytes_total | 分析输出字节数 |
| analysis_records_total | 处理记录数量 |
| resource_budget_exceeded_total | 资源预算超限次数 |

### 13.3 诊断信息

诊断信息应支持区分：

- 应用逻辑错误。
- TShark 执行错误。
- 文件访问错误。
- 输出解析错误。
- 资源限制错误。
- 操作系统进程错误。

---

## 14. 推荐模块组织

在 `pcap-application` 中增加：

```text
pcap-application/
└── src/
    ├── execution/
    │   ├── mod.rs
    │   ├── execution_context.rs
    │   ├── execution_plan.rs
    │   ├── execution_stage.rs
    │   ├── execution_coordinator.rs
    │   └── progress.rs
    ├── task/
    │   ├── mod.rs
    │   ├── task_manager.rs
    │   ├── task_lifecycle.rs
    │   └── cancellation.rs
    ├── resource/
    │   ├── mod.rs
    │   ├── resource_budget.rs
    │   ├── concurrency_limiter.rs
    │   └── execution_scheduler.rs
    └── result/
        ├── mod.rs
        ├── result_staging.rs
        ├── result_commit.rs
        └── completeness.rs
```

在 `pcap-adapter-tshark` 中增加：

```text
pcap-adapter-tshark/
└── src/
    ├── process/
    │   ├── mod.rs
    │   ├── process_supervisor.rs
    │   ├── process_lifecycle.rs
    │   └── process_output.rs
    ├── command/
    │   ├── mod.rs
    │   ├── command_builder.rs
    │   └── command_validation.rs
    └── streaming/
        ├── mod.rs
        ├── output_decoder.rs
        ├── record_stream.rs
        └── batch_reader.rs
```

说明：

- 执行计划和任务编排属于应用层。
- 子进程管理属于 TShark Adapter。
- 不得把 Process Supervisor 放进 Domain。
- 目录结构不构成新增 Crate 的要求。

---

## 15. 测试规范

### 15.1 应用执行测试

必须覆盖：

- 串行阶段执行。
- 并行阶段执行。
- 阶段依赖。
- 阶段失败传播。
- 部分成功。
- 任务超时。
- 任务取消。
- 资源预算超限。
- 结果提交失败。
- 重复取消和重复提交。

### 15.2 TShark Adapter 测试

必须覆盖：

- 正常启动。
- 启动失败。
- 非零退出码。
- stdout 持续输出。
- stderr 持续输出。
- stdout/stderr 并发消费。
- 子进程超时。
- 子进程取消。
- 子进程强制终止。
- 进程回收。
- 输出解码异常。
- 大文件流式处理。

### 15.3 资源压力测试

至少验证：

1. 多任务并发时不突破进程预算。
2. 大量输出时不发生无界内存增长。
3. 下游处理变慢时背压有效。
4. 长时间执行可以被取消。
5. 服务关闭时能够回收子进程。
6. 临时文件不会无限累积。

### 15.4 故障注入

应模拟：

- TShark 不存在。
- TShark 被异常终止。
- 输入文件在执行期间不可读取。
- 磁盘空间不足。
- 输出格式损坏。
- 任务执行期间 Server 关闭。
- 任务执行期间用户取消。

---

## 16. 验收标准

| 编号 | 验收项 | 合格标准 |
|---|---|---|
| APP-002-AC-001 | 任务执行模型 | Task 与 Execution 分离 |
| APP-002-AC-002 | 多阶段编排 | 支持阶段依赖与串并行执行 |
| APP-002-AC-003 | 状态管理 | 遵循 PCAP-DOM-003 |
| APP-002-AC-004 | 进程管理 | TShark 子进程完整管理生命周期 |
| APP-002-AC-005 | I/O 管理 | stdout 和 stderr 并行消费 |
| APP-002-AC-006 | 流式处理 | 大文件不默认全量加载 |
| APP-002-AC-007 | 背压 | 所有关键缓冲区有界 |
| APP-002-AC-008 | 并发控制 | 支持全局和任务级资源约束 |
| APP-002-AC-009 | 超时 | 支持整体和阶段截止时间 |
| APP-002-AC-010 | 取消 | 取消可以传播到实际子进程 |
| APP-002-AC-011 | 部分成功 | 正确表达结果覆盖范围 |
| APP-002-AC-012 | 结果一致性 | 结果与任务、执行实例正确关联 |
| APP-002-AC-013 | 进度 | 支持阶段和数据处理进度 |
| APP-002-AC-014 | 可观测性 | 日志和指标可追溯执行过程 |
| APP-002-AC-015 | 故障恢复 | 异常退出和服务关闭能够安全收尾 |

---

## 17. 与其他规范的边界

| 规范 | 职责 |
|---|---|
| PCAP-ARCH-002 | 定义整体软件架构 |
| PCAP-ARCH-003 | 定义技术栈和技术决策 |
| PCAP-DOM-003 | 定义领域任务、结果状态和生命周期约束 |
| PCAP-APP-001 | 定义分析用例和应用服务 |
| PCAP-APP-002 | 定义任务执行、流程编排和资源控制 |
| PCAP-APP-003 | 定义应用接口和领域协作契约 |

本规范不负责：

- 重新定义领域状态。
- 定义 MCP Tool 的完整参数。
- 定义 TShark 所有命令选项。
- 定义完整的协议字段字典。
- 引入通用工作流引擎。
- 引入分布式任务调度平台。
- 引入消息队列或数据库作为首期强制依赖。

---

## 18. 变更记录

| 版本 | 日期 | 变更说明 |
|---|---|---|
| 1.0.0 | 2026-11-21 | 初始版本，建立分析执行流程与任务执行规范 |