# PCAP-APP-001《分析用例与应用服务规范》

| 文档属性 | 内容 |
|---|---|
| 文档编号 | PCAP-APP-001 |
| 文档名称 | 分析用例与应用服务规范 |
| 所属系列 | PCAP-APP 应用架构与用例设计 |
| 文档版本 | 1.0.0 |
| 文档状态 | 正式规范 |
| 技术基线 | Rust Stable + Tokio + rmcp + TShark |
| 架构基线 | Layered Architecture + Hexagonal Architecture |
| 上游规范 | PCAP-ARCH-001、PCAP-ARCH-002、PCAP-ARCH-003、PCAP-DOM-001、PCAP-DOM-002、PCAP-DOM-003 |

---

## 1. 文档目的

本规范定义 PCAP MCP Server 的应用层设计，包括：

1. 分析用例的分类与边界。
2. 应用服务的职责和组织方式。
3. 分析请求的接收、校验、执行与结果交付。
4. 应用层与领域层、端口层、适配器层之间的协作关系。
5. 分析任务的创建、执行、状态管理和结果关联。
6. MCP 工具请求与应用用例之间的映射原则。

本规范不定义具体协议解析算法，不重新实现 TShark 已提供的协议解析能力，也不定义 MCP 工具的完整输入输出 Schema。

## 2. 设计原则

### 2.1 用例驱动

应用层以用户可识别的网络流量分析目标组织能力，而不是以 TShark 命令或参数组织业务接口。

例如：

- 获取 PCAP 文件基本信息。
- 获取数据包统计信息。
- 查询指定条件的数据包。
- 获取指定数据包的详细协议解析结果。
- 分析网络通信端点。
- 分析 TCP 会话。
- 分析网络流量分布。
- 获取指定通信流的详细信息。

### 2.2 应用层负责编排

应用层负责协调领域对象和外部端口完成业务用例，但不负责：

- 实现协议解析。
- 实现网络协议语义规则。
- 直接管理操作系统进程。
- 直接执行文件系统操作。
- 直接处理 MCP 协议消息。
- 自行实现数据包解析规则。

### 2.3 领域模型保持独立

应用服务可以依赖领域对象、领域服务和领域规则，但领域层不得依赖应用服务。

应用层负责组织业务流程，领域层负责表达业务概念和约束。

### 2.4 外部能力通过端口访问

TShark、文件系统、任务执行环境等外部能力，必须通过 Ports 层定义的接口访问。

应用层不得直接依赖具体的 TShark 命令执行实现。

### 2.5 分析事实与分析推断分离

应用层必须保持以下结果类型之间的区别：

- 协议解析事实。
- 标准化网络流量数据。
- 统计聚合结果。
- 基于证据形成的分析结论。

应用服务不得将推断结果伪装成协议解析事实。

---

## 3. 应用层架构定位

### 3.1 分层位置

应用层位于 MCP 接入层与领域模型之间，是业务用例的组织和执行中心。

```mermaid
flowchart TB
    MCP["MCP 接入层"]
    APP["Application 应用层"]
    DOMAIN["Domain 领域层"]
    PORTS["Ports 端口接口层"]
    ADAPTER["Adapters 适配器层"]
    TSHARK["TShark"]
    FS["Filesystem"]
    RUNTIME["Runtime / Process"]

    MCP --> APP
    APP --> DOMAIN
    APP --> PORTS
    ADAPTER -.实现.-> PORTS
    ADAPTER --> TSHARK
    ADAPTER --> FS
    ADAPTER --> RUNTIME
```

### 3.2 应用层核心职责

| 职责 | 说明 |
|---|---|
| 用例入口 | 接收经过边界转换的应用请求 |
| 请求校验 | 执行应用级参数和业务前置条件校验 |
| 用例编排 | 组织多个领域操作和外部能力调用 |
| 任务管理 | 创建、启动、取消和跟踪分析任务 |
| 事务边界 | 管理应用操作的执行边界及一致性 |
| 结果组织 | 组合领域结果并生成应用响应 |
| 错误转换 | 将底层错误映射为稳定的应用错误 |
| 权限协作 | 在适用部署模式下调用授权端口进行访问控制 |
| 资源约束 | 协调并发、超时、数据量和执行预算 |

### 3.3 非职责范围

以下职责不属于应用层：

| 职责 | 所属层 |
|---|---|
| TCP/IP 协议语义定义 | Domain |
| Flow、Session 等领域概念 | Domain |
| Display Filter 具体语法执行 | TShark Adapter |
| Capture Filter 具体执行 | TShark Adapter |
| 子进程创建和回收 | TShark Adapter |
| 文件读取和元数据获取 | Filesystem Adapter |
| MCP Tool Schema | MCP Contracts / MCP 接入层 |
| MCP 协议消息收发 | MCP 接入层 |
| Tokio Runtime 初始化 | Infrastructure / Server |

---

## 4. 分析用例分类

### 4.1 用例分类总览

应用用例分为六类。

| 分类 | 用例编号 | 用例名称 | 说明 |
|---|---|---|---|
| 资源发现 | UC-01 | 获取捕获文件信息 | 获取文件格式、大小、包数量等信息 |
| 数据解析 | UC-02 | 获取数据包摘要 | 批量提取数据包基本字段 |
| 数据解析 | UC-03 | 获取数据包详情 | 获取指定数据包的协议解析树 |
| 条件查询 | UC-04 | 查询数据包 | 按过滤条件检索数据包 |
| 统计分析 | UC-05 | 获取流量统计 | 获取协议、端点、长度等统计信息 |
| 通信分析 | UC-06 | 分析通信流 | 识别和统计网络通信流 |
| 通信分析 | UC-07 | 分析 TCP 会话 | 获取 TCP 会话及其通信特征 |
| 深度分析 | UC-08 | 分析指定通信对象 | 获取指定 Flow、Session 或 Endpoint 的关联信息 |

以上分类是首期应用层用例范围，不代表所有用例都必须独立暴露为 MCP Tool。

### 4.2 用例设计规则

每个用例必须明确：

1. 用例标识。
2. 用例名称。
3. 业务目标。
4. 输入参数。
5. 前置条件。
6. 执行步骤。
7. 依赖的领域能力。
8. 依赖的外部端口。
9. 输出结果。
10. 失败条件。
11. 超时和取消行为。
12. 结果完整性要求。

用例不得直接暴露 TShark 命令行参数作为主要业务接口。

### 4.3 用例依赖关系

```mermaid
flowchart TD
    A["UC-01 捕获文件信息"]
    B["UC-02 数据包摘要"]
    C["UC-03 数据包详情"]
    D["UC-04 数据包查询"]
    E["UC-05 流量统计"]
    F["UC-06 通信流分析"]
    G["UC-07 TCP 会话分析"]
    H["UC-08 指定通信对象分析"]

    A --> B
    B --> D
    B --> E
    D --> C
    B --> F
    F --> G
    F --> H
```

依赖关系表示逻辑上的数据或能力依赖，不意味着一个用例必须通过调用另一个应用服务来实现。

应用服务应优先复用领域服务和端口能力，避免应用服务之间形成不必要的循环依赖。

---

## 5. 应用服务设计

### 5.1 应用服务定义

应用服务是应用层中负责实现一个或多个相关用例的服务对象。

应用服务具有以下特征：

- 面向业务用例，而非底层技术实现。
- 通过明确的请求和响应 DTO 交互。
- 不直接依赖 MCP SDK。
- 不直接依赖 TShark 命令执行实现。
- 不持有与具体请求无关的可变全局状态。
- 对任务生命周期和执行结果负责。
- 可以协调多个领域对象和外部端口。

### 5.2 服务划分

首期建议设置以下应用服务。

| 应用服务 | 主要职责 |
|---|---|
| CaptureQueryService | 捕获文件信息和资源元数据查询 |
| PacketAnalysisService | 数据包摘要、详情和查询 |
| TrafficStatisticsService | 流量统计与聚合分析 |
| FlowAnalysisService | 网络通信流分析 |
| SessionAnalysisService | TCP 会话分析 |
| AnalysisTaskService | 分析任务创建、查询、取消和生命周期管理 |

服务数量应保持稳定。若两个用例具有相同的业务边界和依赖关系，应优先在同一个服务内组织，而不是为了每个 Tool 单独创建服务。

### 5.3 应用服务与用例关系

```mermaid
flowchart TB
    subgraph APP["Application"]
        A["CaptureQueryService"]
        B["PacketAnalysisService"]
        C["TrafficStatisticsService"]
        D["FlowAnalysisService"]
        E["SessionAnalysisService"]
        F["AnalysisTaskService"]
    end

    A --> UC1["UC-01"]
    B --> UC2["UC-02"]
    B --> UC3["UC-03"]
    B --> UC4["UC-04"]
    C --> UC5["UC-05"]
    D --> UC6["UC-06"]
    E --> UC7["UC-07"]
    D --> UC8["UC-08"]
    F --> TASK["分析任务生命周期"]
```

### 5.4 服务接口约束

应用服务必须采用显式请求与响应类型。

Rust 接口示意：

```rust
pub struct GetCaptureInfoRequest {
    pub capture_id: CaptureId,
}

pub struct GetCaptureInfoResponse {
    pub capture: CaptureSummary,
}

#[async_trait::async_trait]
pub trait CaptureQueryService: Send + Sync {
    async fn get_capture_info(
        &self,
        request: GetCaptureInfoRequest,
    ) -> Result<GetCaptureInfoResponse, ApplicationError>;
}
```

说明：

- `CaptureId` 属于领域标识。
- `CaptureSummary` 是应用响应模型，可以由领域对象映射得到。
- 应用服务接口不应暴露 `std::process::Command`、TShark 子进程句柄或 MCP 类型。
- 示例用于表达接口约束，不限定最终必须采用 trait 作为所有服务的实现方式。

---

## 6. 应用请求与响应模型

### 6.1 请求模型

请求模型描述一个应用用例所需的输入。

示例：

```rust
pub struct QueryPacketsRequest {
    pub capture_id: CaptureId,
    pub filter: Option<PacketFilter>,
    pub time_range: Option<TimeRange>,
    pub limit: Option<u64>,
    pub cursor: Option<String>,
}
```

请求模型必须遵循以下约束：

1. 不允许包含 Shell 命令字符串。
2. 不允许直接传入任意可执行程序路径。
3. 不允许把文件系统路径作为资源身份的唯一依据。
4. 过滤条件必须经过应用级校验。
5. 分页参数必须有明确的默认值和上限。
6. 时间范围必须符合领域层时间约束。
7. 输入数据规模必须受到资源预算限制。

### 6.2 响应模型

响应模型描述用例执行后交付给调用方的数据。

示例：

```rust
pub struct QueryPacketsResponse {
    pub task_id: AnalysisTaskId,
    pub packets: Vec<PacketSummary>,
    pub total: Option<u64>,
    pub next_cursor: Option<String>,
    pub completeness: ResultCompleteness,
}
```

响应至少应支持：

- 任务标识。
- 业务结果。
- 结果完整性。
- 必要的统计信息。
- 分页或继续读取信息。
- 可追溯的来源标识。

对于异步任务，初始响应可以仅返回任务标识和任务状态，不应假设分析结果能够立即返回。

### 6.3 DTO 与领域对象边界

应用 DTO 与领域对象不得混为一体。

| 类型 | 职责 | 是否允许跨 MCP 边界 |
|---|---|---|
| Domain Entity | 表达领域实体 | 否 |
| Value Object | 表达领域值对象 | 否 |
| Application Request | 应用请求 | 否，需转换 |
| Application Response | 应用响应 | 否，需转换 |
| MCP Input DTO | MCP 输入契约 | 是 |
| MCP Output DTO | MCP 输出契约 | 是 |

MCP DTO 与应用 DTO 的转换应在 MCP 接入层完成。

---

## 7. 分析任务编排

### 7.1 任务创建

对于执行时间不确定、数据量较大或需要支持取消的分析操作，应创建 AnalysisTask。

任务创建至少需要：

- 分析任务标识。
- 捕获资源标识。
- 分析用例类型。
- 请求参数摘要。
- 创建时间。
- 执行策略。
- 资源预算。
- 任务状态。

任务状态必须遵循 PCAP-DOM-003 定义：

`Pending`、`Running`、`Completed`、`PartiallyCompleted`、`Failed`、`Cancelled`、`TimedOut`。

不得另行定义与领域规范冲突的任务状态。

### 7.2 执行流程

```mermaid
sequenceDiagram
    participant Caller as MCP Handler
    participant App as Application Service
    participant Task as AnalysisTask
    participant Port as Analysis Port
    participant Adapter as TShark Adapter
    participant Engine as TShark

    Caller->>App: 提交分析请求
    App->>App: 校验请求与资源预算
    App->>Task: 创建任务
    App->>Port: 提交分析执行
    Port->>Adapter: 执行分析请求
    Adapter->>Engine: 启动 TShark
    Engine-->>Adapter: 输出解析数据
    Adapter-->>Port: 返回分析数据流
    Port-->>App: 提供标准化结果
    App->>Task: 更新任务状态与结果完整性
    App-->>Caller: 返回结果或任务标识
```

图中省略了进程错误、超时、取消和部分成功分支，具体执行约束由 PCAP-APP-002 定义。

### 7.3 同步与异步执行

应用层支持两种执行模式。

| 模式 | 适用情况 | 处理方式 |
|---|---|---|
| 同步 | 小规模、预期执行时间短的查询 | 等待执行完成并返回结果 |
| 异步 | 大规模、耗时较长或可取消的分析 | 创建任务并返回任务标识 |

同步和异步是应用执行策略，不是领域任务状态。

同步执行也可以创建 AnalysisTask，以确保状态、结果和执行记录具有一致的追溯模型。

### 7.4 部分成功

出现以下情况时，可以形成部分成功结果：

- 部分数据包解析失败。
- 部分协议字段不可用。
- 任务达到输出预算上限。
- 部分分析阶段成功，后续阶段失败。
- 分析过程因可恢复错误提前结束。

应用层必须：

1. 保留已成功取得的有效结果。
2. 记录未完成的分析范围。
3. 明确声明结果完整性。
4. 根据任务执行结果确定最终任务状态。
5. 不得将部分结果标记为完整结果。

部分成功结果与 `PartiallyCompleted` 任务状态并非同一概念，必须分别表达。

---

## 8. 端口协作规范

### 8.1 应用层依赖端口

应用层通过 Ports 访问外部能力。

首期需要以下端口类别：

| 端口 | 职责 |
|---|---|
| CaptureRepository | 捕获资源元数据访问 |
| AnalysisEnginePort | 网络数据解析与分析能力 |
| AnalysisTaskRepository | 分析任务持久化或状态管理 |
| AnalysisResultRepository | 分析结果存取 |
| ExecutionControlPort | 执行控制、取消与资源限制 |
| ClockPort | 获取当前时间 |
| AuthorizationPort | 可选的资源访问授权 |

这些端口属于逻辑接口分类，不要求每个端口都单独形成一个 Rust Crate。

### 8.2 分析引擎端口

应用层只能通过抽象接口请求分析能力。

接口示意：

```rust
#[async_trait::async_trait]
pub trait AnalysisEnginePort: Send + Sync {
    async fn inspect_capture(
        &self,
        request: InspectCaptureCommand,
    ) -> Result<InspectCaptureResult, AnalysisEngineError>;

    async fn query_packets(
        &self,
        request: QueryPacketsCommand,
    ) -> Result<PacketStream, AnalysisEngineError>;

    async fn inspect_packet(
        &self,
        request: InspectPacketCommand,
    ) -> Result<PacketDetail, AnalysisEngineError>;
}
```

约束：

- Command 是应用层提交给端口的执行请求。
- Result 是端口返回的技术能力结果。
- `PacketStream` 应支持流式消费。
- 端口不得泄露具体 TShark 子进程实现。
- 具体输出格式和字段映射由 Adapter 负责。
- 端口接口不得要求领域层依赖 Tokio 或 TShark。

### 8.3 流式数据消费

大文件分析不得默认将全部解析结果收集到 `Vec` 中。

应用层应支持逐批消费：

```rust
while let Some(batch) = stream.next_batch().await? {
    process_batch(batch).await?;
}
```

实际实现可采用 Rust Stream、异步迭代器或专用批次读取接口。

应用层应能够在消费过程中：

- 检查任务是否取消。
- 检查剩余执行时间。
- 统计已处理数据量。
- 更新阶段进度。
- 执行聚合计算。
- 检查输出预算。
- 处理解析异常。

---

## 9. 应用错误处理

### 9.1 错误分类

应用层应统一对外错误分类。

| 错误代码 | 错误名称 | 说明 |
|---|---|---|
| APP-001 | InvalidRequest | 请求参数无效 |
| APP-002 | ResourceNotFound | 捕获资源不存在 |
| APP-003 | ResourceUnavailable | 资源当前不可用 |
| APP-004 | UnsupportedOperation | 不支持的分析操作 |
| APP-005 | AnalysisFailed | 分析执行失败 |
| APP-006 | ExecutionTimeout | 执行超时 |
| APP-007 | ExecutionCancelled | 执行取消 |
| APP-008 | ResourceLimitExceeded | 资源预算超限 |
| APP-009 | ResultUnavailable | 分析结果不可用 |
| APP-010 | InternalApplicationError | 应用内部错误 |

错误代码属于应用错误分类，不替代领域错误和基础设施错误。

### 9.2 错误映射

```mermaid
flowchart TB
    A["Domain Error"]
    B["Port Error"]
    C["Infrastructure Error"]
    D["Application Error"]
    E["MCP Error Response"]

    A --> D
    B --> D
    C --> D
    D --> E
```

应用层应保留底层错误原因和必要的上下文，以便日志诊断。

不得将完整命令行、敏感文件内容或原始 Payload 无条件返回给 MCP 调用方。

### 9.3 错误与任务状态

任务执行错误必须根据实际执行结果映射任务终态：

- 主动取消：`Cancelled`。
- 超出执行时间预算：`TimedOut`。
- 不可恢复执行失败：`Failed`。
- 有效部分结果满足部分完成条件：`PartiallyCompleted`。
- 正常完成：`Completed`。

任务终态原则上不可逆。重新执行应创建新的 AnalysisTask，而不是重置已有终态任务。

---

## 10. 应用服务生命周期与并发约束

### 10.1 服务生命周期

应用服务应由 Server 装配层创建，并在服务运行期间复用。

建议：

- 服务对象保持无状态或仅持有不可变依赖。
- 请求级状态放在独立的执行上下文中。
- 不允许在服务对象中保存跨请求的可变任务数据。
- 任务状态通过专门的 Repository 或任务管理组件访问。

### 10.2 并发控制

应用层必须支持并发执行控制。

至少需要以下限制：

| 控制项 | 约束 |
|---|---|
| 最大并发分析任务 | 配置化 |
| 最大单任务运行时间 | 配置化 |
| 最大输入文件大小 | 配置化 |
| 最大输出记录数量 | 配置化 |
| 最大单次结果大小 | 配置化 |
| 单任务内存预算 | 配置化 |
| 子进程数量 | 统一受控 |

实际默认值由 PCAP 技术配置规范或部署配置确定，不在本规范中固定具体数值。

### 10.3 取消传播

取消请求必须从应用层传播至实际执行端。

```mermaid
flowchart TD
    A["取消分析任务"]
    B["AnalysisTaskService"]
    C["ExecutionControlPort"]
    D["TShark Adapter"]
    E["终止子进程"]
    F["回收 stdout / stderr"]
    G["清理临时资源"]
    H["更新任务状态"]

    A --> B --> C --> D --> E --> F --> G --> H
```

应用层不得仅通过停止等待或丢弃 Future 来宣称任务已经取消。

---

## 11. MCP 接入协作规范

### 11.1 MCP 与应用用例映射

MCP Tool 是应用用例的外部调用入口，但不等同于应用服务。

| MCP Tool（逻辑名称） | 应用服务 | 对应能力 |
|---|---|---|
| `capture_inspect` | CaptureQueryService | 获取捕获文件信息 |
| `packet_summary` | PacketAnalysisService | 获取数据包摘要 |
| `packet_query` | PacketAnalysisService | 查询数据包 |
| `packet_detail` | PacketAnalysisService | 获取数据包详情 |
| `traffic_statistics` | TrafficStatisticsService | 获取流量统计 |
| `flow_analysis` | FlowAnalysisService | 分析通信流 |
| `session_analysis` | SessionAnalysisService | 分析 TCP 会话 |
| `analysis_task_get` | AnalysisTaskService | 查询任务 |
| `analysis_task_cancel` | AnalysisTaskService | 取消任务 |

这些名称是逻辑映射建议，不是最终 MCP Tool Schema。

### 11.2 MCP Handler 职责

MCP Handler 仅负责：

1. 接收 MCP Tool 请求。
2. 校验 MCP 输入 Schema。
3. 将 MCP DTO 转换为 Application Request。
4. 调用对应应用服务。
5. 将 Application Response 转换为 MCP Output DTO。
6. 映射应用错误为 MCP 错误响应。

禁止：

- 直接构造 TShark 命令。
- 直接访问文件系统。
- 直接操作任务 Repository。
- 直接管理子进程。
- 在 Handler 中实现复杂流量统计逻辑。

### 11.3 MCP Resources 与 Prompts

MCP Resources 可以用于暴露已生成的分析结果或资源元数据。

MCP Prompts 可以提供标准化分析提示模板。

二者不得成为应用层的业务依赖。

应用服务不得直接调用 MCP Resources 或 Prompts。

---

## 12. 推荐 Crate 组织

应用层代码统一放入 `pcap-application`。

```text
pcap-application/
├── src/
│   ├── lib.rs
│   ├── services/
│   │   ├── mod.rs
│   │   ├── capture_query.rs
│   │   ├── packet_analysis.rs
│   │   ├── traffic_statistics.rs
│   │   ├── flow_analysis.rs
│   │   ├── session_analysis.rs
│   │   └── analysis_task.rs
│   ├── use_cases/
│   │   ├── mod.rs
│   │   ├── capture_inspection.rs
│   │   ├── packet_query.rs
│   │   ├── packet_detail.rs
│   │   ├── traffic_statistics.rs
│   │   ├── flow_analysis.rs
│   │   └── session_analysis.rs
│   ├── dto/
│   │   ├── mod.rs
│   │   ├── request.rs
│   │   └── response.rs
│   ├── orchestration/
│   │   ├── mod.rs
│   │   ├── execution_context.rs
│   │   └── analysis_pipeline.rs
│   ├── errors/
│   │   ├── mod.rs
│   │   └── application_error.rs
│   └── policies/
│       ├── mod.rs
│       ├── execution_policy.rs
│       └── resource_policy.rs
└── Cargo.toml
```

说明：

- `services` 组织应用服务。
- `use_cases` 实现具体业务用例。
- `dto` 定义应用层内部请求和响应。
- `orchestration` 负责跨用例或多阶段流程协调。
- `errors` 定义应用错误。
- `policies` 定义应用级执行和资源策略。

上述结构是建议组织方式，不要求每个目录在首期都必须独立创建。

---

## 13. 依赖约束

### 13.1 Cargo 依赖方向

```mermaid
flowchart BT
    DOMAIN["pcap-domain"]
    PORTS["pcap-ports"]
    APP["pcap-application"]
    ADAPTER["pcap-adapter-tshark"]
    MCP["pcap-mcp"]
    SERVER["pcap-mcp-server"]

    APP --> DOMAIN
    APP --> PORTS
    ADAPTER --> PORTS
    ADAPTER --> DOMAIN
    MCP --> APP
    SERVER --> MCP
    SERVER --> ADAPTER
```

### 13.2 禁止依赖

`pcap-application` 禁止直接依赖：

- `rmcp`
- TShark 可执行程序
- `std::process::Command` 作为外部执行实现
- 具体文件系统适配器
- 具体数据库驱动
- MCP Tool 输入输出类型

应用层可以依赖异步抽象、错误处理、序列化等基础库，但必须避免让基础库成为业务模型的一部分。

### 13.3 Tokio 使用边界

由于应用服务需要异步协调外部 I/O，应用层可以使用 Tokio 生态的异步能力。

但必须遵循：

- Domain 不依赖 Tokio。
- Ports 不应被迫暴露具体 Tokio Runtime 实现。
- Adapter 可以使用 Tokio 实现异步 I/O。
- Server 负责 Runtime 生命周期管理。
- 应用层不得自行创建或嵌套独立 Runtime。

---

## 14. 测试规范

### 14.1 单元测试

每个应用用例至少覆盖：

- 正常请求。
- 无效请求。
- 资源不存在。
- 端口执行失败。
- 部分结果。
- 执行超时。
- 执行取消。
- 资源预算超限。

### 14.2 Mock Port 测试

应用服务测试必须能够通过 Mock Port 独立执行。

示例：

```rust
#[tokio::test]
async fn should_reject_missing_capture() {
    let capture_repository = MockCaptureRepository::new();
    let analysis_engine = MockAnalysisEngine::new();

    let service = PacketAnalysisServiceImpl::new(
        capture_repository,
        analysis_engine,
    );

    let result = service
        .query_packets(test_request())
        .await;

    assert!(matches!(
        result,
        Err(ApplicationError::ResourceNotFound)
    ));
}
```

该示例仅说明测试意图，Mock 类型和构造函数以最终实现为准。

### 14.3 集成测试

必须验证：

1. 应用服务与真实 TShark Adapter 的协作。
2. 文件不存在时的错误映射。
3. 无效过滤条件的错误处理。
4. 大文件流式处理。
5. 子进程异常退出。
6. 任务取消与资源回收。
7. 部分解析结果的完整性表达。

### 14.4 测试隔离

应用层单元测试不得依赖：

- 已安装的 Wireshark。
- 用户本地 PCAP 文件。
- 外部网络。
- MCP 客户端。
- 特定操作系统的 Shell 环境。

需要验证 TShark 真实行为时，放在 Adapter 集成测试中。

---

## 15. 验收标准

本规范的实现必须满足以下验收条件。

| 编号 | 验收项 | 合格标准 |
|---|---|---|
| APP-AC-001 | 用例划分 | 首期分析用例具有明确边界 |
| APP-AC-002 | 应用服务 | 用例通过应用服务执行 |
| APP-AC-003 | 依赖倒置 | 应用层只依赖端口抽象 |
| APP-AC-004 | MCP 解耦 | 应用层不依赖 rmcp |
| APP-AC-005 | 领域解耦 | 领域模型不依赖应用层 |
| APP-AC-006 | 任务管理 | 支持任务创建、查询和取消 |
| APP-AC-007 | 部分结果 | 支持结果完整性表达 |
| APP-AC-008 | 流式处理 | 支持批次消费，不默认全量加载 |
| APP-AC-009 | 错误处理 | 具有统一应用错误分类 |
| APP-AC-010 | 并发控制 | 支持并发任务和资源预算限制 |
| APP-AC-011 | 可测试性 | 应用服务支持 Mock Port 测试 |
| APP-AC-012 | 可追溯性 | 结果可关联捕获资源和分析任务 |

---

## 16. 与后续规范的边界

PCAP-APP 系列固定为三份：

| 编号 | 文档 | 负责范围 | 状态 |
|---|---|---|---|
| PCAP-APP-001 | 分析用例与应用服务规范 | 用例划分、应用服务、业务职责和协作边界 | 本文 |
| PCAP-APP-002 | 分析流程与任务执行规范 | 多阶段执行、任务状态推进、并发、取消、超时和资源控制 | 待生成 |
| PCAP-APP-003 | 应用接口与领域协作规范 | Repository、Port 协作、DTO 转换和领域服务协作 | 待生成 |

边界约束：

- 本文不重复定义领域本体和领域生命周期。
- PCAP-APP-002 进一步细化任务执行过程，不重复定义应用服务职责。
- PCAP-APP-003 进一步明确接口契约和领域协作，不重新设计用例体系。
- 本系列完成后进入下一阶段，不再无条件增加 APP 子规范。

---

## 17. 变更记录

| 版本 | 日期 | 变更说明 |
|---|---|---|
| 1.0.0 | 2026-11-21 | 初始版本，建立分析用例和应用服务规范 |