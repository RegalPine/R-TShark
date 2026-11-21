# PCAP-APP-003《应用接口与领域协作规范》

| 文档属性 | 内容 |
|---|---|
| 文档编号 | PCAP-APP-003 |
| 文档名称 | 应用接口与领域协作规范 |
| 所属系列 | PCAP-APP 应用架构与用例设计 |
| 文档版本 | 1.0.0 |
| 文档状态 | 正式规范 |
| 技术基线 | Rust Stable + Tokio + rmcp + TShark |
| 架构基线 | Layered Architecture + Hexagonal Architecture + DIP |
| 上游规范 | PCAP-ARCH-002、PCAP-ARCH-003、PCAP-DOM-001、PCAP-DOM-002、PCAP-DOM-003、PCAP-APP-001、PCAP-APP-002 |

---

## 1. 文档目的

本规范定义 PCAP MCP Server 的应用接口及领域协作契约，明确：

1. 应用层、领域层、端口层和适配器层的接口边界。
2. Repository 的职责、抽象和实现位置。
3. Port 的分类、定义和实现约束。
4. 应用服务与领域对象之间的协作方式。
5. 应用 DTO、领域对象和 MCP DTO 的转换规则。
6. 依赖注入和组件装配方式。
7. 异步接口、流式接口和错误接口约束。
8. 接口测试和契约验证要求。

本规范是 PCAP-APP 系列的接口设计收敛文件，不新增业务用例，不重新定义任务执行流程。

## 2. 总体接口架构

### 2.1 接口分层

系统接口分为五类：

| 接口类别 | 所属位置 | 职责 |
|---|---|---|
| MCP 接入接口 | pcap-mcp | MCP 请求与响应契约 |
| Application Service | pcap-application | 应用用例执行接口 |
| Domain Interface | pcap-domain | 领域行为和领域服务契约 |
| Port Interface | pcap-ports | 外部能力抽象 |
| Adapter Implementation | 各 Adapter Crate | 外部能力具体实现 |

### 2.2 整体协作关系

```mermaid
flowchart TB
    CLIENT["MCP Client"]
    HANDLER["MCP Handler"]
    DTO["MCP DTO"]
    APP["Application Service"]
    DOMAIN["Domain Model / Domain Service"]
    PORT["Ports"]
    ADAPTER["Adapters"]
    TSHARK["TShark"]
    FILESYSTEM["Filesystem"]
    PROCESS["Process Runtime"]

    CLIENT --> HANDLER
    HANDLER --> DTO
    DTO --> APP
    APP --> DOMAIN
    APP --> PORT
    ADAPTER -.implements.-> PORT
    ADAPTER --> TSHARK
    ADAPTER --> FILESYSTEM
    ADAPTER --> PROCESS
```

### 2.3 依赖原则

依赖方向必须遵循：

- 外层可以依赖内层抽象。
- 内层不得依赖外层具体实现。
- 领域层不得依赖 MCP。
- 领域层不得依赖 TShark。
- 应用层不得依赖具体 Adapter。
- MCP Handler 不得直接访问基础设施。
- Adapter 通过实现 Port 接入系统。

---

## 3. Domain Interface 规范

### 3.1 领域接口职责

领域接口用于表达领域自身的业务行为。

领域接口可以包括：

- 聚合根行为。
- 实体行为。
- 值对象行为。
- 领域服务。
- 领域规则。
- 领域事件。

领域接口不得用于表达具体外部技术实现。

### 3.2 领域对象接口

领域对象应优先通过自身行为表达业务规则，而不是将所有规则放入应用服务。

示意：

```rust
pub struct AnalysisTask {
    id: AnalysisTaskId,
    status: AnalysisTaskStatus,
}

impl AnalysisTask {
    pub fn start(&mut self) -> Result<(), DomainError> {
        // 校验状态转换是否合法
        Ok(())
    }

    pub fn complete(&mut self) -> Result<(), DomainError> {
        // 校验完成条件
        Ok(())
    }

    pub fn cancel(&mut self) -> Result<(), DomainError> {
        // 校验取消条件
        Ok(())
    }
}
```

以上仅表示领域行为的组织方式，实际状态转换必须遵循 PCAP-DOM-003。

### 3.3 领域服务

当业务规则：

- 不自然属于某一个实体。
- 需要协调多个领域对象。
- 仍然属于领域语义。

可以定义 Domain Service。

例如：

| 领域服务 | 职责 |
|---|---|
| FlowClassificationService | 通信流分类规则 |
| SessionCorrelationService | 会话关联规则 |
| TrafficMetricService | 流量指标计算规则 |
| ResultIntegrityService | 分析结果完整性规则 |

领域服务不得承担：

- TShark 命令执行。
- 文件读取。
- 子进程管理。
- MCP 消息转换。
- 任务调度。
- 基础设施资源分配。

### 3.4 领域接口依赖

Domain Service 应尽量使用纯领域对象和值对象。

领域服务不得为了访问外部系统而直接依赖具体 Repository 或 Adapter。

当领域规则确实需要外部信息时，由应用层协调获取信息，再将所需数据传入领域服务。

---

## 4. Port 接口规范

### 4.1 Port 定义

Port 是应用核心与外部能力之间的契约。

Port 只定义需要什么能力，不规定能力如何实现。

首期 Port 按职责分为：

| Port 分类 | 接口 | 主要职责 |
|---|---|---|
| Capture Port | CaptureRepository | 捕获资源查询 |
| Analysis Port | AnalysisEnginePort | 数据包解析和分析 |
| Task Port | AnalysisTaskRepository | 任务存取 |
| Result Port | AnalysisResultRepository | 结果存取 |
| Execution Port | ExecutionControlPort | 执行控制 |
| Resource Port | ResourceAccessPort | 文件资源访问 |
| Time Port | ClockPort | 时间服务 |
| Authorization Port | AuthorizationPort | 可选访问授权 |

上述接口属于逻辑分类，可以根据实现复杂度合并相关接口，但不得因此混淆职责。

### 4.2 Port 与 Adapter 关系

```mermaid
flowchart LR
    subgraph CORE["Application Core"]
        APP["Application Services"]
        PORT["Port Interfaces"]
    end

    subgraph ADAPTERS["Adapters"]
        T["TShark Adapter"]
        F["Filesystem Adapter"]
        R["Runtime Adapter"]
        S["Storage Adapter"]
    end

    APP --> PORT
    T -.implements.-> PORT
    F -.implements.-> PORT
    R -.implements.-> PORT
    S -.implements.-> PORT
```

### 4.3 AnalysisEnginePort

分析引擎接口必须表达分析业务能力，而不是暴露 TShark 命令。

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

1. Command 表达分析请求。
2. Result 表达分析能力输出。
3. Stream 必须支持有界消费。
4. 不暴露 Child、Command 或具体进程句柄。
5. 不暴露 Shell 命令字符串。
6. 不将 TShark 原始输出直接作为稳定领域模型。

### 4.4 Repository 接口

Repository 用于管理领域对象或应用持久化对象的生命周期。

接口示意：

```rust
#[async_trait::async_trait]
pub trait AnalysisTaskRepository: Send + Sync {
    async fn find_by_id(
        &self,
        id: &AnalysisTaskId,
    ) -> Result<Option<AnalysisTask>, RepositoryError>;

    async fn save(
        &self,
        task: &AnalysisTask,
    ) -> Result<(), RepositoryError>;
}
```

Repository 必须满足：

- 使用领域标识访问对象。
- 不暴露数据库连接和 SQL。
- 不暴露具体文件格式。
- 对状态更新实施一致性约束。
- 对并发更新提供明确策略。
- 对不存在的对象明确返回 `None`。
- 区分存储错误和业务对象不存在。

如果首期只采用文件系统存储，也应保持 Repository 抽象与存储实现分离。

### 4.5 Port 粒度

Port 不应过度细分。

接口划分以稳定业务能力和变化边界为依据。

禁止：

- 每个 MCP Tool 都创建一个 Port。
- 每个 TShark 命令都创建一个 Port。
- 每个 DTO 都创建一个 Repository。
- 将整个 Adapter 实现封装成一个万能 Port。

---

## 5. Repository 设计规范

### 5.1 Repository 职责

Repository 负责领域对象或应用数据的存取，不负责完整业务流程。

典型职责：

- 根据标识加载对象。
- 保存对象。
- 检查对象是否存在。
- 查询符合条件的对象。
- 管理对象持久化版本。

### 5.2 Repository 与 Query Service 的区别

| 对比项 | Repository | Query Service |
|---|---|---|
| 主要目的 | 对象存取 | 面向查询场景提供数据 |
| 数据结构 | 领域对象或持久化对象 | 查询结果 DTO |
| 业务行为 | 尽量不包含 | 可以组合查询逻辑 |
| 典型操作 | find、save | search、aggregate、page |
| 技术依赖 | 由 Adapter 实现 | 应用层协调 |

对于大型 PCAP 分析，不应把所有解析记录作为一个巨大聚合根进行 Repository 管理。

### 5.3 分析结果存储

AnalysisResultRepository 应支持：

- 按结果标识读取。
- 按任务标识查询结果。
- 按执行标识查询结果。
- 分块或分页读取。
- 查询结果完整性。
- 管理临时结果与最终结果。

示意：

```rust
#[async_trait::async_trait]
pub trait AnalysisResultRepository: Send + Sync {
    async fn find_by_id(
        &self,
        id: &AnalysisResultId,
    ) -> Result<Option<AnalysisResult>, RepositoryError>;

    async fn find_by_task(
        &self,
        task_id: &AnalysisTaskId,
        query: ResultQuery,
    ) -> Result<ResultPage, RepositoryError>;

    async fn save(
        &self,
        result: &AnalysisResult,
    ) -> Result<(), RepositoryError>;
}
```

对于大型结果，具体 Adapter 可以使用文件分块、索引文件或其他适当存储结构。

首期不要求引入数据库。

### 5.4 Repository 事务边界

Repository 的单次保存操作应具备明确的一致性语义。

对于涉及任务状态和结果提交的多个操作，应用层必须定义提交顺序及失败补偿策略。

不能假设多个文件系统操作天然构成原子事务。

首期可以采用：

1. 临时结果写入。
2. 结果完整性校验。
3. 结果文件提交。
4. 任务结果关联更新。
5. 最终任务状态更新。

具体提交和清理机制由 Adapter 实现。

---

## 6. 应用服务与领域协作

### 6.1 协作原则

应用服务负责业务流程协调。

领域对象负责状态和业务规则。

Repository 负责对象存取。

Port 负责外部能力访问。

Adapter 负责具体技术实现。

### 6.2 标准协作流程

```mermaid
sequenceDiagram
    participant Handler as MCP Handler
    participant App as Application Service
    participant Repo as Repository
    participant Domain as Domain Model
    participant Port as AnalysisEnginePort
    participant Adapter as TShark Adapter

    Handler->>App: Application Request
    App->>Repo: 查询领域对象
    Repo-->>App: 返回领域对象
    App->>Domain: 执行业务校验
    Domain-->>App: 校验结果
    App->>Port: 提交分析请求
    Port->>Adapter: 执行分析能力
    Adapter-->>Port: 返回分析数据
    Port-->>App: 返回标准化结果
    App->>Domain: 应用领域规则
    App->>Repo: 保存任务或结果
    App-->>Handler: Application Response
```

### 6.3 应用服务不得承担领域规则

例如：

错误做法：

```rust
if task.status == TaskStatus::Pending {
    task.status = TaskStatus::Running;
}
```

推荐做法：

```rust
task.start()?;
```

具体行为和合法状态转换由领域对象控制。

### 6.4 应用服务不得直接构造持久化对象

禁止在应用服务中依赖文件存储格式、数据库表结构或 TShark 原始 JSON 结构。

持久化模型转换属于 Adapter 内部职责。

---

## 7. DTO 转换规范

### 7.1 数据模型分类

系统应明确区分四类数据模型：

| 模型 | 所属层 | 作用 |
|---|---|---|
| MCP DTO | pcap-mcp | 对外 MCP 数据契约 |
| Application DTO | pcap-application | 应用请求和响应 |
| Domain Model | pcap-domain | 领域语义和业务规则 |
| Adapter Model | Adapter Crate | 外部技术数据格式 |

### 7.2 转换关系

```mermaid
flowchart TD
    A["MCP Input DTO"]
    B["Application Request"]
    C["Domain Model"]
    D["Port Command"]
    E["Adapter Model"]
    F["TShark Output"]

    A --> B
    B --> C
    B --> D
    D --> E
    F --> E
    E --> D
    D --> B
    C --> B
    B --> G["MCP Output DTO"]
```

### 7.3 转换规则

1. MCP DTO 不得直接传入 Domain。
2. Application DTO 不得包含 MCP SDK 类型。
3. Domain Model 不得包含序列化专用字段。
4. Adapter Model 不得泄漏到 MCP 契约。
5. 原始 TShark JSON 不得直接作为长期稳定的应用接口。
6. 转换失败必须有明确错误分类。
7. 未知协议字段应根据数据保留策略处理，不得静默伪造语义。

### 7.4 标识类型

不同层次的标识必须保持语义清晰：

| 标识 | 作用 |
|---|---|
| CaptureId | 捕获资源标识 |
| PacketId | 数据包标识 |
| AnalysisTaskId | 分析任务标识 |
| ExecutionId | 执行实例标识 |
| AnalysisResultId | 分析结果标识 |
| FlowId | 通信流标识 |
| SessionId | 会话标识 |

不得为了简化序列化而在领域层统一使用没有语义的字符串标识。

外部 DTO 可以使用字符串表达标识，但转换时必须经过领域标识类型校验。

---

## 8. 异步接口与流式接口

### 8.1 异步接口

涉及文件 I/O、子进程 I/O、任务存储的接口应采用异步实现。

应用接口应明确：

- 调用是否会等待分析完成。
- 是否可能产生长时间等待。
- 是否支持取消。
- 是否受截止时间约束。
- 是否可能返回部分结果。

### 8.2 流式接口

对于大规模解析数据，应提供流式接口。

流式接口必须：

- 支持有限批次读取。
- 支持异步消费。
- 支持取消。
- 支持错误传播。
- 支持资源回收。
- 具有明确的结束语义。

### 8.3 Stream 生命周期

Stream 的生产者可能持有子进程和输出管道资源。

因此必须明确：

1. Stream 正常结束时如何回收资源。
2. Stream 被取消时如何终止生产者。
3. Stream 消费失败时如何清理资源。
4. Stream 被提前丢弃时如何触发清理。
5. 子进程异常退出时如何向消费方报告错误。

不能把 Rust Stream 被 Drop 等同于外部子进程已经安全退出。

### 8.4 背压约束

接口实现必须使用有界缓冲区。

不得使用无限容量 Channel 存储 TShark 输出。

---

## 9. 错误契约

### 9.1 错误分类

错误按来源划分：

| 错误类别 | 来源 |
|---|---|
| DomainError | 领域规则 |
| ApplicationError | 应用流程 |
| PortError | 外部能力抽象 |
| AdapterError | 具体技术实现 |
| McpError | MCP 协议边界 |

### 9.2 错误传播

```mermaid
flowchart BT
    A["AdapterError"]
    B["PortError"]
    C["ApplicationError"]
    D["McpError"]

    E["DomainError"]

    A --> B
    B --> C
    E --> C
    C --> D
```

### 9.3 错误映射原则

- 不允许无差别吞掉错误。
- 不允许将所有错误统一转换为字符串。
- 不允许向外暴露内部堆栈和敏感数据。
- 错误应包含稳定代码。
- 错误应保留必要的底层原因。
- 错误响应应明确是否可以重试。

### 9.4 错误示例

```rust
pub enum ApplicationError {
    InvalidRequest(String),
    ResourceNotFound,
    ResourceUnavailable,
    UnsupportedOperation,
    AnalysisFailed,
    ExecutionTimeout,
    ExecutionCancelled,
    ResourceLimitExceeded,
    ResultUnavailable,
    Internal {
        code: &'static str,
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
}
```

示例用于说明错误模型，最终实现应结合错误链库和项目错误类型统一收敛。

---

## 10. 依赖注入与组件装配

### 10.1 装配职责

依赖注入由 `pcap-mcp-server` 负责。

Server 是系统组合根（Composition Root）。

负责：

- 加载配置。
- 创建基础设施组件。
- 创建 Adapter。
- 创建 Repository 实现。
- 创建应用服务。
- 创建 MCP Handler。
- 启动 MCP Server。
- 管理服务关闭。

### 10.2 依赖装配图

```mermaid
flowchart TD
    S["pcap-mcp-server"]
    C["Configuration"]
    I["Infrastructure"]
    T["TShark Adapter"]
    F["Filesystem Adapter"]
    R["Repository Implementations"]
    A["Application Services"]
    M["MCP Handlers"]

    S --> C
    S --> I
    S --> T
    S --> F
    S --> R
    S --> A
    S --> M

    A --> T
    A --> F
    A --> R
    M --> A
```

图中 Adapter 与 Repository 通过 Port 接口向应用层提供能力；实际依赖关系由具体构造函数参数体现。

### 10.3 装配示例

```rust
pub struct ApplicationServices {
    pub capture_query: Arc<dyn CaptureQueryService>,
    pub packet_analysis: Arc<dyn PacketAnalysisService>,
    pub task_service: Arc<dyn AnalysisTaskService>,
}
```

Server 装配时：

```rust
let analysis_engine =
    Arc::new(TsharkAnalysisEngine::new(config.tshark.clone()));

let capture_repository =
    Arc::new(FilesystemCaptureRepository::new(config.storage.clone()));

let packet_analysis =
    Arc::new(PacketAnalysisServiceImpl::new(
        capture_repository.clone(),
        analysis_engine.clone(),
    ));
```

示例仅表示组合根的装配职责。

### 10.4 生命周期管理

| 组件 | 建议生命周期 |
|---|---|
| Configuration | Server 生命周期 |
| Application Service | Server 生命周期 |
| Repository Adapter | Server 生命周期 |
| Analysis Engine Adapter | Server 生命周期 |
| ExecutionContext | 单次 Execution |
| Process Supervisor | 单个子进程或执行实例 |
| Stream | 单次流式消费 |
| MCP Handler | Server 生命周期或连接生命周期 |

不得将请求级状态存放在长期复用的服务对象中。

---

## 11. Crate 依赖规范

### 11.1 Workspace 结构

```text
pcap-mcp/
├── Cargo.toml
├── crates/
│   ├── pcap-mcp-server/
│   ├── pcap-mcp/
│   ├── pcap-application/
│   ├── pcap-domain/
│   ├── pcap-ports/
│   ├── pcap-adapter-tshark/
│   ├── pcap-adapter-filesystem/
│   ├── pcap-infrastructure/
│   └── pcap-contracts/
```

### 11.2 允许依赖关系

| Crate | 允许依赖 |
|---|---|
| pcap-domain | 基础 Rust 类型库 |
| pcap-ports | Domain、必要的基础类型 |
| pcap-application | Domain、Ports |
| pcap-adapter-tshark | Ports、必要的 Domain 类型、TShark 相关依赖 |
| pcap-adapter-filesystem | Ports、必要的 Domain 类型 |
| pcap-infrastructure | 基础设施相关库 |
| pcap-contracts | 跨边界 DTO 所需基础库 |
| pcap-mcp | Application、Contracts、rmcp |
| pcap-mcp-server | 各实现 Crate 和装配依赖 |

### 11.3 禁止依赖关系

| 禁止项 | 原因 |
|---|---|
| Domain → Application | 破坏依赖方向 |
| Domain → TShark Adapter | 领域层被技术实现污染 |
| Domain → rmcp | 领域模型与 MCP 耦合 |
| Application → Adapter | 破坏依赖倒置 |
| Application → MCP DTO | 破坏应用边界 |
| Adapter → MCP Handler | 造成反向依赖 |
| MCP Handler → Process | 绕过应用层 |
| MCP Handler → Filesystem | 绕过端口抽象 |

### 11.4 pcap-contracts 使用约束

`pcap-contracts` 只存放真正跨边界的契约类型。

不得将：

- 所有领域对象。
- 所有应用 DTO。
- 所有 Adapter Model。
- 所有内部配置结构。

全部放入 Contracts Crate。

如果某个类型只在单一层内部使用，应留在对应 Crate。

---

## 12. 接口版本与兼容性

### 12.1 接口稳定性

不同接口具有不同稳定性要求：

| 接口 | 兼容性要求 |
|---|---|
| Domain Interface | 内部演进 |
| Application Service | 内部版本兼容 |
| Port Interface | Adapter 实现兼容 |
| MCP Tool Contract | 对外兼容 |
| Result Schema | 必须具有版本识别能力 |

### 12.2 版本化原则

对于需要持久化或跨版本读取的分析结果，应保留：

- schema_version。
- producer_version。
- capture_id。
- task_id。
- execution_id。
- created_at。

结果 Schema 发生不兼容变化时，应通过版本升级或迁移机制处理。

### 12.3 兼容性规则

1. 不得在无版本策略的情况下改变已发布 MCP 参数语义。
2. 不得静默修改统计指标口径。
3. 不得删除已有结果的关键语义字段。
4. 未知字段的处理策略必须明确。
5. 新增可选字段应保持合理的向后兼容性。

---

## 13. 测试与契约验证

### 13.1 Domain 测试

测试重点：

- 领域状态转换。
- 值对象约束。
- 领域服务规则。
- 领域不变量。

Domain 测试不得依赖外部 TShark。

### 13.2 Application 测试

测试重点：

- 应用服务调用顺序。
- Repository 调用。
- Port 调用。
- 领域规则协作。
- 错误映射。
- 任务状态管理。

使用 Mock Port 验证应用服务行为。

### 13.3 Adapter 测试

测试重点：

- Port 契约实现。
- 外部数据转换。
- 文件系统异常。
- TShark 进程异常。
- 流式消费。
- 资源清理。

### 13.4 契约测试

每个 Adapter 必须通过对应 Port 的契约测试。

例如：

```rust
#[tokio::test]
async fn analysis_engine_should_return_valid_packet_stream() {
    // Arrange
    // 构造测试捕获文件和 AnalysisEnginePort 实现

    // Act
    // 调用 query_packets

    // Assert
    // 验证批次输出、结束语义和错误传播
}
```

契约测试必须验证：

- 输入约束。
- 输出结构。
- 错误分类。
- 取消语义。
- 资源生命周期。
- 流结束语义。

### 13.5 架构测试

CI 应验证：

- Domain 不依赖 Application。
- Application 不依赖 Adapter。
- Application 不依赖 rmcp。
- MCP Handler 不直接依赖具体进程实现。
- Crate 依赖图不存在禁止的循环依赖。

---

## 14. 实施约束

本规范要求首期实现遵循以下边界：

1. 不引入完整 CQRS 基础设施。
2. 不引入通用 Repository 框架。
3. 不引入通用工作流引擎。
4. 不引入复杂依赖注入容器。
5. 不引入数据库作为强制依赖。
6. 不为每个 Tool 创建独立 Crate。
7. 不为每个 Port 创建独立 Crate。
8. 不将领域模型转换为纯粹的数据结构集合。
9. 不将 TShark 输出直接作为对外长期接口。
10. 不允许绕过 Application Service 直接执行分析业务。

设计目标是保持明确的依赖方向和职责边界，而不是追求抽象数量最大化。

---

## 15. 验收标准

| 编号 | 验收项 | 合格标准 |
|---|---|---|
| APP-003-AC-001 | 接口分层 | MCP、Application、Domain、Port、Adapter 职责明确 |
| APP-003-AC-002 | Repository | 支持领域对象及分析结果存取 |
| APP-003-AC-003 | Port 抽象 | 外部能力均通过明确接口访问 |
| APP-003-AC-004 | 领域协作 | 领域规则由领域对象或领域服务承担 |
| APP-003-AC-005 | DTO 隔离 | 四类模型不存在直接耦合 |
| APP-003-AC-006 | 错误契约 | 错误分类和传播规则明确 |
| APP-003-AC-007 | 流式接口 | 支持取消、错误传播和资源回收 |
| APP-003-AC-008 | 依赖注入 | 由 Server 组合根统一装配 |
| APP-003-AC-009 | Crate 边界 | 不存在禁止依赖 |
| APP-003-AC-010 | 版本兼容 | 持久化结果具备 Schema 版本 |
| APP-003-AC-011 | 契约测试 | Adapter 通过 Port 契约测试 |
| APP-003-AC-012 | 架构测试 | CI 能验证核心依赖规则 |

---

## 16. PCAP-APP 系列收敛

PCAP-APP 应用架构与用例设计系列正式收敛为以下三份规范：

| 编号 | 文档名称 | 主要内容 | 状态 |
|---|---|---|---|
| PCAP-APP-001 | 分析用例与应用服务规范 | 用例、服务职责、业务编排 | 已完成 |
| PCAP-APP-002 | 分析流程与任务执行规范 | 执行计划、任务生命周期、资源控制 | 已完成 |
| PCAP-APP-003 | 应用接口与领域协作规范 | Repository、Port、DTO、依赖注入 | 已完成 |

**系列收敛约束：**

- 不再追加 PCAP-APP-004。
- 不将已有内容拆分为新的重复规范。
- 后续具体实现细节进入技术设计和代码实现阶段。
- 如需修改上述规范，应通过版本升级维护，而不是持续增加编号。

---

## 17. 全局规范进度

| 系列 | 规划数量 | 已完成 | 状态 |
|---|---:|---:|---|
| PCAP-ARCH | 3 | 3 | 已收敛 |
| PCAP-DOM | 3 | 3 | 已收敛 |
| PCAP-APP | 3 | 3 | 已收敛 |
| **合计** | **9** | **9** | **阶段完成** |

当前已完成产品定位、总体架构、技术架构、领域建模和应用架构设计。

---

## 18. 变更记录

| 版本 | 日期 | 变更说明 |
|---|---|---|
| 1.0.0 | 2026-11-21 | 初始版本，建立应用接口与领域协作规范 |