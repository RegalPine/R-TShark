# PCAP-ARCH-002《总体软件架构设计规范》

| 属性 | 内容 |
|---|---|
| 文档编号 | PCAP-ARCH-002 |
| 文档名称 | 总体软件架构设计规范 |
| 文档版本 | 1.0.0 |
| 文档状态 | Draft |
| 所属项目 | Rust PCAP MCP |
| 所属系列 | PCAP-ARCH |
| 创建日期 | 2026-11-21 |
| 更新日期 | 2026-11-21 |
| 前置规范 | PCAP-ARCH-001 |
| 后续规范 | PCAP-ARCH-003 |

---

# 1. 概述

## 1.1 编写目的

本文档定义 Rust PCAP MCP 的总体软件架构，包括：

- 软件架构模式。
- 系统分层。
- 逻辑组件。
- 组件职责。
- 组件依赖关系。
- 系统交互流程。
- 数据处理流程。
- 进程执行模型。
- MCP 服务架构。
- 架构约束及质量要求。

本文档是后续领域模型设计、MCP 接口设计、TShark 引擎集成和 Rust Workspace 工程设计的总体架构依据。

## 1.2 架构目标

建立一个具备以下特征的软件架构：

1. MCP 协议与业务能力分离。
2. 网络流量领域模型独立于 TShark。
3. 解析引擎可替换。
4. 分析服务可组合。
5. 大文件处理采用流式机制。
6. 进程执行具有统一的安全控制。
7. 分析结果具有标准化数据结构。
8. 本地部署与服务化部署共享核心业务能力。

## 1.3 架构设计原则

| 编号 | 原则 | 说明 |
|---|---|---|
| AP-001 | 分层隔离 | 不同架构层职责明确 |
| AP-002 | 领域独立 | 领域模型不依赖外部解析引擎 |
| AP-003 | 端口适配 | 外部能力通过抽象接口接入 |
| AP-004 | 引擎解耦 | TShark 不直接暴露给业务层 |
| AP-005 | 协议解耦 | MCP 不与分析逻辑耦合 |
| AP-006 | 流式处理 | 大型抓包文件不得默认全量加载 |
| AP-007 | 统一契约 | MCP 输出遵循标准化数据契约 |
| AP-008 | 安全优先 | 外部文件及子进程均视为不可信边界 |
| AP-009 | 可组合分析 | 基础分析能力能够组合形成复杂分析 |
| AP-010 | 渐进扩展 | 首期避免引入不必要的分布式组件 |

---

# 2. 总体架构模式

## 2.1 架构模式选择

采用：

**分层架构（Layered Architecture）+ 六边形架构（Hexagonal Architecture）+ 依赖倒置原则（DIP）。**

其中：

- 分层架构负责划分系统职责。
- 六边形架构负责管理内外部交互边界。
- 依赖倒置负责隔离外部解析引擎和基础设施。

不采用将所有功能集中在 MCP Tool Handler 中的简单脚本式架构。

## 2.2 总体分层

系统划分为六个逻辑层。

| 层级 | 名称 | 核心职责 |
|---|---|---|
| L1 | MCP 接入层 | 对外提供 MCP 服务 |
| L2 | 应用服务层 | 组织和执行分析用例 |
| L3 | 领域层 | 定义网络流量分析领域语义 |
| L4 | 端口接口层 | 定义外部能力抽象 |
| L5 | 适配器层 | 实现 TShark、文件、进程等适配 |
| L6 | 基础设施层 | 提供操作系统及运行时支持 |

## 2.3 总体架构图

```mermaid
flowchart TB
    subgraph External["外部系统"]
        CLIENT[MCP Client]
        AGENT[AI Agent]
        PCAP[PCAP / PCAPNG]
        TSHARK[Wireshark TShark]
    end

    subgraph System["Rust PCAP MCP"]
        subgraph L1["L1 MCP 接入层"]
            MCP[MCP Server]
            TOOLS[Tool Handlers]
            RES[Resource Handlers]
        end

        subgraph L2["L2 应用服务层"]
            APP[Application Services]
            TASK[Task Management]
            QUERY[Query Services]
        end

        subgraph L3["L3 领域层"]
            DOMAIN[Capture / Packet / Protocol]
            CONV[Conversation / Endpoint]
            ANALYSIS[Analysis Result]
        end

        subgraph L4["L4 端口接口层"]
            ENGINEPORT[Packet Analysis Port]
            FILEPORT[Capture Repository Port]
            TASKPORT[Task Execution Port]
        end

        subgraph L5["L5 适配器层"]
            TADAPTER[TShark Adapter]
            FADAPTER[Filesystem Adapter]
            EXEC[Process Executor]
        end

        subgraph L6["L6 基础设施层"]
            OS[Operating System]
            RUNTIME[Tokio Runtime]
            OBS[Logging / Metrics]
        end
    end

    CLIENT --> MCP
    AGENT --> CLIENT
    MCP --> TOOLS
    MCP --> RES
    TOOLS --> APP
    RES --> QUERY
    APP --> DOMAIN
    APP --> ENGINEPORT
    APP --> FILEPORT
    APP --> TASKPORT
    TADAPTER -. implements .-> ENGINEPORT
    FADAPTER -. implements .-> FILEPORT
    EXEC -. supports .-> TADAPTER
    TADAPTER --> TSHARK
    FADAPTER --> PCAP
    EXEC --> OS
    APP --> TASK
    APP --> QUERY
    RUNTIME --> EXEC
    OBS --> APP
```

说明：

1. 图中箭头表示调用或依赖方向。
2. 虚线表示适配器对端口接口的实现关系。
3. 领域层不得反向依赖 MCP、TShark 或操作系统。
4. TShark 属于外部进程，不属于 Rust Workspace 内部组件。

---

# 3. L1 MCP 接入层

## 3.1 层级定位

MCP 接入层负责将 MCP 协议请求转换为应用服务调用，并将应用服务结果转换为 MCP 响应。

不承担协议解析、网络流量统计或领域业务逻辑。

## 3.2 组件划分

| 组件 | 职责 |
|---|---|
| MCP Server | MCP 服务生命周期管理 |
| Tool Registry | 注册和发现 MCP Tools |
| Tool Handler | 接收工具请求 |
| Resource Handler | 提供只读分析资源 |
| Prompt Handler | 提供可选分析提示模板 |
| Transport Adapter | 管理 stdio、Streamable HTTP |

## 3.3 Tool Handler 处理流程

```mermaid
sequenceDiagram
    participant C as MCP Client
    participant M as MCP Server
    participant H as Tool Handler
    participant A as Application Service
    participant R as Response Mapper

    C->>M: tools/call
    M->>H: Dispatch Request
    H->>H: Validate Input Schema
    H->>A: Execute Use Case
    A-->>H: Application Result
    H->>R: Map Result
    R-->>M: MCP Result
    M-->>C: tools/call Response
```

## 3.4 接入层约束

1. 每个 Tool Handler 只负责请求转换和结果映射。
2. 不得直接调用 `Command::new("tshark")`。
3. 不得直接访问 PCAP 文件。
4. 不得在 Tool Handler 中实现复杂统计逻辑。
5. 输入参数必须执行类型、范围及安全校验。
6. 输出必须符合统一响应契约。
7. 工具错误必须转换为可识别的 MCP 错误。

---

# 4. L2 应用服务层

## 4.1 层级定位

应用服务层负责实现具体的网络流量分析用例。

其核心职责是组织领域对象、调用外部端口、协调执行任务并形成结果。

## 4.2 应用服务分类

| 服务编号 | 服务名称 | 主要职责 |
|---|---|---|
| APP-001 | CaptureApplicationService | 抓包文件管理 |
| APP-002 | PacketQueryService | 数据包查询 |
| APP-003 | PacketDetailService | 数据包详情 |
| APP-004 | ProtocolAnalysisService | 协议分析 |
| APP-005 | ConversationAnalysisService | 会话分析 |
| APP-006 | TrafficStatisticsService | 流量统计 |
| APP-007 | ExpertAnalysisService | 专家信息分析 |
| APP-008 | AnalysisTaskService | 分析任务管理 |
| APP-009 | AnalysisSummaryService | 综合结果汇总 |

## 4.3 应用服务职责

应用服务必须：

- 接收标准化请求。
- 验证业务约束。
- 组织分析任务。
- 调用外部端口。
- 转换分析结果。
- 管理任务生命周期。
- 返回统一结果。

应用服务不得：

- 依赖 TShark 的具体命令行参数。
- 将原始 TSV、JSON 或 XML 直接作为领域对象。
- 直接管理 MCP 协议会话。
- 将 AI 推理结果写入协议解析事实。

## 4.4 查询与任务处理

应用服务区分两种执行模式。

### 同步查询

适用于：

- 文件元信息。
- 小规模数据包查询。
- 单个数据包详情。
- 小型统计查询。

### 异步任务

适用于：

- 大型 PCAP 全量分析。
- 长时间字段提取。
- 多阶段分析。
- 需要持续统计或中间结果管理的任务。

任务状态统一定义：

| 状态 | 含义 |
|---|---|
| Pending | 等待执行 |
| Running | 正在执行 |
| Completed | 成功完成 |
| PartiallyCompleted | 部分成功 |
| Failed | 执行失败 |
| Cancelled | 已取消 |
| TimedOut | 执行超时 |

---

# 5. L3 领域层

## 5.1 层级定位

领域层定义网络流量分析的核心概念、对象、关系及业务规则。

领域模型独立于：

- MCP 协议。
- TShark 输出结构。
- 操作系统进程接口。
- JSON 序列化框架。

## 5.2 领域子域

| 子域 | 职责 |
|---|---|
| Capture | 抓包文件及其元信息 |
| Packet | 数据包及帧信息 |
| Protocol | 协议及协议层级 |
| Endpoint | 通信端点 |
| Conversation | 双向通信会话 |
| Flow | 通信方向及流量 |
| Expert | 专家诊断信息 |
| Analysis | 分析结果及证据引用 |

## 5.3 领域模型边界

```mermaid
flowchart TB
    CAP[Capture]
    PACKET[Packet]
    PROTOCOL[Protocol]
    ENDPOINT[Endpoint]
    CONV[Conversation]
    FLOW[Flow]
    EXPERT[ExpertInfo]
    RESULT[AnalysisResult]

    CAP --> PACKET
    CAP --> CONV
    CAP --> RESULT
    PACKET --> PROTOCOL
    CONV --> ENDPOINT
    CONV --> FLOW
    PACKET --> EXPERT
    RESULT --> PACKET
```

## 5.4 领域约束

1. 数据包必须能够关联所属 Capture。
2. 数据包必须能够定位原始帧编号。
3. 协议层级应保留原始解析顺序。
4. 会话必须明确通信双方。
5. Flow 必须具有明确方向。
6. ExpertInfo 必须能够关联相关数据包或帧。
7. AnalysisResult 必须能够追溯分析来源。
8. 不得将 TShark 的原始字段结构直接定义为领域对象。

具体对象属性、关系基数、值对象及领域不变量由 PCAP-DOM 系列定义。

---

# 6. L4 端口接口层

## 6.1 层级定位

端口接口层定义应用服务访问外部能力的抽象契约。

应用服务通过端口接口依赖外部能力，而不是直接依赖 TShark 和文件系统实现。

## 6.2 核心端口

| 编号 | 端口名称 | 职责 |
|---|---|---|
| PORT-001 | PacketAnalysisPort | 协议解析和数据包查询 |
| PORT-002 | CaptureFilePort | 抓包文件访问 |
| PORT-003 | TaskExecutionPort | 外部分析任务执行 |
| PORT-004 | AnalysisResultPort | 分析结果存取 |
| PORT-005 | EngineInfoPort | 解析引擎信息查询 |

## 6.3 接口设计原则

- 接口使用项目自身的数据契约。
- 不暴露 TShark 原始命令行参数。
- 不暴露操作系统进程对象。
- 不要求领域层理解 JSON、TSV 等外部格式。
- 允许未来由其他分析引擎实现相同端口。

## 6.4 依赖倒置

```mermaid
flowchart LR
    APP[Application Service]
    PORT[PacketAnalysisPort]
    TSHARK[TShark Adapter]
    OTHER[Other Engine Adapter]

    APP --> PORT
    TSHARK -. implements .-> PORT
    OTHER -. implements .-> PORT
```

---

# 7. L5 适配器层

## 7.1 层级定位

适配器层负责将系统内部端口契约转换为外部系统能够执行的操作。

## 7.2 TShark Adapter

内部组件：

| 组件 | 职责 |
|---|---|
| TSharkDiscovery | 查找和检测 TShark |
| TSharkVersion | 版本检测 |
| TSharkCommandBuilder | 参数构造 |
| TSharkExecutor | 子进程执行 |
| TSharkOutputReader | 输出流读取 |
| TSharkOutputParser | 输出解析 |
| TSharkFieldMapper | 字段标准化 |
| TSharkErrorMapper | 错误转换 |

## 7.3 Filesystem Adapter

职责：

- 检查文件是否存在。
- 验证文件类型和大小。
- 检查授权路径。
- 获取文件元信息。
- 提供受控文件访问。
- 管理临时文件。

## 7.4 Process Adapter

职责：

- 创建子进程。
- 配置进程参数。
- 分离 stdout 和 stderr。
- 读取进程输出。
- 检查退出状态。
- 处理超时。
- 处理任务取消。
- 清理进程资源。

## 7.5 输出解析策略

| 场景 | TShark 输出 | 处理策略 |
|---|---|---|
| 数据包列表 | fields | 流式解析 |
| 数据包详情 | json | 结构化解析 |
| 大批量数据 | ek | 行级解析 |
| 统计分析 | 原生统计输出或 fields | 统计适配 |
| 人工调试 | text | 仅诊断使用 |

适配器必须隔离不同 TShark 版本可能产生的输出差异。

---

# 8. L6 基础设施层

## 8.1 层级定位

基础设施层负责提供应用运行所需的系统能力。

## 8.2 基础组件

| 组件 | 职责 |
|---|---|
| Tokio Runtime | 异步任务运行 |
| Process Management | 子进程资源管理 |
| Filesystem | 文件访问 |
| Configuration | 配置管理 |
| Logging | 结构化日志 |
| Metrics | 执行指标 |
| Cache | 可选结果缓存 |
| Temporary Storage | 临时数据管理 |

## 8.3 基础设施约束

1. 不得将基础设施实现直接泄露到领域模型。
2. 临时文件必须有清理策略。
3. 日志不得默认记录敏感 Payload。
4. 并发资源必须受统一限制。
5. 系统关闭时必须执行必要的资源清理。

---

# 9. 核心业务交互流程

## 9.1 PCAP 文件解析

```mermaid
sequenceDiagram
    participant C as MCP Client
    participant M as MCP Layer
    participant A as Application
    participant F as File Adapter
    participant E as TShark Adapter
    participant T as TShark

    C->>M: pcap_get_info
    M->>A: GetCaptureInfo
    A->>F: ValidateCapture
    F-->>A: Capture Metadata
    A->>E: GetCaptureStatistics
    E->>T: Execute TShark
    T-->>E: Structured Output
    E-->>A: Normalized Data
    A-->>M: Capture Information
    M-->>C: MCP Response
```

## 9.2 数据包分页查询

```mermaid
sequenceDiagram
    participant C as Client
    participant M as MCP
    participant A as Application
    participant E as TShark Adapter
    participant T as TShark

    C->>M: pcap_get_packets
    M->>A: QueryPackets
    A->>A: Validate Pagination
    A->>E: Execute Packet Query
    E->>T: TShark -T fields
    T-->>E: Streaming TSV
    E->>E: Parse Records
    E-->>A: Packet Batch
    A-->>M: Page Result
    M-->>C: Structured JSON
```

分页必须具有确定性。

对于文件内帧查询，可以使用帧编号作为稳定定位依据。对于复杂过滤条件，应明确过滤后分页的语义，避免将不连续帧误认为连续原始帧。

## 9.3 单包详细解析

```mermaid
sequenceDiagram
    participant C as MCP Client
    participant A as Application
    participant E as TShark Adapter
    participant T as TShark

    C->>A: GetPacketDetail(frame_number)
    A->>E: ParsePacketDetail
    E->>T: TShark -Y frame.number
    T-->>E: JSON Protocol Tree
    E->>E: Parse JSON
    E->>E: Normalize Protocol Layers
    E-->>A: Packet Detail
    A-->>C: Structured Detail
```

## 9.4 大文件分析任务

```mermaid
flowchart TD
    A[Create Analysis Task] --> B[Validate Capture]
    B --> C[Acquire Concurrency Slot]
    C --> D[Start TShark]
    D --> E[Read Output Stream]
    E --> F[Parse Batch]
    F --> G[Update Aggregates]
    G --> H{More Data?}
    H -->|Yes| E
    H -->|No| I[Finalize Result]
    I --> J[Completed]
    E --> K{Timeout / Cancel / Error?}
    K -->|Yes| L[Terminate Process]
    L --> M[Update Task State]
```

---

# 10. 数据处理架构

## 10.1 数据处理链

```mermaid
flowchart LR
    A[PCAP File]
    B[File Validation]
    C[TShark]
    D[Raw Output]
    E[Output Parser]
    F[Field Mapping]
    G[Domain Model]
    H[Analysis Service]
    I[Result Contract]

    A --> B --> C --> D --> E --> F --> G --> H --> I
```

## 10.2 数据处理要求

- 原始文件保持只读。
- 不得将全部数据包默认装入内存。
- 输出解析支持增量处理。
- 数据标准化必须保留来源字段。
- 统计计算应支持增量聚合。
- 错误必须能够定位到对应处理阶段。

## 10.3 结果分级

| 级别 | 数据 | 用途 |
|---|---|---|
| R1 | 原始解析数据 | 引擎适配 |
| R2 | 标准化数据 | 领域及应用处理 |
| R3 | 聚合分析数据 | MCP 查询和统计 |
| R4 | 综合分析结果 | Agent 推理与报告 |

不同级别的数据必须明确来源和转换关系。

---

# 11. MCP 服务架构

## 11.1 服务能力划分

MCP Server 通过三类主要能力对外提供服务：

| 能力 | 用途 |
|---|---|
| Tools | 执行解析和分析操作 |
| Resources | 读取已有分析结果 |
| Prompts | 提供可选分析流程模板 |

## 11.2 Tool 设计原则

1. Tool 表达业务操作，而不是操作系统命令。
2. Tool 输入必须具有明确 JSON Schema。
3. Tool 输出必须具有统一结构。
4. 大结果必须支持分页或任务化处理。
5. 不允许将无限量解析结果直接返回。
6. 工具错误必须具有稳定错误代码。

## 11.3 Resource 设计原则

Resources 用于暴露可读取的分析数据。

首期可以使用：

- Capture Metadata。
- Protocol Statistics。
- Conversation Summary。
- Analysis Summary。

资源访问必须遵循文件和任务的授权范围。

## 11.4 Prompt 设计原则

Prompts 用于帮助 Agent 组织分析流程。

Prompt 不负责替代 TShark，也不负责提供未经验证的分析结论。

---

# 12. 部署架构

## 12.1 Local Mode

首期采用本地部署。

```mermaid
flowchart TB
    C[MCP Client]
    S[Rust PCAP MCP Server]
    A[Application Services]
    T[TShark Process]
    F[Local PCAP Files]
    R[Temporary Results]

    C -->|stdio| S
    S --> A
    A --> T
    T --> F
    A --> R
```

## 12.2 Service Mode

后续支持服务化部署。

```mermaid
flowchart TB
    C1[MCP Client A]
    C2[MCP Client B]
    S[MCP Server]
    A[Application Services]
    Q[Task Manager]
    W1[TShark Worker 1]
    W2[TShark Worker 2]
    F[Capture Storage]
    R[Result Storage]

    C1 --> S
    C2 --> S
    S --> A
    A --> Q
    Q --> W1
    Q --> W2
    W1 --> F
    W2 --> F
    W1 --> R
    W2 --> R
```

Service Mode 必须额外考虑身份认证、授权、租户隔离、文件访问权限和任务配额。

---

# 13. 错误处理架构

## 13.1 错误分类

| 错误类别 | 示例 |
|---|---|
| InputError | 请求参数无效 |
| CaptureError | 文件不存在或格式错误 |
| PermissionError | 无权访问文件 |
| EngineError | TShark 启动失败 |
| EngineVersionError | 不兼容的引擎版本 |
| ParseError | 输出无法解析 |
| TimeoutError | 执行超时 |
| CancelledError | 任务取消 |
| ResourceLimitError | 超出资源限制 |
| InternalError | 内部处理错误 |

## 13.2 错误处理要求

1. 错误必须具有稳定错误代码。
2. 对外错误不得泄露内部敏感路径。
3. 必须保留必要的诊断上下文。
4. 子进程异常退出必须能够识别。
5. 部分成功必须明确标记。
6. 不得将解析失败伪装为成功的空结果。

---

# 14. 可观测性架构

## 14.1 日志

采用结构化日志。

重点记录：

- Tool 调用。
- Capture ID。
- Analysis Task ID。
- TShark 版本。
- 执行耗时。
- 数据包处理数量。
- 解析错误数量。
- 子进程退出状态。

## 14.2 指标

建议监测：

| 指标 | 说明 |
|---|---|
| tool_call_total | MCP 工具调用总数 |
| analysis_duration | 分析耗时 |
| tshark_process_count | TShark 进程数量 |
| packets_processed | 已处理数据包数量 |
| analysis_failed_total | 分析失败次数 |
| output_bytes | 输出字节数量 |
| active_tasks | 活跃任务数量 |

## 14.3 关联标识

每次分析必须具有：

- Request ID。
- Capture ID。
- Task ID（任务化场景）。
- Engine Execution ID。

便于跨 MCP、应用服务和 TShark 进程追踪执行过程。

---

# 15. 架构质量约束

| 编号 | 质量属性 | 约束 |
|---|---|---|
| Q-001 | 可维护性 | 分层职责明确 |
| Q-002 | 可扩展性 | 支持新解析引擎适配 |
| Q-003 | 可测试性 | 核心应用服务可独立测试 |
| Q-004 | 性能 | 大文件采用流式处理 |
| Q-005 | 安全性 | 受控文件访问和进程执行 |
| Q-006 | 可靠性 | 任务异常必须可感知 |
| Q-007 | 可观测性 | 具备统一执行日志 |
| Q-008 | 兼容性 | 适配不同 TShark 版本 |
| Q-009 | 可移植性 | 不依赖单一操作系统 |
| Q-010 | 可组合性 | 分析能力可以组合调用 |

---

# 16. 架构决策约束

| 编号 | 决策 | 约束 |
|---|---|---|
| ADR-ARCH-001 | 分层 + 六边形架构 | 作为基础架构模式 |
| ADR-ARCH-002 | 领域独立 | 领域模型不得依赖 TShark |
| ADR-ARCH-003 | 外部进程调用 | TShark 通过子进程运行 |
| ADR-ARCH-004 | 结构化输出 | 使用统一结果模型 |
| ADR-ARCH-005 | 流式解析 | 禁止默认全量加载 |
| ADR-ARCH-006 | MCP 解耦 | MCP 不承载领域业务逻辑 |
| ADR-ARCH-007 | 首期本地部署 | 首期使用 stdio |
| ADR-ARCH-008 | 适配器扩展 | 支持后续引擎替换 |

---

# 17. 架构验收标准

| 编号 | 验收项目 | 验收标准 |
|---|---|---|
| AC-001 | 分层架构 | 六层职责清晰 |
| AC-002 | MCP 隔离 | MCP Handler 不直接调用 TShark |
| AC-003 | 领域隔离 | Domain 不依赖 TShark 数据结构 |
| AC-004 | 引擎适配 | 通过统一端口访问解析引擎 |
| AC-005 | 文件隔离 | 文件访问通过适配器 |
| AC-006 | 流式处理 | 大文件支持增量读取 |
| AC-007 | 任务管理 | 支持任务状态管理 |
| AC-008 | 资源控制 | 支持并发、超时和取消 |
| AC-009 | 错误处理 | 错误能够分类和追踪 |
| AC-010 | 部署扩展 | 核心业务不绑定 stdio |

---

# 18. 与后续规范的关系

| 后续文档 | 本规范提供的约束 |
|---|---|
| PCAP-ARCH-003 | 技术选型和依赖边界 |
| PCAP-DOM-001 | 领域层边界 |
| PCAP-MCP-001 | MCP 接入层结构 |
| PCAP-ENG-001 | 引擎适配器结构 |
| PCAP-ENG-002 | 数据处理链和标准化边界 |
| PCAP-QUAL-001 | 安全架构要求 |
| PCAP-QUAL-002 | 架构质量和测试要求 |

---

# 19. 变更记录

| 版本 | 日期 | 变更说明 |
|---|---|---|
| 1.0.0 | 2026-11-21 | 初始版本，定义总体软件架构 |
