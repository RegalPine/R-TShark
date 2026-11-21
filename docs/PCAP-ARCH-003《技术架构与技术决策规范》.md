# PCAP-ARCH-003《技术架构与技术决策规范》

| 属性 | 内容 |
|---|---|
| 文档编号 | PCAP-ARCH-003 |
| 文档名称 | 技术架构与技术决策规范 |
| 文档版本 | 1.0.0 |
| 文档状态 | Draft |
| 所属项目 | Rust PCAP MCP |
| 所属系列 | PCAP-ARCH |
| 创建日期 | 2026-11-21 |
| 更新日期 | 2026-11-21 |
| 前置规范 | PCAP-ARCH-001、PCAP-ARCH-002 |
| 后续规范 | PCAP-DOM-001 |

---

# 1. 概述

## 1.1 编写目的

本文档用于确定 Rust PCAP MCP 项目的技术架构、技术选型、工程组织、依赖关系、运行机制及技术决策。

主要包括：

1. Rust 技术栈。
2. Cargo Workspace 工程结构。
3. Crate 职责和依赖约束。
4. MCP SDK 与通信机制。
5. TShark 进程调用机制。
6. TShark 输出处理技术。
7. 异步任务和并发控制。
8. 数据序列化与标准化。
9. 配置、日志及错误处理。
10. 跨平台及部署策略。
11. 技术决策记录。

## 1.2 适用范围

本文档约束：

- 项目技术选型。
- Rust 工程初始化。
- Cargo Workspace 组织。
- 内部 Crate 设计。
- 外部依赖管理。
- TShark 适配实现。
- MCP Server 实现。
- 本地及服务化部署。

## 1.3 技术架构目标

构建一个：

- 纯 Rust 业务实现。
- 基于官方 MCP Rust SDK。
- 以 TShark 为协议解析引擎。
- 支持异步和流式数据处理。
- 支持跨平台运行。
- 具备安全资源控制能力。
- 具有良好可测试性和可扩展性。

的网络流量分析 MCP Server。

---

# 2. 技术栈选型

## 2.1 核心技术栈

| 技术类别 | 技术选型 | 用途 | 必选 |
|---|---|---|---|
| 开发语言 | Rust Stable | 核心实现 | 是 |
| 异步运行时 | Tokio | 异步任务执行 | 是 |
| MCP SDK | rmcp | MCP 服务 | 是 |
| 序列化 | Serde | 数据序列化 | 是 |
| JSON | serde_json | JSON 处理 | 是 |
| Schema | schemars | JSON Schema | 是 |
| 命令行 | clap | CLI 参数解析 | 是 |
| 配置管理 | config | 配置加载 | 是 |
| 日志 | tracing | 结构化日志 | 是 |
| 日志订阅 | tracing-subscriber | 日志输出 | 是 |
| 错误处理 | thiserror | 类型化错误 | 是 |
| 异步扩展 | tokio-util | 取消及异步辅助 | 是 |
| 临时文件 | tempfile | 临时数据管理 | 测试及按需 |
| 时间处理 | time | 时间戳处理 | 是 |
| 测试 | tokio-test | 异步测试 | 测试 |
| 性能测试 | criterion | 性能基准 | 可选 |

## 2.2 技术选型原则

1. 优先采用成熟、维护活跃的 Rust Crate。
2. 优先采用官方 MCP SDK。
3. 避免引入功能重复的依赖。
4. 不为简单功能引入大型框架。
5. 不在首期引入数据库。
6. 不在首期引入消息队列。
7. 不通过 Rust 重新实现 Wireshark 协议解析能力。
8. 优先使用 Tokio 生态保持异步模型一致。

## 2.3 MCP SDK

采用：

`rmcp`

项目地址：

https://github.com/modelcontextprotocol/rust-sdk

官方文档：

https://rust.sdk.modelcontextprotocol.io/

选择理由：

- 官方 Rust SDK。
- 支持 MCP Server。
- 支持 Tools。
- 支持 Resources。
- 支持 Prompts。
- 支持 stdio。
- 支持 Streamable HTTP。
- 与 Tokio 异步运行时集成。

首期仅启用服务端及 stdio 所需功能，避免启用不必要的客户端、认证和 HTTP 依赖。

具体 Feature 以锁定版本的 SDK 文档为准。

## 2.4 TShark

采用 Wireshark 官方 TShark。

官方网站：

https://www.wireshark.org/

命令手册：

https://www.wireshark.org/docs/man-pages/tshark.html

使用方式：

- Rust 负责创建和管理子进程。
- TShark 负责读取抓包文件。
- TShark 负责协议解析。
- Rust 负责读取解析结果。
- Rust 负责领域模型映射和分析。

不通过 FFI 将 Wireshark 内部 C 代码直接嵌入 Rust 项目。

---

# 3. Rust Workspace 工程架构

## 3.1 工程组织原则

采用 Cargo Workspace。

按架构职责拆分 Crate，而不是按 MCP Tool 数量拆分 Crate。

要求：

1. 领域模型独立。
2. 应用服务独立。
3. MCP 协议适配独立。
4. TShark 适配独立。
5. 基础设施实现独立。
6. 可独立测试各个核心模块。
7. 避免过度拆分微型 Crate。

## 3.2 Workspace 目录结构

```text
rust-pcap-mcp/
│
├── Cargo.toml
├── Cargo.lock
├── rust-toolchain.toml
├── rustfmt.toml
├── clippy.toml
├── .gitignore
├── README.md
├── LICENSE
│
├── crates/
│   │
│   ├── pcap-mcp-server/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── main.rs
│   │       ├── bootstrap.rs
│   │       ├── config.rs
│   │       └── shutdown.rs
│   │
│   ├── pcap-mcp/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── server.rs
│   │       ├── tools/
│   │       ├── resources/
│   │       ├── prompts/
│   │       └── error_mapper.rs
│   │
│   ├── pcap-application/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── capture/
│   │       ├── packet/
│   │       ├── protocol/
│   │       ├── conversation/
│   │       ├── statistics/
│   │       ├── expert/
│   │       └── task/
│   │
│   ├── pcap-domain/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── capture/
│   │       ├── packet/
│   │       ├── protocol/
│   │       ├── endpoint/
│   │       ├── conversation/
│   │       ├── flow/
│   │       ├── expert/
│   │       └── analysis/
│   │
│   ├── pcap-ports/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── capture_reader.rs
│   │       ├── packet_analyzer.rs
│   │       ├── task_executor.rs
│   │       ├── result_store.rs
│   │       └── engine_info.rs
│   │
│   ├── pcap-adapter-tshark/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── discovery/
│   │       ├── version/
│   │       ├── command/
│   │       ├── executor/
│   │       ├── output/
│   │       ├── fields/
│   │       └── mapper/
│   │
│   ├── pcap-adapter-filesystem/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── capture/
│   │       ├── validation/
│   │       └── temporary/
│   │
│   ├── pcap-infrastructure/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── config/
│   │       ├── logging/
│   │       ├── metrics/
│   │       ├── concurrency/
│   │       └── runtime/
│   │
│   └── pcap-contracts/
│       ├── Cargo.toml
│       └── src/
│           ├── lib.rs
│           ├── common/
│           ├── request/
│           ├── response/
│           └── error/
│
├── tests/
│   ├── integration/
│   ├── compatibility/
│   ├── fixtures/
│   └── performance/
│
├── configs/
│   ├── default.toml
│   └── development.toml
│
└── docs/
    ├── architecture/
    ├── domain/
    ├── mcp/
    ├── engine/
    └── quality/
```

## 3.3 Crate 职责

### pcap-mcp-server

系统启动入口。

负责：

- CLI 参数解析。
- 配置加载。
- 依赖装配。
- Tokio Runtime 启动。
- MCP Server 启动。
- 优雅关闭。

### pcap-mcp

MCP 协议适配。

负责：

- MCP Server Handler。
- Tool 注册。
- Tool 请求处理。
- Resource 注册。
- Prompt 注册。
- MCP 错误映射。

### pcap-application

应用用例实现。

负责：

- 抓包文件查询。
- 数据包分析。
- 协议分析。
- 会话分析。
- 流量统计。
- 分析任务管理。
- 分析结果组织。

### pcap-domain

领域模型及领域规则。

负责：

- Capture。
- Packet。
- Protocol。
- Endpoint。
- Conversation。
- Flow。
- ExpertInfo。
- AnalysisResult。

### pcap-ports

定义应用层访问外部能力的抽象接口。

负责：

- 抓包读取接口。
- 数据包分析接口。
- 引擎信息接口。
- 任务执行接口。
- 分析结果存储接口。

### pcap-adapter-tshark

TShark 引擎适配实现。

负责：

- TShark 发现。
- 版本检测。
- 命令构造。
- 子进程执行。
- 输出读取。
- 输出解析。
- 字段映射。

### pcap-adapter-filesystem

文件系统适配。

负责：

- 文件访问。
- 文件校验。
- 路径授权。
- 临时文件管理。

### pcap-infrastructure

通用运行设施。

负责：

- 日志。
- 配置。
- 并发控制。
- 指标。
- 运行时辅助。

### pcap-contracts

跨边界数据契约。

负责：

- 请求 DTO。
- 响应 DTO。
- 分页契约。
- 统一错误代码。
- 通用标识类型。

领域对象不得为了复用而直接放入 pcap-contracts。

---

# 4. Crate 依赖关系

## 4.1 依赖原则

必须遵循：

**依赖方向由外向内，领域核心不依赖外部技术实现。**

## 4.2 依赖关系图

```mermaid
flowchart TB
    SERVER[pcap-mcp-server]
    MCP[pcap-mcp]
    APP[pcap-application]
    DOMAIN[pcap-domain]
    PORTS[pcap-ports]
    CONTRACTS[pcap-contracts]
    TSHARK[pcap-adapter-tshark]
    FS[pcap-adapter-filesystem]
    INFRA[pcap-infrastructure]

    SERVER --> MCP
    SERVER --> APP
    SERVER --> TSHARK
    SERVER --> FS
    SERVER --> INFRA

    MCP --> APP
    MCP --> CONTRACTS

    APP --> DOMAIN
    APP --> PORTS
    APP --> CONTRACTS

    PORTS --> DOMAIN

    TSHARK --> PORTS
    TSHARK --> DOMAIN
    TSHARK --> CONTRACTS

    FS --> PORTS
    FS --> DOMAIN

    INFRA --> CONTRACTS
```

## 4.3 依赖约束

| 来源 | 允许依赖 | 禁止依赖 |
|---|---|---|
| pcap-domain | 基础类型及领域依赖 | MCP、TShark、Tokio |
| pcap-ports | Domain | MCP、TShark 实现 |
| pcap-application | Domain、Ports、Contracts | 具体 TShark 命令 |
| pcap-mcp | Application、Contracts | TShark Adapter |
| pcap-adapter-tshark | Ports、Domain、Contracts | MCP |
| pcap-adapter-filesystem | Ports、Domain | MCP |
| pcap-infrastructure | 通用设施 | 领域业务逻辑 |
| pcap-mcp-server | 系统装配所需模块 | 不得承载业务实现 |

## 4.4 依赖检查

必须将依赖方向检查纳入 CI。

禁止：

- Domain 依赖 Application。
- Domain 依赖 Adapter。
- Application 依赖具体 TShark 命令构造器。
- MCP Handler 直接操作文件系统。
- Adapter 反向依赖 MCP。

---

# 5. Rust 编码规范

## 5.1 Rust 版本

采用 Rust Stable。

通过 `rust-toolchain.toml` 固定项目开发工具链版本。

生产环境构建应记录 Rust 编译器版本。

## 5.2 编码要求

1. 遵循 Rust 官方命名规范。
2. 公共接口必须具有文档注释。
3. 避免不必要的 `unsafe`。
4. 优先使用强类型表达业务语义。
5. 使用 `Result` 表达可恢复错误。
6. 避免使用字符串传递内部错误类型。
7. 避免不必要的 Clone。
8. 对大型数据优先采用流式处理。
9. 不在同步阻塞任务中执行耗时解析操作。
10. 禁止在 MCP stdio 模式下向 stdout 输出调试日志。

## 5.3 错误处理

领域和基础设施错误采用 thiserror。

应用层负责错误分类和上下文组织。

MCP 层负责将内部错误转换为稳定的外部错误契约。

错误处理不得依赖字符串匹配来识别所有错误类别。

## 5.4 异步设计

采用 Tokio。

以下操作采用异步处理：

- 子进程管理。
- stdout 读取。
- stderr 读取。
- MCP 请求处理。
- 任务管理。
- 异步文件操作。

纯 CPU 密集型分析如果出现明显阻塞，应采用专用阻塞线程池或独立工作线程，不得阻塞 Tokio 核心执行器。

---

# 6. TShark 引擎集成技术

## 6.1 集成模式

采用外部子进程模式。

不采用：

- Shell 命令拼接。
- C FFI 直接调用 Wireshark。
- 将 TShark 作为内部库链接。
- 将协议解析逻辑复制到 Rust。

## 6.2 进程管理

采用：

`tokio::process::Command`

基本执行要求：

1. 使用独立参数传递。
2. 设置受控工作目录。
3. 限制环境变量。
4. stdout 与 stderr 分别读取。
5. 使用流式读取。
6. 监测进程退出状态。
7. 支持超时。
8. 支持主动取消。
9. 清理子进程。
10. 限制并发执行数量。

应特别注意 Tokio 子进程的生命周期：仅丢弃 Child Handle 默认不会保证进程立即终止。因此必须明确配置 `kill_on_drop`，并在正常取消及超时路径中主动 kill 和 wait。

## 6.3 TShark 参数管理

所有参数必须由专用 Command Builder 构造。

不得让 MCP Tool 直接接收任意命令行参数数组。

主要参数：

| 参数 | 用途 |
|---|---|
| `-r` | 读取抓包文件 |
| `-T fields` | 字段输出 |
| `-T json` | JSON 输出 |
| `-T ek` | NDJSON 输出 |
| `-e` | 指定提取字段 |
| `-E` | 字段输出格式 |
| `-Y` | Display Filter |
| `-n` | 禁止名称解析 |
| `-c` | 限制处理数据包数量 |
| `-j` | 指定 JSON 协议树范围 |
| `-J` | 指定完整协议树范围 |
| `-v` | 版本信息 |

以上参数必须依据具体任务构造，不能无差别全部传递。

## 6.4 输出模式选择

| 场景 | 输出模式 | 说明 |
|---|---|---|
| 数据包摘要 | fields | 默认模式 |
| 自定义字段提取 | fields | 按需提取 |
| 单包详细信息 | json | 获取协议树 |
| 大批量结构化输出 | ek | NDJSON 流式处理 |
| 人工调试 | text | 非业务默认输出 |

### fields 模式约束

必须显式定义：

- 字段顺序。
- 字段分隔符。
- 多值字段分隔符。
- 空值表达。
- 重复字段处理。
- 编码策略。

不得假设所有字段均为单值，也不得在未验证转义规则的情况下直接按 Tab 拆分任意输出。

### JSON 模式约束

- 采用增量读取或受控单包解析。
- 限制最大响应尺寸。
- 解析后转换为项目内部模型。
- 不将完整 TShark JSON 作为默认 MCP 响应。

### EK 模式约束

- 按行处理 NDJSON。
- 识别数据包记录与索引等辅助记录。
- 支持异常行诊断。
- 不将全部输出一次性载入内存。

## 6.5 Display Filter

Display Filter 是 Wireshark 解析后的显示过滤表达式。

使用 `-Y` 参数。

必须区分：

- Capture Filter：`-f`
- Display Filter：`-Y`

本项目首期主要处理已有抓包文件，因此默认采用 Display Filter。

过滤器应实施长度限制、语法校验及错误反馈。不得将 Display Filter 与 Shell 命令拼接。

## 6.6 统计能力

统计功能优先考虑：

1. TShark 原生统计能力。
2. fields 输出后由 Rust 增量聚合。
3. 必要时采用专用输出解析器。

对于原生统计输出，不得假设其文本格式永久稳定，必须建立对应版本的集成测试。

---

# 7. MCP 技术实现

## 7.1 SDK

采用 rmcp。

## 7.2 首期 Feature

根据锁定版本启用：

- server。
- macros。
- schemars。
- transport-io。

其他 Feature 按实际需求启用。

## 7.3 传输协议

首期：

stdio。

后续：

Streamable HTTP。

## 7.4 stdout 和 stderr

stdio 是 MCP 通信通道。

因此：

- stdout 只能用于 MCP 协议消息。
- 日志输出到 stderr。
- 不得使用 println! 输出调试内容。
- 启动诊断不得污染 MCP 消息流。

## 7.5 Tool Schema

每个 Tool 必须明确：

- 工具名称。
- 工具描述。
- 输入 Schema。
- 必填字段。
- 默认值。
- 字段约束。
- 错误代码。
- 输出结构。

Schema 应能够准确反映实际业务限制。

## 7.6 响应格式

采用统一响应结构：

```json
{
  "success": true,
  "request_id": "req_001",
  "data": {},
  "metadata": {
    "capture_id": "cap_001",
    "execution_time_ms": 120
  },
  "error": null
}
```

说明：

- 成功时 `data` 包含业务结果。
- 失败时 `error` 包含错误信息。
- 具体 MCP 协议返回仍须遵循 SDK 的标准结构。
- 不得把项目内部 JSON 外壳误认为 MCP 协议本身的强制结构。

---

# 8. 异步任务及并发控制

## 8.1 并发模型

采用 Tokio 多任务模型。

一个 TShark 分析任务对应一个受控执行单元。

## 8.2 并发限制

通过 Semaphore 控制：

- 最大 TShark 进程数。
- 最大分析任务数。
- 最大并发文件读取数。
- 最大输出处理任务数。

配置项必须可调整。

## 8.3 任务取消

采用 CancellationToken 或等价机制。

取消流程：

1. 标记任务取消。
2. 通知执行器。
3. 终止 TShark 子进程。
4. 等待子进程退出。
5. 关闭输出管道。
6. 清理临时文件。
7. 更新任务状态。

## 8.4 超时管理

至少支持：

- 进程启动超时。
- 单次查询超时。
- 完整分析任务超时。
- 输出处理超时或资源限制。

不同超时策略必须分开配置。

---

# 9. 配置管理

## 9.1 配置格式

采用 TOML。

## 9.2 配置结构

建议配置文件：

`configs/default.toml`

```toml
[application]
name = "rust-pcap-mcp"
environment = "production"

[mcp]
transport = "stdio"

[tshark]
binary_path = "tshark"
startup_timeout_seconds = 10
execution_timeout_seconds = 300
max_concurrent_processes = 2
disable_name_resolution = true

[filesystem]
allowed_roots = []
max_capture_size_mb = 1024
temporary_directory = ""

[analysis]
default_page_size = 100
max_page_size = 1000
max_response_bytes = 10485760

[logging]
level = "info"
format = "json"
```

以上数值为初始配置建议，不代表经过性能测试的最终容量指标。

## 9.3 配置优先级

建议：

1. 默认配置。
2. 外部配置文件。
3. 环境变量。
4. 命令行参数。

高优先级覆盖低优先级。

## 9.4 敏感配置

日志不得打印敏感配置。

配置文件不得保存不必要的用户凭据。

---

# 10. 日志与可观测性

## 10.1 日志框架

采用：

- tracing。
- tracing-subscriber。

## 10.2 日志字段

统一包含：

| 字段 | 说明 |
|---|---|
| timestamp | 时间 |
| level | 日志级别 |
| target | 模块 |
| request_id | 请求编号 |
| capture_id | 抓包文件编号 |
| task_id | 任务编号 |
| execution_id | 引擎执行编号 |
| duration_ms | 执行耗时 |

## 10.3 日志级别

| 级别 | 用途 |
|---|---|
| ERROR | 执行失败 |
| WARN | 异常但可继续 |
| INFO | 生命周期及关键操作 |
| DEBUG | 调试信息 |
| TRACE | 详细诊断 |

不得默认输出完整 Payload 或敏感报文内容。

---

# 11. 跨平台技术架构

## 11.1 目标平台

| 操作系统 | 支持目标 |
|---|---|
| Linux | 首要支持 |
| macOS | 支持 |
| Windows | 支持 |

## 11.2 平台差异

重点处理：

- TShark 安装位置。
- 可执行文件发现。
- 文件路径格式。
- 临时目录。
- 进程终止。
- 子进程及其子进程管理。
- 文件权限。
- 环境变量。

## 11.3 TShark 发现机制

发现优先级：

1. 用户明确配置的绝对路径。
2. 应用配置指定路径。
3. 系统 PATH。

启动时执行版本检测。

如果 TShark 不存在，必须提供明确错误，不得静默降级为不完整解析模式。

## 11.4 版本兼容

记录：

- TShark 版本。
- Wireshark 版本。
- 支持的字段集合。
- 适配器版本。

字段兼容性通过运行时检测及测试样本维护。

---

# 12. 构建与发布

## 12.1 构建工具

采用 Cargo。

## 12.2 常用命令

```bash
cargo check --workspace

cargo test --workspace

cargo fmt --all -- --check

cargo clippy --workspace --all-targets -- -D warnings

cargo build --release
```

## 12.3 依赖管理

- 必须提交 Cargo.lock。
- 生产构建应使用锁定依赖。
- 定期检查安全公告。
- 新增依赖必须说明必要性。
- 不得随意引入未经维护的依赖。

## 12.4 发布产物

首期：

```text
rust-pcap-mcp
```

独立可执行文件。

运行时依赖：

- Rust 项目编译产物。
- 已安装的 Wireshark TShark。
- 操作系统运行环境。

不默认将 Wireshark 二进制和协议插件全部打包进 Rust 可执行文件。

---

# 13. 测试技术架构

## 13.1 测试层次

| 测试类型 | 测试对象 |
|---|---|
| Unit Test | 领域规则、参数构造、字段映射 |
| Application Test | 应用服务 |
| Adapter Test | TShark、文件系统适配 |
| MCP Test | Tool Schema、请求响应 |
| Integration Test | 完整调用链 |
| Compatibility Test | TShark 版本兼容 |
| Performance Test | 大文件及高包数处理 |

## 13.2 TShark 测试策略

建立固定 PCAP 测试样本库。

每个样本应记录：

- 样本编号。
- 文件格式。
- 文件大小。
- 数据包数量。
- 协议范围。
- 预期解析字段。
- 测试用途。

## 13.3 模拟机制

应用服务测试必须能够使用 Mock Port。

不得要求每个应用服务单元测试都启动真实 TShark。

TShark Adapter 的集成测试必须使用真实引擎。

---

# 14. 技术决策记录（ADR）

## ADR-001：开发语言

决策：Rust Stable。

理由：

- 高性能。
- 内存安全。
- 适合系统进程管理。
- 适合流式数据处理。
- 具备良好的跨平台能力。

## ADR-002：协议解析引擎

决策：Wireshark TShark。

理由：

- 成熟的协议解析能力。
- 支持大量网络协议。
- 支持 Display Filter。
- 支持结构化字段输出。
- 避免重复实现协议解析。

## ADR-003：MCP SDK

决策：官方 rmcp。

理由：

- 官方维护。
- 支持服务端开发。
- 支持标准 MCP 能力。
- 支持 Tokio。

## ADR-004：异步运行时

决策：Tokio。

理由：

- 子进程管理。
- 异步 IO。
- 并发控制。
- 任务取消。
- 与 rmcp 生态兼容。

## ADR-005：架构组织

决策：Cargo Workspace + 多 Crate。

理由：

- 模块边界明确。
- 依赖关系可控。
- 支持独立测试。
- 支持未来扩展。

## ADR-006：TShark 调用方式

决策：外部子进程。

理由：

- 与 Wireshark 解耦。
- 不需要 C FFI。
- 便于独立升级。
- 便于进程隔离。

## ADR-007：输出模式

决策：fields 为默认摘要模式，json 为详细解析模式，ek 为批量流式扩展模式。

理由：

- 降低常规查询输出成本。
- 满足详细协议树需求。
- 支持大规模数据处理。

## ADR-008：首期传输协议

决策：stdio。

理由：

- 本地部署简单。
- 适合 MCP Client 启动子进程。
- 不需要 HTTP 服务设施。

## ADR-009：首期存储

决策：文件系统和临时文件。

理由：

- 当前不需要持久化复杂数据。
- 降低部署复杂度。
- 未来可增加结果存储适配器。

## ADR-010：安全执行

决策：受控子进程执行和文件访问白名单。

理由：

- 防止命令注入。
- 限制文件访问。
- 控制资源消耗。
- 降低恶意 PCAP 风险。

## ADR-011：配置格式

决策：TOML。

理由：

- 适合本地服务配置。
- 可读性较好。
- 与 Rust 生态兼容。

## ADR-012：日志框架

决策：tracing。

理由：

- 异步上下文关联。
- 结构化日志。
- 支持分布式追踪扩展。

---

# 15. 技术验收标准

| 编号 | 验收项目 | 验收标准 |
|---|---|---|
| AC-001 | Rust 工程 | Cargo Workspace 正常构建 |
| AC-002 | Crate 边界 | 满足依赖约束 |
| AC-003 | MCP SDK | 成功启动 MCP Server |
| AC-004 | stdio | 不污染协议输出 |
| AC-005 | TShark | 能检测并调用 TShark |
| AC-006 | 字段输出 | 正确解析 fields 输出 |
| AC-007 | JSON 输出 | 正确解析详细协议结构 |
| AC-008 | 异步处理 | 支持异步进程执行 |
| AC-009 | 取消 | 能够终止并清理执行任务 |
| AC-010 | 资源控制 | 支持并发、超时及输出限制 |
| AC-011 | 配置 | 支持配置文件和环境变量 |
| AC-012 | 日志 | 具有统一结构化日志 |
| AC-013 | 跨平台 | 支持目标操作系统构建 |
| AC-014 | 测试 | 单元及集成测试通过 |
| AC-015 | 发布 | 生成独立可执行文件 |

---

# 16. 后续技术约束

后续规范和实现必须遵循：

1. PCAP-DOM 不依赖 MCP SDK。
2. PCAP-MCP 不直接操作 TShark 子进程。
3. PCAP-ENG 必须遵循本规范的引擎集成机制。
4. PCAP-QUAL 必须遵循本规范的测试和资源控制要求。
5. Rust 工程实现必须遵循 Cargo Workspace 依赖边界。
6. 新增依赖必须经过技术评估。
7. 修改已确定的技术决策必须记录 ADR 变更。
8. 不得在没有架构评估的情况下引入数据库、消息队列或额外解析引擎。

---

# 17. 参考资料

1. Rust 官方文档：https://doc.rust-lang.org/
2. Tokio：https://tokio.rs/
3. Tokio Process：https://docs.rs/tokio/latest/tokio/process/
4. MCP Rust SDK：https://github.com/modelcontextprotocol/rust-sdk
5. rmcp 文档：https://rust.sdk.modelcontextprotocol.io/
6. Wireshark：https://www.wireshark.org/
7. TShark 手册：https://www.wireshark.org/docs/man-pages/tshark.html
8. Cargo Workspace：https://doc.rust-lang.org/cargo/reference/workspaces.html

---

# 18. 变更记录

| 版本 | 日期 | 变更说明 |
|---|---|---|
| 1.0.0 | 2026-11-21 | 初始版本，确定技术栈及工程架构 |
