 
# PCAP-TECH-001《Rust Workspace 与 Crate 设计规范》

| 文档属性 | 内容 |
|---|---|
| 文档编号 | PCAP-TECH-001 |
| 文档名称 | Rust Workspace 与 Crate 设计规范 |
| 所属系列 | PCAP-TECH 技术详细设计系列 |
| 文档版本 | 1.0.0 |
| 文档状态 | 基线规范 |
| 适用项目 | Rust TShark PCAP MCP Server |
| 前置规范 | PCAP-ARCH-001～003、PCAP-DOM-001～003、PCAP-APP-001～003 |

---

## 1. 目的

本规范定义 PCAP MCP Server 的 Rust Workspace 组织方式、Crate 职责、模块边界、依赖方向、Cargo 配置和工程约束。

目标：

1. 建立清晰、可维护的 Rust 多 Crate 工程结构。
2. 落实分层架构、六边形架构和依赖倒置原则。
3. 隔离 MCP 协议、领域模型、应用服务和 TShark 实现。
4. 降低未来替换解析引擎、增加传输方式的成本。
5. 避免过度拆分和无实际价值的抽象。

本规范是工程结构基线，不要求为了满足分层而创建大量空模块或抽象接口。

## 2. 设计原则

### 2.1 依赖方向原则

依赖必须由外向内，领域层不依赖外部技术。

```mermaid
flowchart TB
    SERVER["pcap-mcp-server"]
    MCP["pcap-mcp"]
    APP["pcap-application"]
    DOMAIN["pcap-domain"]
    PORTS["pcap-ports"]
    CONTRACTS["pcap-contracts"]
    TSHARK["pcap-adapter-tshark"]
    FS["pcap-adapter-filesystem"]
    INFRA["pcap-infrastructure"]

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

    TSHARK --> PORTS
    TSHARK --> DOMAIN
    FS --> PORTS
    FS --> DOMAIN
    INFRA --> PORTS
    INFRA --> DOMAIN
```

### 2.2 职责单一原则

每个 Crate 必须拥有明确的业务或技术边界。

禁止：
- 将所有代码集中在 Server Crate。
- 将领域对象、MCP DTO、TShark 输出模型混合定义。
- 为了复用而把所有公共类型放入一个 Common Crate。
- 让 Application 直接依赖 TShark Adapter。
- 让 Domain 依赖 Tokio、Serde、rmcp 等基础设施技术。

### 2.3 最小充分拆分原则

首期采用 9 个 Crate。

如果某个模块尚无独立职责，不得仅为了预留未来扩展而创建 Crate。

## 3. Workspace 总体结构

### 3.1 目录结构

```text
pcap-mcp/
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
│   ├── pcap-mcp-server/
│   ├── pcap-mcp/
│   ├── pcap-application/
│   ├── pcap-domain/
│   ├── pcap-ports/
│   ├── pcap-adapter-tshark/
│   ├── pcap-adapter-filesystem/
│   ├── pcap-infrastructure/
│   └── pcap-contracts/
│
├── config/
│   ├── default.toml
│   └── development.toml
│
├── tests/
│   ├── fixtures/
│   └── integration/
│
├── docs/
│   ├── architecture/
│   ├── domain/
│   ├── application/
│   └── technical/
│
└── scripts/
    ├── check.sh
    └── test.sh
```

### 3.2 Crate 清单

| Crate | 类型 | 核心职责 |
|---|---|---|
| pcap-mcp-server | Binary | 程序入口、配置加载、依赖装配 |
| pcap-mcp | Library | MCP 协议接入与请求响应转换 |
| pcap-application | Library | 应用服务、用例编排、任务执行 |
| pcap-domain | Library | 领域对象、值对象、领域规则 |
| pcap-ports | Library | 外部依赖端口与能力抽象 |
| pcap-adapter-tshark | Library | TShark 进程与解析输出适配 |
| pcap-adapter-filesystem | Library | 本地文件访问与文件元数据适配 |
| pcap-infrastructure | Library | 配置、日志、运行时支持 |
| pcap-contracts | Library | 跨边界 API 契约和共享 DTO |

## 4. 各 Crate 详细职责

### 4.1 pcap-mcp-server

**定位：系统组合根（Composition Root）。**

负责：
- 启动程序。
- 加载和校验配置。
- 初始化 Tokio Runtime。
- 初始化日志系统。
- 构建 Adapter 实例。
- 注入 Ports 实现。
- 构建 Application Services。
- 构建 MCP Server。
- 启动 stdio 服务。
- 处理启动失败和关闭流程。

目录：

```text
pcap-mcp-server/
├── Cargo.toml
└── src/
    ├── main.rs
    ├── bootstrap.rs
    ├── composition.rs
    └── shutdown.rs
```

禁止：
- 实现领域规则。
- 直接解析 TShark 输出。
- 在 main.rs 中编写业务用例。
- 将 MCP Tool 的业务逻辑放入启动模块。

### 4.2 pcap-mcp

**定位：MCP 协议适配层。**

负责：
- 注册 MCP Tools。
- 注册 MCP Resources。
- 注册 MCP Prompts。
- 定义 MCP 输入输出 Schema。
- 校验请求参数。
- 调用 Application Services。
- 将应用结果转换为 MCP 响应。
- 映射应用错误为 MCP 错误。

目录：

```text
pcap-mcp/
├── Cargo.toml
└── src/
    ├── lib.rs
    ├── server.rs
    ├── tools/
    │   ├── mod.rs
    │   ├── capture.rs
    │   ├── packet.rs
    │   ├── statistics.rs
    │   ├── flow.rs
    │   └── session.rs
    ├── resources/
    │   ├── mod.rs
    │   └── analysis.rs
    ├── prompts/
    │   ├── mod.rs
    │   └── network_analysis.rs
    └── mapper/
        ├── mod.rs
        ├── request.rs
        └── response.rs
```

MCP Handler 只负责协议转换和应用服务调用。

不得：
- 调用 `tokio::process::Command`。
- 直接读取 PCAP 文件。
- 拼接 TShark 命令。
- 实现 TCP 重组或协议分析算法。

### 4.3 pcap-application

**定位：应用用例编排层。**

负责：
- 实现分析用例。
- 管理 AnalysisTask 生命周期。
- 创建 ExecutionPlan。
- 调用领域服务。
- 协调 Ports。
- 管理执行进度、取消和超时。
- 组织分析结果。
- 维护结果完整性和执行范围。

目录：

```text
pcap-application/
├── Cargo.toml
└── src/
    ├── lib.rs
    ├── services/
    │   ├── mod.rs
    │   ├── capture_query.rs
    │   ├── packet_analysis.rs
    │   ├── traffic_statistics.rs
    │   ├── flow_analysis.rs
    │   ├── session_analysis.rs
    │   └── analysis_task.rs
    ├── execution/
    │   ├── mod.rs
    │   ├── plan.rs
    │   ├── stage.rs
    │   ├── executor.rs
    │   └── cancellation.rs
    ├── dto/
    │   ├── mod.rs
    │   ├── request.rs
    │   └── response.rs
    └── error.rs
```

应用服务应以用例为组织单位，而不是以 TShark 命令为组织单位。

### 4.4 pcap-domain

**定位：核心领域模型。**

负责：
- CaptureResource。
- PacketRecord。
- Protocol。
- NetworkEndpoint。
- Flow。
- Session。
- AnalysisTask。
- AnalysisResult。
- 领域值对象。
- 领域不变量。
- 领域状态转换。
- 统计口径和领域规则。

目录：

```text
pcap-domain/
├── Cargo.toml
└── src/
    ├── lib.rs
    ├── capture/
    │   ├── mod.rs
    │   └── model.rs
    ├── packet/
    │   ├── mod.rs
    │   ├── model.rs
    │   └── fields.rs
    ├── protocol/
    │   ├── mod.rs
    │   └── model.rs
    ├── endpoint/
    │   ├── mod.rs
    │   └── model.rs
    ├── flow/
    │   ├── mod.rs
    │   └── model.rs
    ├── session/
    │   ├── mod.rs
    │   └── model.rs
    ├── task/
    │   ├── mod.rs
    │   └── model.rs
    ├── result/
    │   ├── mod.rs
    │   └── model.rs
    └── shared/
        ├── mod.rs
        └── value_objects.rs
```

领域层必须保持技术无关。

禁止依赖：
- rmcp
- Tokio
- TShark
- 文件系统适配器
- 操作系统进程 API

领域模型可以使用标准库类型。Serde 等序列化能力原则上由边界 DTO 承担，不应成为领域模型的默认依赖。

### 4.5 pcap-ports

**定位：六边形架构的端口定义层。**

负责定义 Application 所需的外部能力接口。

目录：

```text
pcap-ports/
├── Cargo.toml
└── src/
    ├── lib.rs
    ├── capture_reader.rs
    ├── packet_parser.rs
    ├── tshark_executor.rs
    ├── result_writer.rs
    ├── task_runtime.rs
    └── error.rs
```

核心端口示例：

```rust
use async_trait::async_trait;

#[async_trait]
pub trait PacketParser: Send + Sync {
    async fn parse_summary(
        &self,
        request: ParseRequest,
    ) -> Result<ParseStream, PortError>;
}
```

上述类型仅表示接口方向。实际流式返回类型必须在 PCAP-TECH-002 中明确，不能假设一次性返回完整数据集。

端口设计要求：
- 由调用方需求决定接口。
- 不暴露 TShark 专属命令行参数类型。
- 不暴露子进程句柄。
- 不返回 MCP 类型。
- 明确错误语义。
- 明确异步、流式、取消和资源生命周期约定。

### 4.6 pcap-adapter-tshark

**定位：TShark 外部解析引擎适配器。**

负责：
- 检查 TShark 可执行文件。
- 构建参数数组。
- 启动和监管子进程。
- 读取 stdout 和 stderr。
- 解析 Fields、JSON、EK 输出。
- 转换为应用端可消费的数据。
- 超时、取消和进程回收。
- 处理解析失败和部分输出。

目录：

```text
pcap-adapter-tshark/
├── Cargo.toml
└── src/
    ├── lib.rs
    ├── executor/
    │   ├── mod.rs
    │   ├── command.rs
    │   ├── process.rs
    │   └── lifecycle.rs
    ├── output/
    │   ├── mod.rs
    │   ├── fields.rs
    │   ├── json.rs
    │   └── ek.rs
    ├── parser/
    │   ├── mod.rs
    │   ├── packet.rs
    │   └── protocol.rs
    ├── capability/
    │   └── mod.rs
    └── error.rs
```

实现要求：

1. 使用 Tokio Process 管理子进程。
2. 禁止通过 Shell 拼接命令。
3. stdout、stderr 并行消费。
4. 默认关闭名称解析。
5. 大文件优先采用流式解析。
6. 不把完整输出缓冲到内存。
7. 支持进程超时和显式终止。
8. 终止后必须回收子进程。
9. 区分解析失败、输出截断和部分成功。
10. 保留必要的原始证据和解析来源。

### 4.7 pcap-adapter-filesystem

**定位：本地文件访问适配器。**

负责：
- 文件存在性检查。
- 文件元数据读取。
- 文件大小和类型检查。
- PCAP/PCAPNG 文件访问。
- 路径规范化和访问边界校验。
- 文件读取能力实现。

目录：

```text
pcap-adapter-filesystem/
├── Cargo.toml
└── src/
    ├── lib.rs
    ├── capture_file.rs
    ├── metadata.rs
    ├── path_policy.rs
    └── error.rs
```

安全要求：
- 禁止无边界访问任意本地路径。
- 默认采用配置指定的允许目录。
- 防止路径穿越。
- 对符号链接策略作出明确规定。
- 不允许 MCP 用户通过参数绕过访问策略。
- 大文件采用流式读取或受控文件句柄。

### 4.8 pcap-infrastructure

**定位：横切基础设施支持。**

负责：
- 配置加载。
- 配置校验。
- 日志初始化。
- Tracing Subscriber。
- 运行时支持。
- 资源预算配置。
- 应用运行环境信息。

目录：

```text
pcap-infrastructure/
├── Cargo.toml
└── src/
    ├── lib.rs
    ├── config/
    │   ├── mod.rs
    │   ├── loader.rs
    │   └── validation.rs
    ├── logging/
    │   └── mod.rs
    ├── runtime/
    │   └── mod.rs
    └── resources/
        └── mod.rs
```

注意：基础设施 Crate 不得成为任意业务逻辑的集中存放位置。

### 4.9 pcap-contracts

**定位：跨边界数据契约。**

负责：
- 公共请求 DTO。
- 公共响应 DTO。
- 统一错误响应结构。
- 分页结构。
- 时间范围结构。
- 证据引用结构。
- 版本化契约类型。

目录：

```text
pcap-contracts/
├── Cargo.toml
└── src/
    ├── lib.rs
    ├── common.rs
    ├── capture.rs
    ├── packet.rs
    ├── statistics.rs
    ├── flow.rs
    ├── session.rs
    └── error.rs
```

约束：
- 不定义领域聚合根。
- 不定义 TShark 输出模型。
- 不定义进程控制对象。
- 不承担应用服务职责。
- 不因方便而成为所有 Crate 的公共依赖。

如果某个 DTO 只在 MCP 内部使用，应放在 pcap-mcp，而不是强行放入 pcap-contracts。

## 5. Cargo Workspace 配置

### 5.1 根 Cargo.toml

```toml
[workspace]
resolver = "2"
members = [
    "crates/pcap-mcp-server",
    "crates/pcap-mcp",
    "crates/pcap-application",
    "crates/pcap-domain",
    "crates/pcap-ports",
    "crates/pcap-adapter-tshark",
    "crates/pcap-adapter-filesystem",
    "crates/pcap-infrastructure",
    "crates/pcap-contracts",
]

[workspace.package]
version = "0.1.0"
edition = "2024"
license = "MIT"
rust-version = "1.85"

[workspace.dependencies]
tokio = { version = "1", features = [
    "rt-multi-thread",
    "macros",
    "process",
    "io-util",
    "fs",
    "sync",
    "time",
    "signal"
] }

serde = { version = "1", features = ["derive"] }
serde_json = "1"
thiserror = "2"
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = [
    "env-filter",
    "fmt"
] }

async-trait = "0.1"
futures = "0.3"
tokio-util = { version = "0.7", features = ["io", "rt"] }

clap = { version = "4", features = ["derive"] }
config = "0.15"
toml = "0.8"
```

版本号仅作为初始依赖基线。正式实施时，应根据实际 Rust Stable 工具链和依赖兼容性锁定版本，并提交 Cargo.lock。

### 5.2 Rust 工具链

`rust-toolchain.toml`：

```toml
[toolchain]
channel = "stable"
profile = "minimal"
components = [
    "rustfmt",
    "clippy"
]
```

### 5.3 依赖声明原则

各 Crate 使用 Workspace 统一依赖：

```toml
[dependencies]
tokio.workspace = true
thiserror.workspace = true
```

不允许在多个 Crate 中各自维护相同依赖的独立版本约束。

## 6. Crate 依赖矩阵

| Crate | Domain | Ports | Application | MCP | Adapter | Infrastructure | Contracts |
|---|---:|---:|---:|---:|---:|---:|---:|
| server | 装配 | 装配 | ✓ | ✓ | ✓ | ✓ | 按需 |
| mcp | — | — | ✓ | — | — | — | ✓ |
| application | ✓ | ✓ | — | — | — | — | 按需 |
| domain | — | — | — | — | — | — | — |
| ports | 按需 | — | — | — | — | — | — |
| adapter-tshark | ✓ | ✓ | — | — | — | 按需 | — |
| adapter-filesystem | ✓ | ✓ | — | — | — | 按需 | — |
| infrastructure | 按需 | 按需 | — | — | — | — | — |
| contracts | — | — | — | — | — | — | — |

说明：
- ✓ 表示允许依赖。
- 装配表示由 Server 负责引用并实例化。
- 按需表示只有在明确存在跨边界契约需求时才允许依赖。
- Adapter 之间不得互相依赖。
- Domain 不依赖任何项目内 Crate。

## 7. 模型边界规范

### 7.1 四类模型

| 模型 | 所属位置 | 用途 |
|---|---|---|
| Domain Model | pcap-domain | 表达领域语义和业务约束 |
| Application DTO | pcap-application | 表达用例输入输出 |
| MCP DTO | pcap-mcp | 表达 MCP 工具协议 |
| Adapter Model | 对应 Adapter | 表达外部技术数据格式 |

### 7.2 模型转换

```mermaid
flowchart LR
    CLIENT["MCP Client"]
    MCPDTO["MCP DTO"]
    APPDTO["Application DTO"]
    DOMAIN["Domain Model"]
    ADAPTER["Adapter Model"]
    ENGINE["TShark"]

    CLIENT --> MCPDTO
    MCPDTO --> APPDTO
    APPDTO --> DOMAIN
    DOMAIN --> APPDTO
    APPDTO --> MCPDTO

    ENGINE --> ADAPTER
    ADAPTER --> DOMAIN
```

模型转换必须在明确的边界执行。

禁止：
- 将 TShark JSON 直接作为 Domain Model。
- 将领域对象直接序列化为 MCP 响应。
- 将 MCP 请求对象传递到 Domain。
- 将外部工具的字段命名规则传播到领域模型。

## 8. 异步与并发边界

### 8.1 异步职责

| 模块 | 异步要求 |
|---|---|
| MCP | 异步处理请求 |
| Application | 按用例需要异步编排 |
| Domain | 保持同步、纯业务逻辑 |
| Ports | 根据外部 I/O 能力定义异步接口 |
| TShark Adapter | 异步进程管理与流式读取 |
| Filesystem Adapter | 异步 I/O 或受控同步文件操作 |
| Infrastructure | 提供运行时和配置支持 |

### 8.2 并发约束

- 使用有界并发。
- 使用 Semaphore 等机制限制 TShark 进程数量。
- 不允许无上限创建解析任务。
- 大型输出必须采用背压机制。
- 任务取消必须传递到 Adapter。
- 不得将 Tokio Runtime Handle 暴露到 Domain。

## 9. 错误处理边界

| 层 | 错误职责 |
|---|---|
| Domain | 领域不变量违反、状态转换非法 |
| Application | 用例失败、任务失败、资源预算超限 |
| Ports | 外部能力调用错误契约 |
| Adapter | 文件错误、进程错误、输出解析错误 |
| MCP | MCP 协议错误及响应映射 |
| Server | 配置错误、依赖装配错误、启动关闭错误 |

所有错误应保留：
- 错误类别。
- 可读错误描述。
- 原始错误来源。
- 必要的上下文。
- 是否可重试。
- 是否产生部分结果。

不得在 Adapter 内将错误简单转换为字符串后丢失根因。

## 10. 代码质量规范

### 10.1 格式检查

```bash
cargo fmt --all -- --check
```

### 10.2 静态检查

```bash
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

### 10.3 编译检查

```bash
cargo check --workspace --all-targets
```

### 10.4 测试检查

```bash
cargo test --workspace
```

### 10.5 依赖检查

```bash
cargo tree --workspace
```

应检查：
- 是否出现循环依赖。
- 是否出现不必要的重复依赖。
- Domain 是否引入基础设施依赖。
- MCP 是否错误依赖具体 Adapter。
- 是否出现不必要的跨层依赖。

## 11. 测试组织

| 测试类型 | 位置 | 目标 |
|---|---|---|
| Domain Unit Test | pcap-domain | 领域规则与状态转换 |
| Application Unit Test | pcap-application | 用例编排与任务生命周期 |
| Adapter Unit Test | 各 Adapter | 外部技术行为 |
| MCP Test | pcap-mcp | 工具 Schema 与响应映射 |
| Integration Test | tests/integration | 真实 Crate 协作 |
| TShark Integration Test | tests/integration | 验证实际解析引擎 |
| Regression Test | tests/fixtures | 固定 PCAP 样本回归 |

测试样本应覆盖：
- 正常 PCAP。
- PCAPNG。
- 空文件。
- 损坏文件。
- 截断文件。
- 不支持的链路类型。
- 超大文件。
- 多协议混合流量。
- TCP 重传与乱序。
- IPv4、IPv6。
- DNS、HTTP、TLS 等典型协议。

## 12. 工程约束与禁止事项

| 编号 | 约束 |
|---|---|
| TECH-001-R01 | Domain 不得依赖 Tokio、rmcp 或具体 Adapter |
| TECH-001-R02 | Application 不得依赖具体 Adapter |
| TECH-001-R03 | MCP Handler 不得直接调用 TShark |
| TECH-001-R04 | Server 是唯一的系统组合根 |
| TECH-001-R05 | Adapter 必须通过 Ports 实现外部能力 |
| TECH-001-R06 | MCP DTO 与 Domain Model 必须隔离 |
| TECH-001-R07 | 不允许无边界缓冲大型 PCAP 输出 |
| TECH-001-R08 | 不允许通过 Shell 拼接 TShark 命令 |
| TECH-001-R09 | 不允许未经评估引入新的公共 Crate |
| TECH-001-R10 | 不允许为了复用破坏领域边界 |

## 13. 验收标准

满足以下条件视为本规范实施合格：

1. Workspace 可以正常构建。
2. 9 个 Crate 职责与依赖边界符合本规范。
3. Domain 可独立编译和测试。
4. Application 不依赖 MCP 和具体 Adapter。
5. TShark Adapter 能独立测试。
6. MCP Handler 不包含进程及文件操作。
7. Server 可以完成所有依赖装配。
8. Cargo 依赖不存在循环。
9. 基础格式、静态检查和测试命令通过。
10. 文档目录与实际工程结构保持一致。

## 14. 后续规范衔接

本规范只确定工程组织和 Crate 边界，不展开具体实现。

后续文档：

| 编号 | 文档 | 关注点 |
|---|---|---|
| PCAP-TECH-002 | TShark 进程与解析适配器设计规范 | 命令构建、进程监管、输出解析、流式处理 |
| PCAP-TECH-003 | MCP 服务与工具契约设计规范 | rmcp、Tools、Resources、Prompts、错误映射 |
| PCAP-TECH-004 | 配置、日志与测试工程规范 | TOML、Tracing、测试样本、CI、质量门禁 |

## 15. 变更记录

| 版本 | 日期 | 变更内容 |
|---|---|---|
| 1.0.0 | 2026-11-21 | 初始版本，建立 Rust Workspace 与 Crate 设计基线 |

---

**规范状态：基线规范。**

本规范完成后，Workspace 和 Crate 职责原则上冻结。后续实现中发现的问题优先通过 Crate 内部模块调整解决；只有出现明确的独立职责和依赖边界需求时，才考虑新增 Crate。
