
# PCAP-TECH-004《配置、日志与测试工程规范》

| 文档属性 | 内容 |
|---|---|
| 文档编号 | PCAP-TECH-004 |
| 文档名称 | 配置、日志与测试工程规范 |
| 所属系列 | PCAP-TECH 技术详细设计系列 |
| 文档版本 | 1.0.0 |
| 文档状态 | 基线规范 |
| 适用项目 | Rust TShark PCAP MCP Server |
| 前置规范 | PCAP-ARCH-001～003、PCAP-DOM-001～003、PCAP-APP-001～003、PCAP-TECH-001～003 |

---

## 1. 目的

本规范定义 PCAP MCP Server 的配置管理、日志管理、错误诊断、测试体系、测试数据、持续集成和代码质量门禁。

主要目标：

1. 建立统一、可验证的配置管理机制。
2. 保证 MCP stdio 协议输出不受日志干扰。
3. 建立 TShark 进程与分析任务的可观测性。
4. 建立覆盖领域、应用、适配器和协议边界的测试体系。
5. 建立可重复的 PCAP/PCAPNG 回归测试样本。
6. 建立自动化质量检查和 CI 流程。
7. 确保大文件、异常文件和资源限制场景得到验证。

## 2. 工程配置体系

### 2.1 配置管理原则

配置必须遵循：

- 配置集中管理。
- 配置结构化。
- 配置启动时校验。
- 配置具有合理默认值。
- 敏感信息不得硬编码。
- 运行期配置不可随意改变核心安全边界。
- 用户请求不能覆盖服务端资源预算。
- 配置错误必须在启动阶段明确暴露。

### 2.2 配置来源优先级

采用以下优先级：

```mermaid id="jz3k3f"
flowchart TB
    DEFAULT["Default Configuration"]
    FILE["TOML Configuration"]
    ENV["Environment Variables"]
    CLI["Command Line Arguments"]
    FINAL["Effective Configuration"]

    DEFAULT --> FILE
    FILE --> ENV
    ENV --> CLI
    CLI --> FINAL
```

优先级由低到高：

1. 程序默认值。
2. TOML 配置文件。
3. 环境变量。
4. 命令行参数。

最终配置必须经过统一校验后才能启动服务。

## 3. 配置文件结构

### 3.1 目录结构

```text
config/
├── default.toml
├── development.toml
└── production.toml
```

配置文件应纳入版本管理，但不得提交真实敏感数据。

### 3.2 默认配置

`config/default.toml`：

```toml
[server]
name = "pcap-mcp-server"
version = "0.1.0"
transport = "stdio"
shutdown_timeout_seconds = 15

[tshark]
executable = ""
discovery_enabled = true
startup_check = true
disable_name_resolution = true
default_output_format = "ek"

[filesystem]
allowed_roots = ["./captures"]
follow_symlinks = false
max_capture_file_bytes = 10737418240

[resources]
max_concurrent_processes = 2
max_execution_seconds = 300
max_output_bytes = 536870912
max_stderr_bytes = 1048576
max_record_bytes = 1048576
channel_capacity = 256

[logging]
level = "info"
format = "json"
target = "stderr"
include_source_location = false

[analysis]
default_packet_limit = 1000
max_packet_limit = 10000
default_page_size = 100
max_page_size = 1000
```

以上数值是初始参考值，应通过实际测试样本和运行环境验证后调整。

### 3.3 开发配置

`config/development.toml`：

```toml
[logging]
level = "debug"
format = "pretty"
include_source_location = true

[resources]
max_concurrent_processes = 1
max_execution_seconds = 600
```

开发配置不得无意中覆盖文件访问安全策略。

### 3.4 生产配置

生产环境应明确配置：

- TShark 可执行文件路径。
- 允许访问的文件目录。
- 最大并发进程数。
- 最大文件大小。
- 最大执行时间。
- 最大输出大小。
- 日志级别。
- 关闭宽松的开发行为。

不得直接把开发配置作为生产配置使用。

## 4. 配置数据结构

### 4.1 配置模型

```rust
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub tshark: TsharkConfig,
    pub filesystem: FilesystemConfig,
    pub resources: ResourceConfig,
    pub logging: LoggingConfig,
    pub analysis: AnalysisConfig,
}

#[derive(Debug, Deserialize)]
pub struct ServerConfig {
    pub name: String,
    pub version: String,
    pub transport: String,
    pub shutdown_timeout_seconds: u64,
}

#[derive(Debug, Deserialize)]
pub struct TsharkConfig {
    pub executable: Option<PathBuf>,
    pub discovery_enabled: bool,
    pub startup_check: bool,
    pub disable_name_resolution: bool,
    pub default_output_format: String,
}

#[derive(Debug, Deserialize)]
pub struct FilesystemConfig {
    pub allowed_roots: Vec<PathBuf>,
    pub follow_symlinks: bool,
    pub max_capture_file_bytes: u64,
}

#[derive(Debug, Deserialize)]
pub struct ResourceConfig {
    pub max_concurrent_processes: usize,
    pub max_execution_seconds: u64,
    pub max_output_bytes: u64,
    pub max_stderr_bytes: u64,
    pub max_record_bytes: usize,
    pub channel_capacity: usize,
}
```

以上仅展示主要配置类型。生产代码应为每个配置项提供明确的默认值和校验规则。

### 4.2 配置校验

至少检查：

| 配置项 | 校验规则 |
|---|---|
| server.name | 非空 |
| transport | 必须是支持的 Transport |
| tshark.executable | 配置时必须可执行 |
| allowed_roots | 至少包含一个有效目录 |
| max_capture_file_bytes | 必须大于 0 |
| max_concurrent_processes | 必须大于 0 |
| max_execution_seconds | 必须大于 0 |
| max_output_bytes | 必须大于 0 |
| max_record_bytes | 必须大于 0 |
| channel_capacity | 必须大于 0 |
| max_page_size | 不得小于 default_page_size |

校验失败应返回配置路径和错误原因。

### 4.3 配置安全

禁止：
- 通过 MCP 参数修改全局资源预算。
- 允许请求方指定任意 TShark 可执行文件。
- 在日志中输出敏感配置值。
- 通过环境变量绕过文件访问目录限制。
- 将不可信配置直接用于 Shell 命令。

## 5. 配置加载流程

```mermaid id="dbt5q9"
sequenceDiagram
    participant Main as Server
    participant Loader as Config Loader
    participant File as TOML
    participant Env as Environment
    participant Validator as Validator

    Main->>Loader: Load Configuration
    Loader->>File: Read TOML
    File-->>Loader: Configuration
    Loader->>Env: Apply Overrides
    Env-->>Loader: Effective Values
    Loader->>Validator: Validate
    alt Valid
        Validator-->>Main: AppConfig
    else Invalid
        Validator-->>Main: Config Error
        Main->>Main: Abort Startup
    end
```

配置加载必须在依赖装配和 MCP 服务启动之前完成。

## 6. 日志体系

### 6.1 技术选型

采用：

- `tracing`
- `tracing-subscriber`

不使用 `println!`、`dbg!` 作为正式日志输出机制。

### 6.2 日志输出约束

首期使用 stdio Transport。

因此：

| 输出位置 | 用途 |
|---|---|
| stdout | MCP 协议消息 |
| stderr | 应用日志和诊断信息 |

这是强制约束。

禁止任何普通日志、Banner、调试输出进入 stdout。

### 6.3 日志级别

| 级别 | 用途 |
|---|---|
| ERROR | 系统故障、无法完成的操作 |
| WARN | 部分失败、资源限制、可恢复异常 |
| INFO | 服务启动、任务开始和完成 |
| DEBUG | 关键执行过程 |
| TRACE | 详细诊断信息 |

生产环境默认 INFO。

### 6.4 结构化日志字段

建议统一字段：

| 字段 | 含义 |
|---|---|
| timestamp | 日志时间 |
| level | 日志级别 |
| target | 模块标识 |
| event | 事件名称 |
| request_id | 请求标识 |
| task_id | 分析任务标识 |
| capture_id | 捕获资源标识 |
| process_id | TShark 进程 ID |
| elapsed_ms | 执行耗时 |
| records_read | 已读取记录数 |
| records_parsed | 已解析记录数 |
| exit_code | 子进程退出码 |
| error_code | 统一错误编码 |

### 6.5 日志事件

至少覆盖：

```text
server.started
server.shutdown.started
server.shutdown.completed
tshark.capability.checked
analysis.task.created
analysis.task.started
analysis.task.completed
analysis.task.failed
analysis.task.cancelled
tshark.process.spawned
tshark.process.exited
tshark.process.terminated
tshark.output.limit_reached
tshark.output.decode_failed
capture.access.denied
```

### 6.6 关联标识

同一分析任务的日志必须可以通过 task_id 关联。

一次 MCP 请求进入应用层后，应尽可能建立统一的请求上下文。

禁止通过全局可变变量维护请求上下文。

## 7. 日志安全与数据保护

### 7.1 禁止记录的内容

- 完整数据包载荷。
- 未经脱敏的认证凭据。
- 敏感通信内容。
- 用户不应看到的绝对路径。
- 环境变量中的敏感信息。
- 完整原始协议树。

### 7.2 诊断数据

必要时可记录：

- TShark 版本。
- 输入文件大小。
- 输出格式。
- 退出码。
- 过滤器执行是否成功。
- 错误分类。
- 处理记录数量。

过滤器和文件路径应按部署环境的隐私要求决定是否脱敏。

## 8. 测试总体架构

### 8.1 测试分层

```mermaid id="k6k8e4"
flowchart TB
    UNIT["Unit Tests"]
    COMPONENT["Component Tests"]
    INTEGRATION["Integration Tests"]
    E2E["MCP End-to-End Tests"]
    PERFORMANCE["Performance Tests"]
    SECURITY["Security Tests"]

    UNIT --> COMPONENT
    COMPONENT --> INTEGRATION
    INTEGRATION --> E2E
    E2E --> PERFORMANCE
    E2E --> SECURITY
```

### 8.2 测试职责

| 类型 | 测试对象 | 是否需要真实 TShark |
|---|---|---|
| Domain Unit | 领域规则 | 否 |
| Application Unit | 用例编排 | 否 |
| Adapter Unit | 输出解析和命令构建 | 否 |
| Adapter Integration | 进程调用 | 是 |
| MCP Integration | 协议交互 | 可选 |
| End-to-End | 完整分析链路 | 是 |
| Performance | 大文件吞吐和内存 | 是 |
| Security | 参数和文件访问边界 | 部分需要 |

## 9. 测试目录结构

```text
crates/
├── pcap-domain/
│   └── tests/
├── pcap-application/
│   └── tests/
├── pcap-adapter-tshark/
│   ├── tests/
│   └── testdata/
├── pcap-adapter-filesystem/
│   └── tests/
└── pcap-mcp/
    └── tests/

tests/
├── fixtures/
│   ├── basic/
│   ├── protocols/
│   ├── malformed/
│   ├── truncated/
│   └── large/
├── integration/
│   ├── capture_tests.rs
│   ├── packet_tests.rs
│   ├── statistics_tests.rs
│   ├── flow_tests.rs
│   └── session_tests.rs
├── mcp/
│   ├── tools_tests.rs
│   ├── resources_tests.rs
│   └── prompts_tests.rs
├── performance/
└── security/
```

测试样本应按用途分类，避免将大型 PCAP 文件直接放入普通单元测试流程。

## 10. PCAP 测试样本规范

### 10.1 样本分类

| 类别 | 样本内容 |
|---|---|
| basic | 最基础的以太网和 IP 数据包 |
| protocols | TCP、UDP、DNS、HTTP、TLS 等 |
| ipv6 | IPv6 和相关协议 |
| malformed | 畸形数据包 |
| truncated | 截断数据包和不完整捕获文件 |
| fragmented | IP 分片 |
| retransmission | TCP 重传 |
| out_of_order | TCP 乱序 |
| large | 大型捕获文件 |
| pcapng | PCAPNG 特殊块和多接口捕获 |

### 10.2 测试样本元数据

每个样本应具有描述文件。

示例：

```yaml
sample_id: tcp-basic-001
file: tcp-basic.pcap
format: pcap
description: Basic TCP handshake
expected:
  packet_count: 3
  protocols:
    - Ethernet
    - IPv4
    - TCP
license: project-test-fixture
```

样本元数据不得依赖测试运行时动态推断。

### 10.3 测试数据来源

优先使用：
- 项目自行生成的合成流量。
- 明确允许使用的公开测试样本。
- 明确授权的协议测试数据。

禁止将含有真实用户通信内容的 PCAP 直接提交到公开代码仓库。

### 10.4 样本稳定性

每个固定样本应记录：

- 文件 SHA-256。
- 文件大小。
- 格式。
- 预期包数。
- 预期协议。
- 生成工具版本。
- 生成日期。

如果测试样本变化，必须同步更新元数据和预期结果。

## 11. 单元测试规范

### 11.1 Domain

覆盖：
- 值对象合法性。
- 状态转换。
- 任务终态。
- 统计口径。
- Flow 标识。
- Session 语义。
- 结果完整性。

### 11.2 Application

覆盖：
- 用例成功。
- 用例失败。
- 任务超时。
- 任务取消。
- 部分成功。
- 资源预算限制。
- 端口返回异常。
- 结果提交失败。

使用 Fake 或 Mock Ports 隔离外部进程。

### 11.3 Adapter

覆盖：
- 参数构建。
- 输出字段解析。
- EK 记录解析。
- JSON 协议树解析。
- 非法编码。
- 超大记录。
- 进程退出码。
- stderr 截断。
- 输出限制。

## 12. 集成测试规范

### 12.1 TShark 集成测试

在 CI 环境中安装受支持版本的 TShark。

测试必须验证：

1. 可执行文件检测。
2. 版本获取。
3. PCAP 文件解析。
4. PCAPNG 文件解析。
5. Display Filter。
6. Fields 输出。
7. EK 输出。
8. JSON 详情输出。
9. 超时终止。
10. 取消与回收。

### 12.2 MCP 集成测试

验证：

- Initialize。
- Capability Negotiation。
- Tools List。
- Tools Call。
- Resources List。
- Resources Read。
- Prompts List。
- Prompts Get。
- 错误映射。
- stdio 输出纯净性。
- 关闭流程。

### 12.3 端到端测试

完整链路：

```mermaid id="g3z5n8"
sequenceDiagram
    participant C as MCP Client
    participant M as MCP Server
    participant A as Application
    participant F as Filesystem Adapter
    participant T as TShark Adapter
    participant W as TShark

    C->>M: packet_list
    M->>A: PacketQuery
    A->>F: Validate Capture
    F-->>A: Capture Metadata
    A->>T: Parse Request
    T->>W: Spawn Process
    W-->>T: EK Output
    T-->>A: Packet Stream
    A-->>M: Packet Result
    M-->>C: MCP Response
```

测试结果必须能够追溯到固定样本和 TShark 版本。

## 13. 性能测试规范

### 13.1 测试指标

| 指标 | 说明 |
|---|---|
| throughput | 每秒处理数据包数量 |
| latency | 请求处理延迟 |
| peak_memory | 峰值内存 |
| cpu_usage | CPU 使用率 |
| process_count | 并发 TShark 进程数 |
| output_bytes | 输出数据量 |
| cancellation_latency | 取消完成时间 |
| startup_time | 服务启动时间 |

### 13.2 测试场景

- 小型 PCAP。
- 中型 PCAP。
- 大型 PCAP。
- 高包速率。
- 大协议树。
- 高并发请求。
- 下游慢消费者。
- 超大 stderr 输出。
- 长时间运行任务。

### 13.3 性能基准

使用 Criterion 对纯 Rust 处理逻辑进行基准测试。

外部 TShark 端到端性能应采用独立基准测试，不得把进程启动开销与领域算法性能混为一谈。

所有性能结果必须记录：

- 硬件。
- 操作系统。
- Rust 版本。
- TShark 版本。
- 样本 SHA-256。
- 测试参数。
- 测试次数。
- 统计结果。

## 14. 安全测试规范

必须覆盖：

| 测试项 | 预期结果 |
|---|---|
| Shell 注入字符串 | 不执行任意命令 |
| 路径穿越 | 拒绝访问 |
| 越权文件访问 | 拒绝访问 |
| 超大过滤器 | 拒绝或受限执行 |
| 超大输入文件 | 按预算拒绝 |
| 超大输出 | 按预算终止或截断 |
| 恶意 PCAP | 失败可控，不导致服务失控 |
| 并发耗尽 | 受到进程数量限制 |
| 任务取消 | 子进程被终止和回收 |
| 日志敏感信息 | 不泄露原始载荷和凭据 |

TShark 本身属于外部解析攻击面。生产部署应考虑以低权限用户运行、限制文件系统访问，并根据风险采用容器或操作系统级隔离。

## 15. CI/CD 质量门禁

### 15.1 CI 阶段

```mermaid id="l1aswv"
flowchart TD
    COMMIT["Commit"]
    FORMAT["Format Check"]
    CHECK["Cargo Check"]
    CLIPPY["Clippy"]
    UNIT["Unit Tests"]
    INTEGRATION["Integration Tests"]
    SECURITY["Security Checks"]
    BUILD["Release Build"]

    COMMIT --> FORMAT
    FORMAT --> CHECK
    CHECK --> CLIPPY
    CLIPPY --> UNIT
    UNIT --> INTEGRATION
    INTEGRATION --> SECURITY
    SECURITY --> BUILD
```

### 15.2 基础检查命令

格式检查：

```bash
cargo fmt --all -- --check
```

编译检查：

```bash
cargo check --workspace --all-targets
```

静态检查：

```bash
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

单元测试：

```bash
cargo test --workspace
```

Release 构建：

```bash
cargo build --workspace --release
```

依赖检查：

```bash
cargo tree --workspace
```

### 15.3 依赖安全检查

建议在 CI 中增加：

```bash
cargo audit
```

以及依赖许可证检查。

依赖升级必须经过构建、测试和兼容性验证，不得仅根据版本号自动升级生产依赖。

### 15.4 CI 分层

| 阶段 | 运行内容 | 频率 |
|---|---|---|
| PR Fast Check | fmt、check、clippy、unit | 每次 PR |
| Integration | TShark 与 MCP 集成测试 | 每次 PR 或指定 CI 阶段 |
| Security | 依赖和安全测试 | 每次 PR |
| Performance | 性能基准 | 定期或重大变更 |
| Release | 全量测试和发布构建 | 发布时 |

## 16. 发布前检查

发布前必须确认：

- [ ] Cargo.lock 已提交。
- [ ] Rust 工具链版本已确认。
- [ ] TShark 兼容性已验证。
- [ ] 配置文件示例完整。
- [ ] stdout/stderr 隔离正确。
- [ ] 所有测试通过。
- [ ] PCAP 样本许可证明确。
- [ ] 安全测试通过。
- [ ] 大文件测试通过。
- [ ] 子进程回收测试通过。
- [ ] 发布版本号正确。
- [ ] README 安装和运行说明完整。
- [ ] 不包含真实通信数据或敏感信息。

## 17. 验收标准

本规范实施合格必须满足：

1. 配置加载和校验机制完整。
2. TOML 配置能够覆盖默认配置。
3. 环境变量和 CLI 覆盖顺序明确。
4. stdio 模式下 stdout 仅包含 MCP 消息。
5. 日志具备结构化字段和任务关联能力。
6. 测试覆盖 Domain、Application、Adapter 和 MCP。
7. 固定 PCAP/PCAPNG 样本具备元数据和校验值。
8. CI 可以执行基础质量门禁。
9. TShark 集成测试能够在受控环境运行。
10. 大文件测试验证了内存和背压行为。
11. 取消和超时测试验证了子进程回收。
12. 安全测试覆盖文件访问、参数和资源限制。

## 18. PCAP-TECH 系列正式收敛

本规范完成后，PCAP-TECH 技术详细设计系列正式完成。

| 编号 | 文档名称 | 状态 |
|---|---|---|
| PCAP-TECH-001 | Rust Workspace 与 Crate 设计规范 | 已完成 |
| PCAP-TECH-002 | TShark 进程与解析适配器设计规范 | 已完成 |
| PCAP-TECH-003 | MCP 服务与工具契约设计规范 | 已完成 |
| PCAP-TECH-004 | 配置、日志与测试工程规范 | 已完成 |

PCAP-TECH 系列固定为 4 份，不再追加 TECH-005。

## 19. 项目规范总目录

截至本规范，项目设计文档总计 13 份。

| 系列 | 数量 | 状态 |
|---|---:|---|
| PCAP-ARCH | 3 | 已收敛 |
| PCAP-DOM | 3 | 已收敛 |
| PCAP-APP | 3 | 已收敛 |
| PCAP-TECH | 4 | 已收敛 |
| **合计** | **13** | **设计基线完成** |

## 20. 下一阶段：工程初始化与编码实施

不再建立新的规范系列，直接按照现有 13 份规范开展工程实施。

建议执行顺序：

| 阶段 | 工作内容 | 交付物 |
|---|---|---|
| E01 | Rust Workspace 初始化 | 可编译的 9 Crate 工程 |
| E02 | Domain 实现 | 领域模型和状态规则 |
| E03 | Ports 实现 | 外部能力接口 |
| E04 | Filesystem Adapter | 捕获文件访问能力 |
| E05 | TShark Adapter | 子进程与流式解析 |
| E06 | Application 实现 | 9 项分析用例 |
| E07 | MCP 实现 | Tools、Resources、Prompts |
| E08 | 配置与可观测性 | 配置、日志和诊断 |
| E09 | 集成测试 | 完整端到端验证 |
| E10 | Release | 可运行 MCP Server |

建议首先完成 E01，确保工程依赖和 Crate 边界正确，再逐步实现各模块。

## 21. 变更记录

| 版本 | 日期 | 变更内容 |
|---|---|---|
| 1.0.0 | 2026-11-21 | 初始版本，建立配置、日志与测试工程规范 |

---

**规范状态：基线规范。**

PCAP-TECH 系列正式收敛。后续以这 13 份规范作为工程实现依据，发现设计缺陷时通过受控变更修订既有文档，不通过持续新增规范扩大项目范围。
