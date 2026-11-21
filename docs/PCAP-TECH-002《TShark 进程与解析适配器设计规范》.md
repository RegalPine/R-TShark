
# PCAP-TECH-002《TShark 进程与解析适配器设计规范》

| 文档属性 | 内容 |
|---|---|
| 文档编号 | PCAP-TECH-002 |
| 文档名称 | TShark 进程与解析适配器设计规范 |
| 所属系列 | PCAP-TECH 技术详细设计系列 |
| 文档版本 | 1.0.0 |
| 文档状态 | 基线规范 |
| 适用项目 | Rust TShark PCAP MCP Server |
| 前置规范 | PCAP-ARCH-001～003、PCAP-DOM-001～003、PCAP-APP-001～003、PCAP-TECH-001 |

---

## 1. 目的

本规范定义 Rust 系统通过外部 TShark 进程解析 PCAP/PCAPNG 文件的技术实现标准。

重点解决：

1. TShark 命令参数构建。
2. 外部进程启动与生命周期管理。
3. stdout 和 stderr 并行消费。
4. TShark 多种输出格式的解析。
5. 大文件流式处理。
6. 流量数据背压和内存限制。
7. 超时、取消与异常终止。
8. 部分解析结果和错误证据管理。
9. 进程资源隔离和安全控制。

核心原则：

**TShark 负责协议解析，Rust 负责进程管理、数据适配、任务编排和领域语义。**

不在本项目中重新实现 Wireshark 已经提供的协议解析引擎。

## 2. 技术定位

### 2.1 组件关系

```mermaid
flowchart TB
    APP["Application Service"]
    PORT["PacketParser Port"]
    ADAPTER["TShark Adapter"]
    COMMAND["Command Builder"]
    SUPERVISOR["Process Supervisor"]
    OUTPUT["Output Reader"]
    DECODER["Output Decoder"]
    MAPPER["Domain Mapper"]
    TSHARK["TShark Process"]
    PCAP["PCAP / PCAPNG"]

    APP --> PORT
    PORT --> ADAPTER
    ADAPTER --> COMMAND
    ADAPTER --> SUPERVISOR
    SUPERVISOR --> TSHARK
    PCAP --> TSHARK
    TSHARK --> OUTPUT
    OUTPUT --> DECODER
    DECODER --> MAPPER
    MAPPER --> APP
```

### 2.2 责任边界

| 组件 | 职责 |
|---|---|
| Command Builder | 构建安全、确定性的命令参数 |
| Process Supervisor | 启动、监控、终止和回收进程 |
| Output Reader | 读取 stdout/stderr |
| Output Decoder | 解码 TShark 输出格式 |
| Domain Mapper | 转换为领域或应用可识别的数据 |
| Resource Controller | 限制并发、时间、输出和内存 |
| Error Mapper | 保留并映射外部执行错误 |

### 2.3 不负责的工作

TShark Adapter 不负责：

- MCP Tool 注册。
- MCP 请求参数校验。
- 业务用例编排。
- 分析报告生成。
- AI 推理。
- 领域任务生命周期管理。
- 用户权限体系。
- 数据库存储。

## 3. TShark 执行模式

### 3.1 输出格式选择

根据不同业务场景选择不同的输出模式。

| 模式 | TShark 参数 | 使用场景 | 内存特征 |
|---|---|---|---|
| Fields | `-T fields` | 数据包摘要、字段查询、统计 | 较低 |
| JSON | `-T json` | 单包详细协议树 | 较高 |
| EK | `-T ek` | 大批量数据包流式处理 | 较低 |
| Text | 默认文本输出 | 人工诊断 | 不用于业务解析 |

默认策略：

- 列表与摘要使用 Fields。
- 单包详情使用 JSON。
- 大规模数据包遍历使用 EK。
- Text 仅用于诊断。

注意：JSON 输出不能默认视为天然流式。对于大文件，必须避免将整个 JSON 文档完整读入内存后再解析。

### 3.2 Display Filter 与 Capture Filter

两者必须严格区分。

| 类型 | 参数 | 语义 | 适用场景 |
|---|---|---|---|
| Capture Filter | `-f` | 抓包阶段过滤 | 限制捕获流量 |
| Display Filter | `-Y` | 已有文件解析阶段过滤 | 查询 PCAP 内数据包 |

对于离线 PCAP 分析，默认使用 Display Filter。

示例：

```bash
tshark -r sample.pcap -Y "tcp.port == 443" -T fields \
  -e frame.number \
  -e frame.time_epoch \
  -e ip.src \
  -e ip.dst \
  -e tcp.srcport \
  -e tcp.dstport
```

Capture Filter 不应被当成离线 Display Filter 的替代品。

### 3.3 默认解析选项

推荐默认参数：

```text
-n
```

关闭名称解析，避免 DNS、服务名称解析造成结果不确定性和额外网络访问。

其他参数应按用例明确指定，不应把全部 TShark 参数开放给 MCP 用户。

## 4. 命令构建规范

### 4.1 参数模型

不得直接拼接 Shell 命令。

使用结构化命令模型：

```rust
pub struct TsharkCommandSpec {
    pub executable: PathBuf,
    pub input_file: PathBuf,
    pub output_format: OutputFormat,
    pub display_filter: Option<String>,
    pub fields: Vec<String>,
    pub packet_limit: Option<u64>,
    pub disable_name_resolution: bool,
}
```

输出格式：

```rust
pub enum OutputFormat {
    Fields,
    Json,
    Ek,
}
```

### 4.2 命令构建示例

```rust
pub fn build_args(spec: &TsharkCommandSpec) -> Vec<OsString> {
    let mut args = Vec::new();

    args.push("-n".into());
    args.push("-r".into());
    args.push(spec.input_file.as_os_str().to_owned());

    if let Some(filter) = &spec.display_filter {
        args.push("-Y".into());
        args.push(filter.into());
    }

    match spec.output_format {
        OutputFormat::Fields => {
            args.push("-T".into());
            args.push("fields".into());

            args.push("-E".into());
            args.push("separator=,".into());

            for field in &spec.fields {
                args.push("-e".into());
                args.push(field.into());
            }
        }
        OutputFormat::Json => {
            args.push("-T".into());
            args.push("json".into());
        }
        OutputFormat::Ek => {
            args.push("-T".into());
            args.push("ek".into());
        }
    }

    if let Some(limit) = spec.packet_limit {
        args.push("-c".into());
        args.push(limit.to_string().into());
    }

    args
}
```

该示例用于说明参数数组的组织方式。生产实现还必须完成参数校验、路径授权、字段白名单和资源预算检查。

### 4.3 参数安全

必须遵守：

1. 使用 `Command::new()`。
2. 使用 `Command::arg()` 或 `Command::args()`。
3. 禁止 `sh -c`、`cmd /C` 等 Shell 中转。
4. 不允许用户指定任意可执行文件路径。
5. 不允许用户覆盖受保护的 TShark 参数。
6. Display Filter 必须进行长度限制。
7. 对字段名称实施白名单或能力校验。
8. 输入文件路径必须经过授权目录校验。

需要注意：不使用 Shell 只能降低命令注入风险，并不能代替参数级安全校验。

## 5. TShark 可执行文件管理

### 5.1 可执行文件发现

支持以下配置方式：

```toml
[tshark]
executable = ""
discovery_enabled = true
startup_check = true
```

发现顺序：

1. 显式配置路径。
2. 操作系统 PATH。
3. 平台约定的安装路径。

生产环境推荐显式配置。

### 5.2 版本检测

启动时执行版本检测：

```bash
tshark --version
```

记录：

- TShark 版本。
- Wireshark 版本。
- 可执行文件实际路径。
- 操作系统。
- 检测时间。

### 5.3 兼容性策略

系统必须检查 TShark 能力，而不能仅依据版本字符串假设所有输出字段和协议 dissector 均可用。

能力信息至少包括：

- 版本信息。
- 支持的输出格式。
- 关键字段可用性。
- 必要的协议解析能力。
- 当前运行环境状态。

## 6. 进程生命周期管理

### 6.1 生命周期状态

```mermaid
stateDiagram-v2
    [*] --> Created
    Created --> Starting
    Starting --> Running
    Starting --> Failed
    Running --> Completed
    Running --> Failed
    Running --> Terminating
    Terminating --> Cancelled
    Terminating --> TimedOut
    Terminating --> Failed
    Completed --> Reaped
    Failed --> Reaped
    Cancelled --> Reaped
    TimedOut --> Reaped
    Reaped --> [*]
```

进程状态与领域 AnalysisTask 状态必须分开。

### 6.2 启动过程

```rust
let mut command = tokio::process::Command::new(executable);

command
    .args(args)
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped())
    .kill_on_drop(true);

let child = command.spawn()?;
```

生产代码还必须处理：

- 进程启动错误。
- stdout/stderr 管道缺失。
- 进程退出状态。
- 子进程回收。
- 超时和取消。
- 平台相关的进程终止行为。

`kill_on_drop(true)` 只能作为保护措施，不能代替显式进程清理。

### 6.3 进程回收

进程必须通过 `wait()` 或等价机制完成回收。

禁止：
- 启动后遗弃 Child。
- 仅通过丢弃句柄终止任务。
- 取消任务后不检查进程状态。
- 子进程退出后仍遗留未消费的管道读取任务。

### 6.4 stdout 与 stderr 并行读取

必须并行消费两个管道。

```mermaid
flowchart TB
    P["TShark Process"]
    O["stdout Reader"]
    E["stderr Reader"]
    D["Output Decoder"]
    L["Diagnostic Collector"]
    W["Process Waiter"]

    P --> O
    P --> E
    P --> W
    O --> D
    E --> L
```

原因：

子进程的 stdout 或 stderr 管道缓冲区被填满后，子进程可能阻塞。若父进程只读取其中一个管道，就可能造成死锁。

规范要求：

- stdout 进入业务数据解码流程。
- stderr 进入诊断收集流程。
- stderr 必须设置容量上限。
- 超出上限时允许截断，但必须记录截断状态。
- 不得将 stderr 当成唯一的退出状态判断依据。

## 7. 输出读取与流式处理

### 7.1 总体处理链路

```mermaid
flowchart LR
    PROCESS["TShark"]
    PIPE["stdout Pipe"]
    BUFFER["Bounded Buffer"]
    FRAMER["Record Framer"]
    DECODER["Format Decoder"]
    MAPPER["Data Mapper"]
    CHANNEL["Bounded Channel"]
    APP["Application"]

    PROCESS --> PIPE
    PIPE --> BUFFER
    BUFFER --> FRAMER
    FRAMER --> DECODER
    DECODER --> MAPPER
    MAPPER --> CHANNEL
    CHANNEL --> APP
```

### 7.2 EK 格式

EK 模式用于大批量数据流。

其输出以 JSON 行为基础，适合逐行读取。

处理要求：

1. 按行读取。
2. 每行独立解析。
3. 限制单行最大长度。
4. 区分 packet 记录和其他记录。
5. 解析失败时记录包序号或输出位置。
6. 不保留全部历史行。
7. 下游处理速度不足时暂停读取。

示例：

```rust
use tokio::io::{AsyncBufReadExt, BufReader};

let reader = BufReader::new(stdout);
let mut lines = reader.lines();

while let Some(line) = lines.next_line().await? {
    let record: serde_json::Value =
        serde_json::from_str(&line)?;

    process_record(record).await?;
}
```

生产实现应使用有界行读取策略，避免不可信输入造成超大单行分配。

### 7.3 Fields 格式

Fields 模式适合轻量级字段提取。

必须明确：
- 字段顺序。
- 分隔符。
- 字段缺失表示。
- 多值字段的表示方式。
- 转义规则。
- 时间戳精度。
- 字段类型转换失败处理。

不能假定所有字段都只有单一值。

### 7.4 JSON 格式

JSON 模式主要用于单包详细解析。

要求：
- 限制目标包数量。
- 限制单次输出字节数。
- 对 JSON 嵌套深度实施限制。
- 对解析错误保留上下文。
- 不默认将大型 JSON 输出整体加载到内存。

如果需要完整协议树，必须根据资源预算决定是否允许生成。

## 8. 背压与内存控制

### 8.1 有界通道

生产者与消费者之间必须使用有界通道。

```rust
let (tx, mut rx) =
    tokio::sync::mpsc::channel::<PacketRecord>(256);
```

容量值应由配置和基准测试确定，示例中的 256 不是固定标准值。

### 8.2 背压规则

当下游消费速度低于 TShark 输出速度时：

1. 通道达到容量上限。
2. 生产者等待发送。
3. stdout 读取暂时停止。
4. 管道缓冲逐渐填满。
5. TShark 受到操作系统管道背压。

该过程可以避免无限制缓存。

### 8.3 资源预算

```toml
[resources]
max_concurrent_processes = 2
max_capture_file_bytes = 10737418240
max_execution_seconds = 300
max_output_bytes = 536870912
max_stderr_bytes = 1048576
max_record_bytes = 1048576
channel_capacity = 256
```

所有示例数值均为初始参考配置，应通过真实 PCAP 样本进行基准测试后确定。

必须限制：

- 并发进程数。
- 输入文件大小。
- 任务执行时间。
- stdout 输出量。
- stderr 输出量。
- 单条记录长度。
- 缓冲区容量。
- 单包协议树大小。

## 9. 超时与取消机制

### 9.1 超时策略

每个任务至少支持：

- 启动超时。
- 总执行超时。
- 可选的阶段超时。
- 取消等待超时。
- 进程终止宽限期。

### 9.2 取消流程

```mermaid
sequenceDiagram
    participant APP as Application
    participant SUP as Process Supervisor
    participant T as TShark
    participant OUT as Output Reader
    participant ERR as Error Reader

    APP->>SUP: Cancel
    SUP->>T: Terminate
    SUP->>OUT: Stop Reading
    SUP->>ERR: Stop Reading
    T-->>SUP: Process Exit
    SUP->>T: Wait / Reap
    SUP-->>APP: Cancelled
```

取消处理必须：

1. 停止向下游提交新记录。
2. 通知进程监管器。
3. 终止 TShark。
4. 等待进程退出。
5. 回收进程。
6. 关闭管道。
7. 清理临时资源。
8. 记录取消原因。

### 9.3 终止策略

终止操作分为：

| 阶段 | 行为 |
|---|---|
| Graceful | 尝试正常终止（平台支持时） |
| Forceful | 超过宽限期后强制终止 |
| Reap | 等待并回收进程 |

跨平台实现必须明确 Windows 与 Unix 的差异，不能假设所有平台都有相同的信号语义。

## 10. 错误分类

### 10.1 错误类型

```rust
#[derive(Debug, thiserror::Error)]
pub enum TsharkError {
    #[error("executable not found")]
    ExecutableNotFound,

    #[error("process spawn failed: {0}")]
    SpawnFailed(String),

    #[error("process execution timed out")]
    TimedOut,

    #[error("process was cancelled")]
    Cancelled,

    #[error("process exited with code {0:?}")]
    ProcessFailed(Option<i32>),

    #[error("output decoding failed: {0}")]
    OutputDecodeFailed(String),

    #[error("output limit exceeded")]
    OutputLimitExceeded,

    #[error("invalid tshark configuration: {0}")]
    InvalidConfiguration(String),

    #[error("input file access failed: {0}")]
    InputAccessFailed(String),
}
```

以上错误定义为初始示例。最终应根据 Ports 错误契约进行归并和映射。

### 10.2 部分成功

以下情况可能产生部分结果：

- TShark 输出部分数据后退出异常。
- 单条记录解析失败。
- 输出达到上限。
- 用户取消任务。
- 执行超时。

必须分别记录：

- 已读取记录数。
- 已解析记录数。
- 已成功提交记录数。
- 失败记录数。
- 是否完整消费 stdout。
- TShark 退出状态。
- 是否达到资源上限。

部分结果不能标记为完整结果。

## 11. Display Filter 安全与校验

### 11.1 输入限制

Display Filter 不是 Shell 命令，但仍可能造成昂贵的解析计算。

必须限制：
- 最大字符串长度。
- 允许的过滤表达式复杂度。
- 最大执行时间。
- 最大输出数据量。

### 11.2 字段能力校验

可通过 TShark 的字段能力查询机制获取支持的字段。

系统应建立字段能力缓存，避免每次请求都重新执行能力查询。

### 11.3 错误反馈

过滤器语法错误应映射为明确的输入错误，不得与 TShark 崩溃或系统故障混淆。

## 12. 诊断与可观测性

### 12.1 日志字段

建议统一记录：

| 字段 | 说明 |
|---|---|
| task_id | 应用分析任务标识 |
| process_id | TShark 进程 ID |
| tshark_version | TShark 版本 |
| input_size | 输入文件大小 |
| output_format | 输出格式 |
| elapsed_ms | 执行耗时 |
| records_read | 读取记录数 |
| records_parsed | 成功解析记录数 |
| stderr_truncated | stderr 是否截断 |
| exit_code | 进程退出码 |
| termination_reason | 终止原因 |

### 12.2 日志安全

不得记录：
- 完整 PCAP 内容。
- 无限制的原始协议载荷。
- 未脱敏的敏感通信数据。
- 完整命令行中的敏感配置值。

过滤表达式、文件路径和诊断信息应按日志策略进行脱敏或限制。

## 13. 测试规范

### 13.1 单元测试

覆盖：
- 命令参数构建。
- Display Filter 参数。
- Fields 字段顺序。
- 输出格式选择。
- EK 行解析。
- JSON 解析。
- 记录长度限制。
- 错误映射。
- 资源预算判断。

### 13.2 进程集成测试

覆盖：

| 场景 | 预期结果 |
|---|---|
| 正常解析 | 正常退出并回收进程 |
| TShark 不存在 | 返回 ExecutableNotFound |
| 输入文件不存在 | 返回明确输入错误 |
| 无效过滤器 | 返回过滤器错误 |
| 超时 | 终止并回收进程 |
| 取消 | 停止输出并回收进程 |
| stderr 大量输出 | 不发生管道死锁 |
| stdout 大量输出 | 受背压控制 |
| 超大单行 | 拒绝或按策略处理 |
| 输出达到上限 | 标记部分结果 |
| 子进程异常退出 | 保留退出码与诊断信息 |

### 13.3 压力测试

至少测量：

- 不同 PCAP 文件规模下的峰值内存。
- 不同输出格式的吞吐量。
- 单个与多个并发进程的 CPU 使用率。
- 下游慢消费者情况下的背压行为。
- 取消延迟。
- 超时后的进程残留情况。

### 13.4 验收指标

所有指标必须在指定硬件、TShark 版本和测试样本下记录。

重点验收：
1. 大文件解析过程中内存使用受预算约束。
2. stdout/stderr 并行消费，不发生管道死锁。
3. 超时和取消均能完成子进程回收。
4. 输出记录按顺序交付。
5. 部分结果完整性可追溯。
6. 错误类型能够区分进程错误与数据解析错误。
7. 不存在 Shell 注入路径。
8. 并发进程数量始终受限。

## 14. 实施优先级

| 优先级 | 实施内容 |
|---|---|
| P0 | 命令构建、参数安全、进程启动和回收 |
| P0 | stdout/stderr 并行读取 |
| P0 | 超时、取消、背压 |
| P0 | EK 流式解析 |
| P1 | Fields 解析 |
| P1 | JSON 单包详情解析 |
| P1 | TShark 能力检测 |
| P1 | 错误与部分结果管理 |
| P2 | 性能基准与优化 |
| P2 | 更完善的诊断指标 |

## 15. 后续规范衔接

| 编号 | 文档名称 | 内容 |
|---|---|---|
| PCAP-TECH-003 | MCP 服务与工具契约设计规范 | rmcp 集成、Tools、Resources、Prompts、错误映射 |
| PCAP-TECH-004 | 配置、日志与测试工程规范 | TOML、Tracing、测试样本、CI、质量门禁 |

本规范完成后，TShark Adapter 的进程生命周期、输出读取、资源限制和取消语义形成技术基线。

## 16. 变更记录

| 版本 | 日期 | 变更内容 |
|---|---|---|
| 1.0.0 | 2026-11-21 | 初始版本，定义 TShark 进程与解析适配器设计规范 |

---

**规范状态：基线规范。**

本规范不引入第二套协议解析引擎，也不要求 Rust 自行实现 Wireshark 已有的 dissector。所有解析事实必须能够追溯到 TShark 输出及对应输入文件。
