# PCAP-SD-002《Packet Analysis Engine 详细技术设计》

- **规范编号**：PCAP-SD-002
- **规范名称**：Packet Analysis Engine 详细技术设计
- **所属系列**：PCAP 系统排错功能技术架构设计
- **版本**：1.0
- **状态**：设计基线
- **实现语言**：Rust
- **外部解析引擎**：Wireshark TShark

---

# 1. 设计目标

## 1.1 组件定位

Packet Analysis Engine 是 PCAP 系统排错功能的数据采集与协议解析入口。

负责完成：

1. PCAP/PCAPNG 文件检查。
2. TShark 运行能力检测。
3. TShark 参数构建。
4. TShark 子进程管理。
5. 解析输出流读取。
6. 协议字段映射。
7. Packet 数据标准化。
8. 数据完整性验证。
9. 解析异常处理。
10. 向下游提供有界 PacketObservation 流。

本组件不负责：

- Flow 重建。
- TCP 序列分析。
- Session 状态管理。
- DNS 请求响应关联。
- 异常检测。
- 根因分析。
- 排错报告生成。

## 1.2 核心处理链路

```mermaid
flowchart TD
    A[PCAP / PCAPNG]
    B[Capture Validator]
    C[TShark Capability Detector]
    D[TShark Command Builder]
    E[TShark Process Manager]
    F[Output Stream Reader]
    G[Record Parser]
    H[Field Mapper]
    I[Packet Normalizer]
    J[Packet Validator]
    K[PacketObservation Stream]

    A --> B --> C --> D --> E
    E --> F --> G --> H --> I --> J --> K
```

## 1.3 设计约束

| 约束 | 要求 |
|---|---|
| External Process | TShark 作为独立进程运行 |
| No Shell | 禁止 Shell 命令拼接 |
| Streaming | 不允许一次性加载整个 PCAP |
| Backpressure | 下游处理速度决定上游读取速度 |
| Bounded Memory | 所有缓冲区具有容量上限 |
| Deterministic | 默认关闭名称解析 |
| Traceability | 保留原始 frame number |
| Fault Isolation | 单条记录异常不能无条件导致整个任务失败 |
| Cancellation | 支持任务取消 |
| Resource Control | 支持超时及资源限制 |

---

# 2. 组件内部架构

## 2.1 模块划分

Packet Analysis Engine 逻辑上分为八个模块。

| 模块 | 职责 |
|---|---|
| Capture Validator | 输入文件检查 |
| TShark Capability Detector | TShark 能力探测 |
| Command Builder | 命令参数构建 |
| Process Manager | 子进程生命周期管理 |
| Output Reader | stdout/stderr 读取 |
| Record Parser | 输出记录解析 |
| Packet Normalizer | 协议字段标准化 |
| Packet Validator | 数据质量验证 |

## 2.2 Rust 模块结构

归属：

- `pcap-application`：分析用例及流水线。
- `pcap-ports`：解析能力抽象。
- `pcap-adapter-tshark`：TShark 进程和输出适配。
- `pcap-adapter-filesystem`：文件检查及访问。
- `pcap-domain`：PacketObservation 及协议领域模型。
- `pcap-contracts`：跨边界 DTO。

建议目录：

```text
pcap-adapter-tshark/
└── src/
    ├── lib.rs
    ├── capability/
    │   ├── detector.rs
    │   ├── version.rs
    │   └── fields.rs
    ├── command/
    │   ├── builder.rs
    │   ├── arguments.rs
    │   └── profile.rs
    ├── process/
    │   ├── manager.rs
    │   ├── lifecycle.rs
    │   ├── cancellation.rs
    │   └── stderr.rs
    ├── output/
    │   ├── reader.rs
    │   ├── record.rs
    │   └── parser.rs
    ├── mapping/
    │   ├── field_mapper.rs
    │   ├── protocol_mapper.rs
    │   └── type_converter.rs
    └── error.rs
```

---

# 3. Capture Validator

## 3.1 输入文件检查

输入文件检查分为基础检查和协议解析检查。

基础检查：

- 文件是否存在。
- 是否为普通文件。
- 是否允许当前进程访问。
- 文件是否可读。
- 文件是否超过配置大小限制。
- 文件是否在允许访问的目录范围内。
- 文件是否为空。

协议解析检查由 TShark 完成，不能仅依赖扩展名判断 PCAP 格式。

## 3.2 CaptureMetadata

```rust
pub struct CaptureMetadata {
    pub capture_id: CaptureId,
    pub path: CapturePath,
    pub file_size: u64,
    pub format: Option<CaptureFormat>,
    pub content_hash: Option<ContentHash>,
}
```

CaptureFormat：

```rust
pub enum CaptureFormat {
    Pcap,
    PcapNg,
    Unknown,
}
```

内容摘要用于识别输入文件版本及建立分析追溯关系。

MVP 可以使用 SHA-256，但必须考虑大型文件的流式计算成本。

## 3.3 输入错误分类

| 错误 | 处理 |
|---|---|
| 文件不存在 | 拒绝任务 |
| 无访问权限 | 拒绝任务 |
| 文件为空 | 拒绝任务 |
| 文件过大 | 根据配置拒绝 |
| 格式不支持 | 拒绝任务 |
| 文件部分损坏 | 允许在策略允许时部分解析 |
| 文件发生变化 | 拒绝或重新验证 |

文件元数据检查与实际读取之间应防止路径替换和文件变化问题。对于需要严格访问控制的部署，优先通过已验证的文件句柄或受控目录访问。

---

# 4. TShark Capability Detector

## 4.1 设计目标

不同 TShark 版本可能存在字段、协议和输出行为差异。

因此不能假定所有环境都具有相同解析能力。

Capability Detector 负责：

1. 获取 TShark 版本。
2. 验证可执行文件。
3. 获取支持的协议能力。
4. 检查所需字段。
5. 构建能力清单。
6. 检测关键能力缺失。

## 4.2 Capability Model

```rust
pub struct TsharkCapabilities {
    pub version: TsharkVersion,
    pub json_output: bool,
    pub ek_output: bool,
    pub fields_output: bool,
    pub supported_fields: Vec<String>,
    pub supported_protocols: Vec<String>,
}
```

实际实现中，协议和字段能力应使用集合结构，避免重复。

## 4.3 字段能力分组

| 分组 | 必要字段 |
|---|---|
| Frame | frame.number、frame.time_epoch、frame.len |
| Ethernet | eth.src、eth.dst |
| IPv4 | ip.src、ip.dst、ip.proto |
| IPv6 | ipv6.src、ipv6.dst、ipv6.nxt |
| TCP | tcp.srcport、tcp.dstport、tcp.seq、tcp.ack、tcp.flags |
| UDP | udp.srcport、udp.dstport |
| DNS | dns.id、dns.flags、dns.qry.name |
| TLS | tls.handshake.type |
| HTTP | http.request.method、http.response.code |

字段并非全部强制存在。

能力检测需要区分：

- 引擎不支持字段。
- 当前报文没有该字段。
- 字段存在但没有值。
- 字段解析失败。

## 4.4 能力缺失策略

| 能力缺失 | 处理 |
|---|---|
| frame.number | 阻止分析 |
| frame.time_epoch | 阻止完整时间线分析 |
| frame.len | 降级统计能力 |
| TCP 字段 | 禁用 TCP 分析 |
| DNS 字段 | 禁用 DNS 深度分析 |
| TLS 字段 | 禁用 TLS 深度分析 |
| HTTP 字段 | 禁用 HTTP 深度分析 |

能力缺失应在 AnalysisResult 中明确展示，不能静默忽略。

---

# 5. TShark Command Builder

## 5.1 解析模式

定义三个解析模式：

```rust
pub enum ParsingMode {
    Summary,
    Detailed,
    Streaming,
}
```

| 模式 | 输出 | 使用场景 |
|---|---|---|
| Summary | Fields | 全量基础解析 |
| Detailed | JSON | 单个报文详情 |
| Streaming | EK | 大型文件流式分析 |

## 5.2 命令配置对象

```rust
pub struct TsharkRequest {
    pub capture_path: CapturePath,
    pub mode: ParsingMode,
    pub display_filter: Option<String>,
    pub selected_fields: Vec<String>,
    pub packet_limit: Option<u64>,
}
```

配置必须先通过验证，再转换成参数数组。

## 5.3 参数构建原则

字段模式：

```text
-r <capture>
-n
-T fields
-E separator=\t
-E occurrence=a
-e frame.number
-e frame.time_epoch
-e frame.len
-e ip.src
-e ip.dst
-e tcp.srcport
-e tcp.dstport
```

详细模式：

```text
-r <capture>
-n
-Y <display-filter>
-T json
```

流式模式：

```text
-r <capture>
-n
-T ek
```

以上为参数构建示意。具体参数组合必须以目标 TShark 版本的实际行为验证。

## 5.4 Display Filter 安全

Display Filter 不是 Shell 命令，但仍属于外部解析引擎的输入。

必须：

- 限制输入长度。
- 校验空值。
- 处理非法语法错误。
- 限制过滤表达式复杂度。
- 在任务结果中保留实际过滤条件。
- 不允许用户通过参数字符串注入额外命令行选项。

参数数组中每个参数必须独立传递。

## 5.5 字段输出分隔符

字段模式不应随意使用逗号或竖线。

因为协议字段本身可能包含特殊字符。

建议：

- 采用明确的分隔符。
- 使用 TShark 的字段转义配置。
- 正确处理多值字段。
- 保留字段空值。
- 对包含换行、制表符等内容进行测试。

如果目标字段存在无法安全表示的复杂值，改用 EK 或 JSON 模式，而不是使用不可靠的字符串切割。

---

# 6. TShark Process Manager

## 6.1 进程职责

Process Manager 负责：

- 启动 TShark。
- 设置工作目录和环境变量。
- 管理 stdout。
- 管理 stderr。
- 监控退出状态。
- 处理取消请求。
- 处理超时。
- 终止子进程。
- 回收进程资源。

## 6.2 进程状态

```mermaid
stateDiagram-v2
    [*] --> Created
    Created --> Starting
    Starting --> Running
    Starting --> Failed
    Running --> Completed
    Running --> Cancelling
    Running --> Failed
    Cancelling --> Cancelled
    Cancelling --> Failed
    Completed --> [*]
    Cancelled --> [*]
    Failed --> [*]
```

## 6.3 Tokio 实现策略

建议使用：

- `tokio::process::Command`
- `tokio::process::Child`
- `tokio::io::AsyncReadExt`
- `tokio::select!`
- `tokio_util::sync::CancellationToken`

核心约束：

1. stdout 与 stderr 必须并行读取。
2. 子进程退出必须被监控。
3. 任务取消必须通知进程管理器。
4. 超时必须触发进程终止。
5. 终止后必须等待进程退出。
6. 不允许遗留僵尸进程。
7. 子进程输出不能无限制缓存。

## 6.4 进程退出码

| 退出情况 | 处理 |
|---|---|
| 正常退出 | 检查解析结果完整性 |
| 非零退出 | 记录 TShark 错误 |
| 启动失败 | 返回 Adapter 错误 |
| 执行超时 | 终止并返回超时 |
| 用户取消 | 终止并标记取消 |
| 异常退出 | 标记解析阶段失败 |

stderr 应使用有界缓冲，并保留必要的错误摘要。

---

# 7. Output Reader 与 Record Parser

## 7.1 Output Reader

Output Reader 从 TShark stdout 持续读取数据。

建议采用：

```text
Child stdout
    |
    v
Async Buffered Reader
    |
    v
Record Framing
    |
    v
Record Parser
    |
    v
Packet Record
```

不允许直接使用：

```rust
let output = child.wait_with_output().await?;
```

作为大型 PCAP 的默认处理方式，因为它会将完整输出保留在内存中。

## 7.2 Record Parser

不同模式使用不同 Parser：

| 模式 | Parser |
|---|---|
| Fields | DelimitedRecordParser |
| EK | JsonLineParser |
| Detailed JSON | JsonDocumentParser |

## 7.3 Fields Parser

解析：

- 字段顺序。
- 空值。
- 多值字段。
- 转义字符。
- 分隔符。
- 类型转换。

必须防止因字段内容中出现分隔符而造成字段错位。

## 7.4 EK Parser

EK 是适合批量处理的 JSON Lines 风格输出。

应：

- 按行读取。
- 按行解析 JSON。
- 区分报文记录和其他事件记录。
- 忽略或处理非报文事件。
- 保留必要的原始 JSON 片段。
- 对异常记录实施错误隔离。

单条 JSON 记录过大时应触发记录大小限制，而不是无限扩展内存缓冲区。

---

# 8. Packet Normalizer

## 8.1 标准化目标

不同解析模式最终必须映射到统一的 PacketObservation。

```text
TShark Fields --------\
                       \
                        > PacketObservation
                       /
TShark EK ------------/
```

详细 JSON 解析也必须映射到相同的领域语义，不能创建另一套互不兼容的 Packet 类型。

## 8.2 PacketObservation

建议结构：

```rust
pub struct PacketObservation {
    pub packet_number: u64,
    pub timestamp: PacketTimestamp,
    pub frame: FrameObservation,
    pub link: Option<LinkObservation>,
    pub network: Option<NetworkObservation>,
    pub transport: Option<TransportObservation>,
    pub application: Vec<ApplicationObservation>,
    pub raw_protocols: Vec<String>,
}
```

## 8.3 FrameObservation

```rust
pub struct FrameObservation {
    pub captured_length: u32,
    pub original_length: Option<u32>,
    pub interface_id: Option<u32>,
}
```

注意：

- captured_length 表示实际捕获的数据长度。
- original_length 表示原始报文长度，只有在数据源提供可靠信息时才填写。
- 两者不能混为一谈。

## 8.4 NetworkObservation

```rust
pub struct NetworkObservation {
    pub source: IpAddress,
    pub destination: IpAddress,
    pub protocol_number: Option<u8>,
    pub ttl_or_hop_limit: Option<u8>,
}
```

## 8.5 TransportObservation

```rust
pub enum TransportObservation {
    Tcp(TcpObservation),
    Udp(UdpObservation),
    Other {
        protocol_number: Option<u8>,
    },
}
```

TCP 和 UDP 观察对象分别保留各自协议字段。

TCP 包括：

- source_port
- destination_port
- sequence_number
- acknowledgement_number
- flags
- window_size
- payload_length

UDP 包括：

- source_port
- destination_port
- length

## 8.6 时间戳模型

时间戳不能使用浮点数作为最终领域精度表达。

建议转换为：

```rust
pub struct PacketTimestamp {
    pub seconds: i64,
    pub nanoseconds: u32,
}
```

转换时必须依据 TShark 实际输出精度，不能把毫秒精度伪装成纳秒精度。

## 8.7 ApplicationObservation

应用层字段应采用协议专用结构：

```rust
pub enum ApplicationObservation {
    Dns(DnsObservation),
    Tls(TlsObservation),
    Http(HttpObservation),
    Other {
        protocol_name: String,
    },
}
```

应用层协议字段缺失不能导致整个 PacketObservation 无法创建。

---

# 9. Packet Validator

## 9.1 验证目标

验证标准化数据是否满足领域基本约束。

| 检查 | 处理 |
|---|---|
| packet_number 缺失 | 丢弃记录并报告 |
| 时间戳非法 | 标记记录异常 |
| IP 地址非法 | 标记协议字段异常 |
| 端口超出范围 | 标记字段异常 |
| TCP 序列号超出范围 | 标记字段异常 |
| 捕获长度异常 | 记录质量问题 |
| 应用层字段缺失 | 允许部分观察 |
| 未识别协议 | 保留基础 PacketObservation |

## 9.2 数据质量结果

定义：

```rust
pub enum PacketQuality {
    Valid,
    Partial,
    Malformed,
}
```

解释：

- VALID：基础结构有效。
- PARTIAL：部分字段缺失或无法解析。
- MALFORMED：记录结构或关键字段异常。

不要把 PARTIAL 自动等同于无效报文。

## 9.3 错误隔离

解析错误分为：

1. Process Error：TShark 进程错误。
2. Stream Error：stdout 读取错误。
3. Record Error：单条输出记录错误。
4. Mapping Error：字段映射错误。
5. Validation Error：领域约束验证失败。

Record Error 和部分 Mapping Error 可以隔离单条记录继续处理。

但必须记录错误数量及报文位置，不能静默跳过。

---

# 10. Packet Stream 与背压

## 10.1 流式接口

Packet Analysis Engine 应向上层提供异步流接口。

逻辑契约：

```rust
pub trait PacketStreamProvider {
    type Stream: futures::Stream<Item = Result<PacketObservation, PacketError>>
        + Send;

    async fn open_stream(
        &self,
        request: PacketAnalysisRequest,
    ) -> Result<Self::Stream, PacketAnalysisError>;
}
```

该接口为设计示意，实际 Rust Trait 的关联类型、生命周期及异步实现方式需要结合使用的 Rust 版本确定。

## 10.2 背压机制

建议采用有界 Channel：

```text
TShark
   |
   v
stdout Reader
   |
   v
Bounded Channel
   |
   v
Packet Normalizer
   |
   v
Downstream Consumer
```

当下游处理较慢时：

- Reader 暂停发送。
- Channel 保持容量上限。
- TShark stdout 管道自然产生背压。
- 不允许无限制缓存待处理报文。

## 10.3 取消传播

取消必须从 Application 向下游传播：

```text
AnalysisTask Cancel
       |
       v
CancellationToken
       |
       v
PacketStream
       |
       v
TShark Process
```

取消后必须：

- 停止读取。
- 终止进程。
- 等待子进程结束。
- 关闭通道。
- 清理临时资源。
- 返回明确任务状态。

---

# 11. 解析模式选择策略

## 11.1 默认策略

| 分析需求 | 模式 |
|---|---|
| 全量流量分析 | Summary |
| Flow 和 TCP 重建 | Summary |
| DNS/TLS/HTTP 基础分析 | Summary |
| 单报文深度检查 | Detailed |
| 大型 PCAP 全量解析 | Streaming |
| 特定协议字段补充 | 按需 Detailed |

## 11.2 模式切换

Summary 无法提供所需字段时，允许针对特定报文发起 Detailed Parsing。

例如：

```text
PacketObservation
       |
       v
Required Detail Missing?
       |
       +-- No --> Continue
       |
       +-- Yes
              |
              v
       Detailed Packet Query
              |
              v
       Merge Additional Fields
```

补充字段必须保留来源信息，避免覆盖原始观察值而失去可追溯性。

## 11.3 性能原则

不能为每个报文都启动一次 TShark。

详细解析只允许在明确的查询或诊断需要下执行，并且必须受到并发限制。

---

# 12. 错误模型

定义统一错误分类：

| 错误编码 | 说明 |
|---|---|
| PCAP_INPUT_NOT_FOUND | 输入文件不存在 |
| PCAP_INPUT_ACCESS_DENIED | 无权访问 |
| PCAP_INPUT_INVALID | 文件无效 |
| TSHARK_NOT_FOUND | 找不到 TShark |
| TSHARK_VERSION_UNSUPPORTED | 版本不兼容 |
| TSHARK_FIELD_UNSUPPORTED | 必需字段不支持 |
| TSHARK_PROCESS_START_FAILED | 进程启动失败 |
| TSHARK_PROCESS_FAILED | 进程执行失败 |
| TSHARK_PROCESS_TIMEOUT | 进程超时 |
| TSHARK_PROCESS_CANCELLED | 进程取消 |
| TSHARK_OUTPUT_INVALID | 输出格式异常 |
| PACKET_RECORD_INVALID | 报文记录无效 |
| PACKET_MAPPING_FAILED | 字段映射失败 |
| PACKET_VALIDATION_FAILED | 数据验证失败 |
| PACKET_STREAM_FAILED | 数据流处理失败 |

错误应保留：

- error_code
- stage
- capture_id
- task_id
- packet_number（可用时）
- message
- recoverability

不应将完整 PCAP 内容或敏感报文载荷写入错误日志。

---

# 13. 可观测性

## 13.1 Metrics

建议记录：

| 指标 | 说明 |
|---|---|
| tshark_process_started_total | 启动次数 |
| tshark_process_failed_total | 失败次数 |
| tshark_process_duration | 进程耗时 |
| tshark_packets_parsed_total | 解析报文数 |
| packet_records_invalid_total | 无效记录数 |
| packet_mapping_failed_total | 映射失败数 |
| packet_stream_buffer_usage | 缓冲区使用情况 |
| packet_processing_duration | 单阶段耗时 |
| tshark_stderr_bytes | stderr 输出规模 |

## 13.2 Structured Logging

每次分析应具有统一 trace_id。

日志应能关联：

- analysis_id
- task_id
- capture_id
- tshark_process_id
- parser_stage
- packet_number

日志记录必须避免将完整数据包载荷输出到普通日志。

---

# 14. 测试设计

## 14.1 单元测试

- 字段映射。
- 时间戳转换。
- IP 地址解析。
- TCP 字段转换。
- UDP 字段转换。
- 多值字段处理。
- 空字段处理。
- 转义字符处理。
- 错误记录隔离。
- PacketQuality 判断。

## 14.2 Adapter 集成测试

- TShark 启动成功。
- TShark 不存在。
- 版本检测。
- 字段能力检测。
- Fields 输出解析。
- EK 输出解析。
- JSON 详细解析。
- stderr 读取。
- 非零退出码。
- 进程超时。
- 用户取消。
- 子进程回收。

## 14.3 大文件测试

验证：

- 不发生全量输出缓存。
- Channel 容量始终有界。
- 下游暂停时上游产生背压。
- 取消后资源能够回收。
- 单条异常记录不会导致无条件全局失败。

## 14.4 测试验收

| 编号 | 验收要求 |
|---|---|
| PAE-001 | 能识别 PCAP 和 PCAPNG |
| PAE-002 | 能正确检测 TShark 版本 |
| PAE-003 | 能获取必要字段能力 |
| PAE-004 | 能执行 Fields 解析 |
| PAE-005 | 能执行 EK 流式解析 |
| PAE-006 | 能执行 JSON 详细解析 |
| PAE-007 | 能生成统一 PacketObservation |
| PAE-008 | 能正确处理缺失字段 |
| PAE-009 | 能隔离异常记录 |
| PAE-010 | stdout/stderr 并行读取 |
| PAE-011 | 支持进程超时与取消 |
| PAE-012 | 支持有界流式处理 |
| PAE-013 | 保留原始报文编号 |
| PAE-014 | 记录解析质量和错误统计 |

---

# 15. 设计决策

| 编号 | 决策 |
|---|---|
| PAE-TD-001 | TShark 作为外部协议解析引擎 |
| PAE-TD-002 | 默认采用 Fields 模式 |
| PAE-TD-003 | 大型文件采用 EK 流式解析 |
| PAE-TD-004 | 详细分析采用 JSON 模式 |
| PAE-TD-005 | 统一标准化为 PacketObservation |
| PAE-TD-006 | 时间戳采用明确精度的整数表示 |
| PAE-TD-007 | 采用有界异步流 |
| PAE-TD-008 | stdout 与 stderr 并行处理 |
| PAE-TD-009 | 解析异常支持记录级隔离 |
| PAE-TD-010 | 不在内存长期保存全部报文详情 |
| PAE-TD-011 | 保留原始 frame number |
| PAE-TD-012 | TShark 能力采用运行时检测 |

---

# 16. 本组件完成标准

Packet Analysis Engine 达到以下条件后，才能作为后续组件的稳定输入：

1. 输入 PCAP/PCAPNG 文件能够被安全验证。
2. TShark 能力可以探测。
3. 命令参数能够安全构建。
4. 子进程具有完整生命周期管理。
5. stdout/stderr 可以并行处理。
6. 大型 PCAP 支持流式读取。
7. 解析结果能够标准化。
8. 不完整字段能够正确表达。
9. 异常记录能够隔离和统计。
10. 下游能够获得有界 PacketObservation 流。

**本组件最终交付物是稳定的 PacketObservation Stream，而不是完整的 TShark JSON 输出。**