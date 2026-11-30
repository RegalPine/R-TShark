# PCAP-SD-013《Security & Reliability Engineering 详细技术设计》

- **规范编号**：PCAP-SD-013
- **规范名称**：Security & Reliability Engineering 详细技术设计
- **所属产品**：PCAP Troubleshooting MCP Server
- **所属系列**：PCAP Software Design
- **版本**：1.0
- **状态**：设计基线

---

## 1. 设计目标

本规范定义 PCAP Troubleshooting MCP Server 的安全边界、输入安全、文件访问安全、TShark 子进程隔离、数据保护、异常恢复和运行可靠性机制。

系统处理的 PCAP/PCAPNG 文件可能来自不可信来源，包含恶意构造的协议报文、异常长度字段、畸形协议数据以及敏感业务信息。

因此，安全设计不仅要保护 MCP Server 本身，还必须考虑外部解析引擎、文件系统和分析结果的安全边界。

设计目标：

1. 防止恶意输入导致命令执行或路径越权。
2. 限制 TShark 解析进程的权限和资源。
3. 防止畸形 PCAP 导致服务崩溃或资源耗尽。
4. 防止跨 Task 数据访问。
5. 防止敏感报文载荷和凭据信息泄露。
6. 保证任务取消、超时、异常退出时资源能够释放。
7. 保证部分失败不会破坏已经完成的分析结果。
8. 使故障、限制和不确定性能够被追踪和审计。

## 2. 安全设计原则

### 2.1 最小权限

所有文件访问、进程执行和临时目录操作都遵循最小权限原则。

TShark 不应以高于 MCP Server 必要的权限运行。

### 2.2 输入不可信

以下输入均视为不可信：

- MCP Tool 参数。
- PCAP/PCAPNG 文件。
- 文件名和文件路径。
- Display Filter。
- TShark 输出。
- 协议字段值。
- 外部工具错误信息。
- 分析结果中的字符串。

### 2.3 进程边界隔离

TShark 是外部解析进程，不属于 Rust Domain 内部逻辑。

不得将 TShark 作为拥有任意命令执行能力的通用执行接口。

### 2.4 安全失败

当安全条件无法满足时，应拒绝执行或终止当前任务，而不是放宽安全约束继续运行。

### 2.5 证据完整性

安全限制不能破坏证据追溯能力。

已经生成的有效 Evidence 和 Artifact 应保持完整性，并记录后续阶段失败情况。

### 2.6 不信任 AI 输出

AI Agent 的自然语言判断不是安全策略，也不能替代系统输入验证、权限检查和资源控制。

---

## 3. 安全架构

### 3.1 安全边界

```mermaid
flowchart TB
    A["MCP Client / AI Agent"]
    B["MCP Security Boundary"]
    C["Application Layer"]
    D["Domain Layer"]
    E["Ports"]
    F["TShark Adapter"]
    G["Filesystem Adapter"]
    H["TShark Process"]
    I["PCAP Files"]
    J["Task Workspace"]

    A --> B
    B --> C
    C --> D
    C --> E
    E --> F
    E --> G
    F --> H
    G --> I
    G --> J
```

### 3.2 信任边界

| 对象 | 信任级别 | 安全要求 |
|---|---|---|
| MCP Client | 不可信 | 参数校验和访问控制 |
| PCAP 文件 | 不可信 | 文件验证和资源限制 |
| Display Filter | 不可信输入 | 语法和长度验证 |
| TShark | 外部依赖 | 版本管理和进程隔离 |
| TShark 输出 | 不可信数据 | 解析和结构验证 |
| Domain Logic | 受控内部组件 | 不依赖外部输入格式 |
| Artifact | 受控数据 | 任务隔离和生命周期管理 |
| Report | 可导出数据 | 敏感信息保护 |

---

## 4. MCP 输入安全

### 4.1 参数验证

所有 MCP Tools 必须执行输入验证。

验证范围：

- 参数是否存在。
- 参数类型是否正确。
- 字符串长度。
- 数值上下界。
- 枚举值合法性。
- 时间区间合法性。
- 分页大小。
- 过滤条件。
- Task ID 格式。
- Packet Reference 格式。

### 4.2 参数白名单

MCP Tool 不允许用户直接提交任意 TShark 命令参数。

禁止提供：

- 任意可执行文件路径。
- 任意 Shell 命令。
- 任意环境变量注入。
- 任意工作目录。
- 任意输出文件路径。
- 任意插件加载参数。
- 任意动态库加载参数。

系统仅允许暴露经过设计和验证的业务参数。

### 4.3 Display Filter 安全

Display Filter 不是 Shell 命令，但仍然是不可信输入。

要求：

1. 设置最大长度。
2. 验证语法。
3. 限制过滤表达式复杂度。
4. 限制过滤执行时间。
5. 不允许将过滤表达式拼接进 Shell 命令。
6. 记录实际使用的过滤表达式。
7. 对错误提供可识别的业务错误。

必须区分 Display Filter 与 Capture Filter。

本系统主要读取已有 PCAP，默认使用 Display Filter。

### 4.4 序列化安全

MCP 输入和输出使用严格的数据结构。

不得：

- 反序列化为任意动态类型后执行。
- 将外部字符串解释为代码。
- 将分析结果直接拼接为 Shell 命令。
- 将不可信内容解释为模板指令。

---

## 5. 文件访问安全

### 5.1 文件访问范围

PCAP 文件只能通过受控文件访问适配器读取。

文件访问策略由配置决定：

- 允许的输入目录。
- 允许的文件类型。
- 最大文件大小。
- 是否允许符号链接。
- 是否允许读取外部挂载目录。

### 5.2 路径安全

必须防止：

- `../` 路径穿越。
- 绝对路径越权。
- 符号链接逃逸。
- 路径规范化绕过。
- 文件替换竞态。
- 非预期设备文件访问。

仅进行字符串前缀比较不能作为路径安全保证。

文件访问应采用规范化路径校验，并在可用平台上优先采用目录句柄相对打开等机制，降低检查与使用之间的竞态风险。

### 5.3 文件类型检查

文件扩展名不能作为文件格式判断的唯一依据。

应验证：

- 文件是否存在。
- 是否为普通文件。
- 是否可读取。
- 文件大小。
- 文件头和格式结构。
- 是否符合 PCAP/PCAPNG 格式预期。

TShark 的解析结果不能代替输入文件的基本安全检查。

### 5.4 符号链接策略

MVP 默认拒绝输入路径中的非预期符号链接。

如需支持符号链接，必须验证最终目标仍位于允许目录内，并尽可能使用原子打开方式避免 TOCTOU 风险。

---

## 6. TShark 进程安全

### 6.1 命令构造

使用 Rust `Command` 参数数组。

禁止：

- Shell 字符串拼接。
- `sh -c`。
- `bash -c`。
- 用户控制可执行文件名称。
- 用户控制任意命令参数。

命令构造由 TShark Adapter 统一完成。

### 6.2 执行环境

启动 TShark 时应：

- 使用明确的可执行文件路径。
- 设置受控工作目录。
- 使用最小化环境变量。
- 不继承不必要的敏感环境变量。
- 不继承不必要的文件句柄。
- 设置标准输入、输出和错误管道。
- 设置执行期限。
- 限制输出和资源占用。

### 6.3 权限隔离

优先使用独立低权限账户运行服务。

在支持的部署环境中，可以进一步使用：

- 独立进程用户。
- 操作系统资源限制。
- 文件系统访问控制。
- 容器或沙箱隔离。
- 网络访问限制。

MVP 不要求实现跨平台通用沙箱，但必须提供清晰的进程权限边界。

### 6.4 TShark 解析风险

TShark 依赖协议解析器处理复杂输入。

必须考虑：

- 协议解析器漏洞。
- 畸形报文触发异常。
- 极端递归或复杂协议结构。
- 超大字段和记录。
- 恶意构造的协议数据。
- 解析器版本差异。

安全策略：

1. 使用受支持的稳定版本。
2. 定期更新 Wireshark/TShark。
3. 不加载非必要插件。
4. 限制进程资源。
5. 设置解析超时。
6. 隔离进程异常。
7. 不让 TShark 直接访问非授权文件。

---

## 7. PCAP 数据安全

### 7.1 敏感数据类型

PCAP 可能包含：

- 用户名和密码。
- Cookie。
- Session Token。
- Authorization Header。
- 业务请求参数。
- 内部 IP 地址。
- 内部域名。
- 用户标识。
- 文件传输内容。
- 个人信息。

### 7.2 默认数据处理策略

MVP 默认：

- 不主动提取和展示完整载荷。
- 不在普通日志中记录原始报文。
- 不在错误消息中回显完整敏感字段。
- 不将 PCAP 数据发送到外部服务。
- 不默认持久化分析数据。
- 临时文件按 Task 生命周期管理。

### 7.3 载荷访问

完整载荷访问不属于默认系统排错输出。

若后续提供载荷查看能力，必须独立设计：

- 授权策略。
- 字段脱敏。
- 数据长度限制。
- 审计记录。
- 导出控制。

不得将 `packet_get_detail` 默认扩展为无约束载荷导出工具。

### 7.4 报告脱敏

TroubleshootingReport 应支持敏感信息脱敏策略。

至少考虑：

- IP 地址脱敏。
- 用户标识脱敏。
- HTTP Header 脱敏。
- URL 查询参数脱敏。
- Cookie 和 Token 脱敏。

脱敏前后应保留必要的关联能力，例如稳定的脱敏标识。

报告应记录采用的脱敏策略。

---

## 8. Task 与 Artifact 隔离

### 8.1 Task 隔离

每个 Task 使用独立工作目录。

```text
workspace/
└── tasks/
    ├── task-a/
    │   ├── artifacts/
    │   ├── indexes/
    │   ├── reports/
    │   └── temp/
    └── task-b/
        ├── artifacts/
        ├── indexes/
        ├── reports/
        └── temp/
```

Task A 不得访问 Task B 的内部 Artifact。

### 8.2 Artifact 引用校验

每次 Artifact 读取必须验证：

- Artifact 是否存在。
- 是否属于当前 Task。
- 是否仍处于有效生命周期。
- 类型是否符合调用要求。
- 内容完整性是否通过。
- 是否具备必要的访问权限。

不能只凭客户端提供的 Artifact ID 直接读取文件。

### 8.3 临时目录安全

临时目录必须：

- 使用不可预测的 Task 目录名。
- 设置最小权限。
- 避免共享可写目录。
- 防止符号链接替换。
- 在任务结束后安全清理。

### 8.4 内容完整性

沿用 PCAP-SD-011：

- SHA-256 完整性校验。
- Artifact 默认不可变。
- Evidence 引用明确。
- 重新计算生成新 Artifact。

---

## 9. TShark 输出安全

### 9.1 输出验证

TShark 输出虽然来自本地子进程，但仍需视为不可信数据。

验证内容：

- JSON 结构。
- EK 记录格式。
- 字段类型。
- 时间戳范围。
- 报文长度。
- 字符串长度。
- 数值范围。
- 必要字段一致性。

### 9.2 记录级隔离

单条异常记录不得导致整个 PCAP 解析任务直接崩溃。

处理方式：

1. 识别记录解析错误。
2. 记录错误位置。
3. 标记当前记录无效或部分有效。
4. 在安全边界内继续处理后续记录。
5. 记录数据质量和错误统计。

如果输出流结构已经无法可靠恢复，则应终止当前解析阶段。

### 9.3 输出尺寸限制

必须限制：

- 单条 JSON 记录长度。
- 单个字段长度。
- 单条 stderr 消息长度。
- 单次 MCP 响应大小。
- 报告文本长度。

---

## 10. 错误隔离与故障恢复

### 10.1 错误分类

| 类型 | 示例 | 处理策略 |
|---|---|---|
| Input Error | 参数无效 | 拒绝请求 |
| File Error | 文件不可读 | 终止相关任务 |
| Parser Error | 单条记录错误 | 记录并隔离 |
| Process Error | TShark 异常退出 | 终止解析阶段 |
| Resource Error | 内存或磁盘耗尽 | 降级或终止 |
| Stage Error | 某分析阶段失败 | 按依赖策略处理 |
| Artifact Error | Artifact 不完整 | 标记质量并限制使用 |
| Diagnostic Error | 假设评估失败 | 保留已有证据并返回不确定 |

### 10.2 阶段故障隔离

沿用 PCAP-SD-008 的 FailurePolicy：

- FAIL_TASK。
- SKIP_DEPENDENTS。
- CONTINUE_WITH_PARTIAL_INPUT。
- RETRY。

重试必须创建新的 Attempt。

对于不可重试的安全错误，不得自动重试。

### 10.3 任务恢复

MVP 不提供进程崩溃后的完整 Task 持久化恢复。

服务重启后：

- 内存中的 Task 状态不可保证恢复。
- 临时 Artifact 不能被视为有效任务结果。
- 未完成任务不得自动标记为成功。
- 残留工作目录应通过受控清理流程处理。

### 10.4 崩溃恢复

需要处理：

- MCP Server 异常退出。
- TShark 子进程残留。
- 临时文件残留。
- 管道未关闭。
- 任务资源未释放。

服务启动时可检查本服务拥有的工作目录和进程管理状态，清理前必须确认资源归属，不能误删其他进程数据。

---

## 11. 任务取消与超时可靠性

### 11.1 取消传播

取消信号必须传播至：

1. Stage Scheduler。
2. Stage Executor。
3. Packet Stream。
4. TShark Process Manager。
5. Rule Executor。
6. Artifact Manager。

### 11.2 取消完成条件

只有满足以下条件后，Task 才能进入 CANCELLED：

- 所有运行阶段已经停止。
- 子进程已终止并回收。
- Channel 已关闭。
- 不再产生新的 Artifact。
- 资源已释放或明确登记无法释放的资源。

### 11.3 超时处理

区分：

- Task Timeout。
- Stage Timeout。
- Process Timeout。
- Operation Timeout。

Deadline 必须从 Task 层向下传递。

### 11.4 终态约束

沿用 PCAP-SD-009：

- COMPLETED。
- COMPLETED_WITH_WARNINGS。
- PARTIAL。
- FAILED。
- CANCELLED。
- TIMED_OUT。

终态不可逆。

任务状态不能替代分析诊断状态。

---

## 12. 运行可靠性

### 12.1 可靠性目标

MVP 重点保障：

- 单任务故障不影响其他任务。
- TShark 异常退出不导致服务整体退出。
- 输入错误不会破坏服务状态。
- 资源释放路径可靠。
- 结果质量能够准确表达。
- MCP 通信与分析阶段故障隔离。

### 12.2 故障域

| 故障域 | 影响范围 |
|---|---|
| MCP Request | 单次请求 |
| AnalysisTask | 单个任务 |
| Stage | 当前阶段及依赖阶段 |
| TShark Process | 当前解析任务 |
| Temporary Artifact | 依赖该 Artifact 的阶段 |
| Service Process | 整个服务实例 |

### 12.3 服务可用性

MVP 不承诺多实例高可用。

重点实现单实例内的任务隔离和故障恢复。

### 12.4 资源泄漏防护

必须覆盖：

- 子进程泄漏。
- 文件句柄泄漏。
- 临时文件泄漏。
- Channel 任务泄漏。
- Task Slot 泄漏。
- Semaphore Permit 泄漏。
- Artifact 引用计数泄漏。

资源获取和释放优先采用 RAII、Drop 和明确的异步清理流程。

不能依赖 Drop 完成需要异步等待的子进程回收。

---

## 13. 日志与审计安全

### 13.1 日志原则

日志不得默认记录：

- 完整 PCAP 载荷。
- 完整 HTTP Authorization Header。
- Cookie。
- 密码。
- Token。
- 不必要的个人信息。

### 13.2 安全事件

至少记录：

- 非法路径访问。
- 参数验证失败。
- 非授权文件访问。
- TShark 启动失败。
- 进程异常退出。
- 资源预算超限。
- Artifact 校验失败。
- Task 取消和超时。
- 临时文件清理失败。

### 13.3 日志关联

日志应包含：

- task_id。
- stage_id。
- process_id（适用时）。
- event_type。
- timestamp。
- error_code。

不得使用高基数敏感数据作为日志标签。

### 13.4 审计边界

MVP 提供结构化运行日志和安全事件记录。

不建设独立企业审计平台，不实现跨用户集中审计服务。

---

## 14. 依赖与供应链安全

### 14.1 Rust 依赖

应定期执行：

- 依赖漏洞检查。
- 依赖版本审查。
- License 检查。
- Cargo.lock 管理。
- 构建可重复性检查。

### 14.2 TShark 依赖

必须记录：

- TShark 版本。
- Wireshark 版本信息。
- 支持的解析能力。
- 运行平台。
- 关键解析能力探测结果。

### 14.3 版本兼容

不应假设不同 TShark 版本的字段输出完全一致。

Capability Detector 应验证必要字段和输出模式。

对于缺失字段，区分：

- 引擎不支持。
- 当前报文没有该字段。
- 输出字段为空。
- 解析失败。

### 14.4 软件更新

更新 TShark 或 Rust 依赖后必须运行：

- 单元测试。
- PCAP 样本回归测试。
- 解析兼容测试。
- 安全相关测试。
- 性能基准测试。

---

## 15. 安全配置

### 15.1 配置项

```toml
[security]
allow_external_paths = false
allow_symlinks = false
max_capture_file_size = 4294967296
max_filter_length = 4096
max_output_record_size = 1048576
max_stderr_buffer_size = 65536
redact_sensitive_fields = true
allow_payload_export = false

[security.filesystem]
workspace_isolated = true
restrict_input_directories = true
restrict_output_directories = true

[security.process]
use_explicit_tshark_path = true
inherit_environment = false
disable_unnecessary_plugins = true
process_timeout_seconds = 600

[reliability]
cleanup_temp_files = true
terminate_orphan_processes = true
preserve_partial_results = true
```

上述数值是初始建议，必须结合目标部署环境调整。

### 15.2 配置保护

安全配置不能由普通 MCP Tool 参数覆盖。

配置变更必须通过受控的服务配置机制完成。

---

## 16. Crate 归属

继续使用既有九个 Crate，不新增 Crate。

| Crate | 安全与可靠性职责 |
|---|---|
| pcap-mcp-server | 安全配置装配、启动检查 |
| pcap-mcp | MCP 输入校验和错误映射 |
| pcap-application | Task 安全边界和故障隔离 |
| pcap-domain | 领域约束和数据质量语义 |
| pcap-ports | 文件、进程和资源安全抽象 |
| pcap-adapter-tshark | 子进程安全执行与输出验证 |
| pcap-adapter-filesystem | 路径校验、文件隔离、临时目录管理 |
| pcap-infrastructure | 安全配置、日志、资源清理 |
| pcap-contracts | 安全错误和质量状态 DTO |

Domain 不依赖操作系统安全 API。

---

## 17. 测试设计

### 17.1 Input Security Tests

| 编号 | 测试内容 |
|---|---|
| SRE-IS-001 | 非法参数类型 |
| SRE-IS-002 | 超长字符串 |
| SRE-IS-003 | 非法时间范围 |
| SRE-IS-004 | 非法分页参数 |
| SRE-IS-005 | Display Filter 非法语法 |
| SRE-IS-006 | 任意 TShark 参数注入防护 |

### 17.2 Filesystem Security Tests

| 编号 | 测试内容 |
|---|---|
| SRE-FS-001 | 路径穿越 |
| SRE-FS-002 | 绝对路径越权 |
| SRE-FS-003 | 符号链接逃逸 |
| SRE-FS-004 | 非普通文件访问 |
| SRE-FS-005 | 文件替换竞态 |
| SRE-FS-006 | 跨 Task Artifact 访问 |

### 17.3 Process Security Tests

| 编号 | 测试内容 |
|---|---|
| SRE-PS-001 | Shell 注入防护 |
| SRE-PS-002 | 环境变量隔离 |
| SRE-PS-003 | TShark 异常退出 |
| SRE-PS-004 | 子进程超时终止 |
| SRE-PS-005 | 子进程取消回收 |
| SRE-PS-006 | 输出尺寸限制 |
| SRE-PS-007 | 非授权插件加载限制 |

### 17.4 Data Security Tests

| 编号 | 测试内容 |
|---|---|
| SRE-DS-001 | Token 脱敏 |
| SRE-DS-002 | Cookie 脱敏 |
| SRE-DS-003 | Authorization Header 脱敏 |
| SRE-DS-004 | 日志载荷泄漏检查 |
| SRE-DS-005 | 报告敏感信息检查 |
| SRE-DS-006 | Artifact 完整性校验 |

### 17.5 Reliability Tests

| 编号 | 测试内容 |
|---|---|
| SRE-RT-001 | 单 Task 异常隔离 |
| SRE-RT-002 | Stage 故障恢复 |
| SRE-RT-003 | Task 取消资源释放 |
| SRE-RT-004 | Task 超时资源释放 |
| SRE-RT-005 | 临时文件清理 |
| SRE-RT-006 | 子进程残留清理 |
| SRE-RT-007 | 服务异常退出后的残留处理 |
| SRE-RT-008 | 多 Task 并发故障隔离 |

---

## 18. 验收标准

| 编号 | 验收要求 |
|---|---|
| SRE-AC-001 | MCP 参数经过严格验证 |
| SRE-AC-002 | 不允许任意 Shell 命令执行 |
| SRE-AC-003 | 文件访问限制在授权范围内 |
| SRE-AC-004 | 不允许跨 Task 访问 Artifact |
| SRE-AC-005 | TShark 进程使用受控环境 |
| SRE-AC-006 | TShark 具有资源和时间限制 |
| SRE-AC-007 | 畸形记录能够隔离处理 |
| SRE-AC-008 | 敏感信息不进入普通日志 |
| SRE-AC-009 | 报告支持敏感信息脱敏 |
| SRE-AC-010 | Task 取消能够完成资源回收 |
| SRE-AC-011 | Task 失败不会破坏其他任务 |
| SRE-AC-012 | 临时文件清理具有安全边界 |
| SRE-AC-013 | 依赖和 TShark 版本可追溯 |
| SRE-AC-014 | 关键安全测试全部通过 |
| SRE-AC-015 | 关键可靠性测试全部通过 |

---

## 19. 技术决策

| 编号 | 决策 | 说明 |
|---|---|---|
| SD-166 | 最小权限原则 | 服务和子进程使用最小必要权限 |
| SD-167 | 不可信输入原则 | 所有外部数据必须验证 |
| SD-168 | 参数数组执行 | 禁止 Shell 拼接 |
| SD-169 | 文件访问白名单 | 限制 PCAP 输入范围 |
| SD-170 | Task 工作目录隔离 | 不同任务不共享可写目录 |
| SD-171 | TShark 进程隔离 | 外部解析进程受控执行 |
| SD-172 | 输出记录验证 | 不信任 TShark 输出结构 |
| SD-173 | 敏感信息默认保护 | 默认不输出完整载荷 |
| SD-174 | Artifact 完整性保护 | 使用内容校验和不可变引用 |
| SD-175 | 取消和超时强制传播 | 防止进程和任务泄漏 |
| SD-176 | 阶段故障隔离 | 避免局部故障扩大 |
| SD-177 | 终态不可逆 | 延续 Task 生命周期规范 |
| SD-178 | 结构化安全日志 | 支持安全事件追踪 |
| SD-179 | 依赖版本可追溯 | 降低供应链风险 |
| SD-180 | 单机可靠性优先 | MVP 不建设分布式高可用平台 |

---

## 20. 本规范明确不包含

1. 企业级 IAM 平台。
2. 多租户身份联邦。
3. 集中式安全运营中心。
4. 分布式审计平台。
5. 独立密钥管理平台。
6. 自动漏洞扫描平台。
7. Kubernetes 安全策略平台。
8. 跨节点故障自动恢复。
9. 自动修复网络故障。

---

## 21. 下一篇规范

**PCAP-SD-014《Integration Testing & Acceptance Engineering 详细技术设计》**

这是本系列最后一份详细技术设计规范。

重点定义：

- 测试架构。
- 测试分层。
- PCAP 测试样本体系。
- TShark 集成测试。
- Flow、Session、ProtocolExchange 测试。
- 异常检测和故障诊断测试。
- MCP Tool 契约测试。
- Agent 排错工作流测试。
- 性能与安全回归测试。
- 系统验收标准。

完成 PCAP-SD-014 后，PCAP Software Design 详细技术设计系列正式收敛，不再新增设计规范，进入 Rust Workspace 工程实施阶段。