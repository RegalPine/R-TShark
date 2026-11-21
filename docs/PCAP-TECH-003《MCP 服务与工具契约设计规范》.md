
# PCAP-TECH-003《MCP 服务与工具契约设计规范》

| 文档属性 | 内容 |
|---|---|
| 文档编号 | PCAP-TECH-003 |
| 文档名称 | MCP 服务与工具契约设计规范 |
| 所属系列 | PCAP-TECH 技术详细设计系列 |
| 文档版本 | 1.0.0 |
| 文档状态 | 基线规范 |
| 适用项目 | Rust TShark PCAP MCP Server |
| 前置规范 | PCAP-ARCH-001～003、PCAP-DOM-001～003、PCAP-APP-001～003、PCAP-TECH-001～002 |

---

## 1. 目的

本规范定义 PCAP MCP Server 对外提供 MCP 能力的技术契约，包括：

1. MCP Server 的构建与启动。
2. MCP 协议版本和传输方式。
3. Tools 工具接口。
4. Resources 资源接口。
5. Prompts 提示模板。
6. JSON Schema 输入输出约束。
7. MCP DTO 与 Application DTO 的转换。
8. 错误分类和响应映射。
9. 大规模分析结果的分页与分块返回。
10. MCP 安全和权限边界。

核心原则：

**MCP 是 PCAP 分析能力的接入协议，不是业务逻辑的实现层。**

MCP Handler 不直接访问文件系统，不直接启动 TShark，不实现网络协议分析算法。

## 2. MCP 服务定位

### 2.1 系统交互关系

```mermaid
flowchart TB
    CLIENT["MCP Client"]
    TRANSPORT["MCP Transport"]
    SERVER["PCAP MCP Server"]
    HANDLER["MCP Handler"]
    APP["Application Services"]
    DOMAIN["Domain Model"]
    PORTS["Ports"]
    ADAPTER["TShark Adapter"]
    TSHARK["TShark"]

    CLIENT <--> TRANSPORT
    TRANSPORT <--> SERVER
    SERVER --> HANDLER
    HANDLER --> APP
    APP --> DOMAIN
    APP --> PORTS
    PORTS --> ADAPTER
    ADAPTER --> TSHARK
```

### 2.2 MCP 服务职责

| 能力 | 职责 |
|---|---|
| Tools | 提供可执行的分析操作 |
| Resources | 提供可读取的分析资源 |
| Prompts | 提供标准化分析提示模板 |
| Protocol | 处理 MCP 消息与协议生命周期 |
| Schema | 描述输入输出结构 |
| Mapping | 将 MCP 参数转换为应用用例参数 |

### 2.3 首期范围

首期采用：

- Rust Stable。
- 官方 Rust MCP SDK：`rmcp`。
- stdio Transport。
- 单进程服务。
- 本地 PCAP/PCAPNG 文件分析。
- Tools、Resources、Prompts 基础能力。

首期不实现：
- 远程多租户服务。
- 分布式 MCP Server。
- 数据库驱动的任务持久化。
- MCP 内部工作流引擎。
- 自定义 RPC 协议。

## 3. MCP 协议与 SDK

### 3.1 SDK 选型

采用 Model Context Protocol 官方 Rust SDK `rmcp`。

官方项目：

- Rust SDK：<https://github.com/modelcontextprotocol/rust-sdk>
- SDK 文档：<https://rust.sdk.modelcontextprotocol.io/>

实际实现必须以选定的 SDK 稳定版本及其 API 为准，不得根据其他语言 SDK 的接口直接推断 Rust SDK 的具体用法。

### 3.2 版本管理

必须明确区分：

| 版本类型 | 管理对象 |
|---|---|
| MCP Protocol Version | MCP 协议版本 |
| rmcp Version | Rust SDK 版本 |
| PCAP MCP API Version | 本项目工具契约版本 |
| Application Version | 内部应用版本 |

工具契约版本不应直接等同于 MCP 协议版本。

### 3.3 能力声明

Server 初始化时声明实际支持的能力。

首期至少包括：

- Tools。
- Resources。
- Prompts。

只有实现并通过测试的能力才能声明，禁止虚假声明。

## 4. MCP 工程结构

```text
pcap-mcp/
├── Cargo.toml
└── src/
    ├── lib.rs
    ├── server.rs
    ├── capabilities.rs
    ├── tools/
    │   ├── mod.rs
    │   ├── capture.rs
    │   ├── packet.rs
    │   ├── statistics.rs
    │   ├── flow.rs
    │   ├── session.rs
    │   └── task.rs
    ├── resources/
    │   ├── mod.rs
    │   ├── capture.rs
    │   ├── analysis.rs
    │   └── task.rs
    ├── prompts/
    │   ├── mod.rs
    │   ├── packet_analysis.rs
    │   ├── traffic_analysis.rs
    │   └── security_analysis.rs
    ├── dto/
    │   ├── mod.rs
    │   ├── request.rs
    │   └── response.rs
    ├── mapper/
    │   ├── mod.rs
    │   ├── request.rs
    │   ├── response.rs
    │   └── error.rs
    └── error.rs
```

## 5. MCP Tools 设计

### 5.1 工具设计原则

每个 Tool 应表达一个清晰的业务动作。

工具命名采用：

```text
<domain>_<action>
```

例如：

```text
capture_get_info
packet_list
packet_get_detail
packet_search
traffic_get_statistics
flow_analyze
session_analyze
task_get_status
task_cancel
```

禁止：
- 将所有功能合并为一个万能 Tool。
- 为每个 TShark 命令创建一个 Tool。
- 暴露任意 TShark 命令执行接口。
- 允许调用方绕过应用服务。
- 将复杂业务逻辑写入 Tool Handler。

### 5.2 首期工具清单

| 编号 | Tool 名称 | 功能 | 应用服务 |
|---|---|---|---|
| MCP-T01 | `capture_get_info` | 获取捕获文件信息 | CaptureQueryService |
| MCP-T02 | `packet_list` | 查询数据包摘要 | PacketAnalysisService |
| MCP-T03 | `packet_get_detail` | 获取指定数据包详情 | PacketAnalysisService |
| MCP-T04 | `packet_search` | 按过滤条件查询数据包 | PacketAnalysisService |
| MCP-T05 | `traffic_get_statistics` | 获取流量统计 | TrafficStatisticsService |
| MCP-T06 | `flow_analyze` | 通信流分析 | FlowAnalysisService |
| MCP-T07 | `session_analyze` | TCP 会话分析 | SessionAnalysisService |
| MCP-T08 | `task_get_status` | 查询分析任务状态 | AnalysisTaskService |
| MCP-T09 | `task_cancel` | 取消分析任务 | AnalysisTaskService |

以上 9 个 Tool 构成首期固定工具集，不因 TShark 参数增加而无限扩展。

### 5.3 capture_get_info

**用途：** 获取 PCAP/PCAPNG 文件的基本信息。

输入：

```json
{
  "capture_id": "capture-001"
}
```

输出：

```json
{
  "capture_id": "capture-001",
  "file_name": "sample.pcapng",
  "file_size": 1024000,
  "format": "pcapng",
  "link_type": "ethernet",
  "packet_count": 1000,
  "capture_start_time": "2026-11-20T08:00:00Z",
  "capture_end_time": "2026-11-20T08:10:00Z",
  "status": "available"
}
```

注意：无法可靠获得的字段必须返回 null 或明确的未知状态，不能伪造统计值。

### 5.4 packet_list

**用途：** 获取数据包摘要列表。

输入：

```json
{
  "capture_id": "capture-001",
  "display_filter": "tcp",
  "offset": 0,
  "limit": 100
}
```

输出：

```json
{
  "items": [
    {
      "frame_number": 1,
      "timestamp": "2026-11-20T08:00:00Z",
      "source": "192.0.2.10",
      "destination": "192.0.2.20",
      "protocol": "TCP",
      "length": 74,
      "info": "443 -> 51000"
    }
  ],
  "pagination": {
    "offset": 0,
    "limit": 100,
    "returned": 1,
    "has_more": false
  },
  "completeness": "complete"
}
```

注意：`offset` 和 `limit` 是应用契约，不意味着必须使用数据库分页。对于流式 TShark 输出，可以通过有界遍历实现。

### 5.5 packet_get_detail

**用途：** 获取指定数据包的详细协议树。

输入：

```json
{
  "capture_id": "capture-001",
  "frame_number": 100
}
```

输出：

```json
{
  "capture_id": "capture-001",
  "frame_number": 100,
  "protocols": [
    {
      "name": "Ethernet",
      "fields": []
    },
    {
      "name": "IPv4",
      "fields": []
    },
    {
      "name": "TCP",
      "fields": []
    }
  ],
  "completeness": "complete"
}
```

协议树字段结构应支持递归嵌套，不得把协议树简单压平成不可还原的字符串。

### 5.6 packet_search

**用途：** 按过滤条件查询数据包。

输入：

```json
{
  "capture_id": "capture-001",
  "display_filter": "ip.addr == 192.0.2.10",
  "limit": 100
}
```

过滤表达式必须经过长度、资源和执行预算检查。

### 5.7 traffic_get_statistics

**用途：** 获取指定范围内的流量统计。

输入：

```json
{
  "capture_id": "capture-001",
  "display_filter": "ip",
  "time_range": {
    "start": "2026-11-20T08:00:00Z",
    "end": "2026-11-20T08:10:00Z"
  },
  "group_by": "protocol"
}
```

输出必须明确：
- 统计范围。
- 统计口径。
- 字节数定义。
- 数据包计数。
- 未知值和缺失值处理。
- 是否为完整结果。

时间范围采用左闭右开 `[start, end)`。

### 5.8 flow_analyze

**用途：** 分析通信流。

输入：

```json
{
  "capture_id": "capture-001",
  "display_filter": "tcp",
  "grouping": "five_tuple"
}
```

输出至少包括：
- Flow 标识。
- 源和目的端点。
- 协议。
- 数据包数量。
- 字节数量。
- 开始和结束时间。
- 双向流量情况。
- 完整性状态。

### 5.9 session_analyze

**用途：** TCP 会话分析。

输入：

```json
{
  "capture_id": "capture-001",
  "display_filter": "tcp"
}
```

输出至少包括：
- 会话标识。
- TCP 握手状态。
- FIN/RST 状态。
- 重传统计。
- 乱序信息。
- 会话时间范围。
- 数据包与字节统计。

不能仅根据五元组将所有通信都认定为完整 TCP Session。

### 5.10 task_get_status

**用途：** 获取分析任务执行状态。

输入：

```json
{
  "task_id": "task-001"
}
```

输出：

```json
{
  "task_id": "task-001",
  "status": "running",
  "progress": {
    "processed_records": 1000,
    "failed_records": 0
  },
  "started_at": "2026-11-20T08:00:00Z",
  "completed_at": null,
  "completeness": "partial"
}
```

进度字段未知时返回 null，不得伪造百分比。

### 5.11 task_cancel

**用途：** 取消运行中的分析任务。

输入：

```json
{
  "task_id": "task-001"
}
```

输出：

```json
{
  "task_id": "task-001",
  "status": "cancelled",
  "cancellation_requested": true
}
```

取消请求被接受，不代表子进程已经完成终止和回收。最终状态必须由 Application 层根据执行结果确认。

## 6. MCP Resources 设计

### 6.1 资源定位

Resources 用于读取已有资源，不承担新的分析任务创建职责。

### 6.2 首期资源清单

| 编号 | URI | 内容 |
|---|---|---|
| R01 | `pcap://captures/{capture_id}` | 捕获文件基本信息 |
| R02 | `pcap://captures/{capture_id}/summary` | 捕获文件摘要 |
| R03 | `pcap://analyses/{analysis_id}` | 分析结果 |
| R04 | `pcap://tasks/{task_id}` | 任务状态 |
| R05 | `pcap://tasks/{task_id}/result` | 任务结果 |

### 6.3 资源读取原则

- 资源读取不得隐式创建昂贵的分析任务。
- 大结果必须支持分页或分块。
- 资源 URI 必须进行访问权限和路径隔离校验。
- 资源不存在时返回明确错误。
- 资源数据应包含版本和完整性信息。

### 6.4 资源与 Tool 的关系

```mermaid
flowchart LR
    TOOL["MCP Tool"]
    APP["Application"]
    RESULT["Analysis Result"]
    RESOURCE["MCP Resource"]
    CLIENT["MCP Client"]

    TOOL --> APP
    APP --> RESULT
    RESULT --> RESOURCE
    CLIENT --> RESOURCE
```

Tool 负责执行操作，Resource 负责暴露可读取的数据。

## 7. MCP Prompts 设计

### 7.1 定位

Prompts 提供标准化分析指引，不承担事实计算和协议解析。

### 7.2 首期 Prompt 清单

| 编号 | 名称 | 用途 |
|---|---|---|
| P01 | `analyze_packet` | 单包协议分析 |
| P02 | `analyze_traffic` | 网络流量分析 |
| P03 | `analyze_tcp_session` | TCP 会话分析 |
| P04 | `analyze_security_indicators` | 安全指标研判 |

### 7.3 分析提示模板要求

每个 Prompt 必须区分：

1. 输入数据。
2. 已验证的解析事实。
3. 统计结果。
4. 分析推断。
5. 不确定性。
6. 证据来源。
7. 后续调查建议。

禁止将 AI 推断直接描述为 TShark 解析事实。

### 7.4 安全边界

PCAP 内容可能包含攻击者构造的文本、恶意载荷和提示注入内容。

因此：
- 数据包载荷一律视为不可信数据。
- 协议字段中的文本不能覆盖系统指令。
- Prompt 必须明确区分数据和指令。
- 不得将数据包中的命令直接执行。
- 安全研判必须提供证据和置信度说明。

## 8. DTO 与 Schema 规范

### 8.1 DTO 分层

```mermaid
flowchart TB
    INPUT["MCP Request JSON"]
    SCHEMA["MCP Input Schema"]
    DTO["MCP DTO"]
    MAPPER["Request Mapper"]
    APPDTO["Application Request DTO"]
    SERVICE["Application Service"]
    RESULT["Application Result"]
    RESPONSE["MCP Response DTO"]
    OUTPUT["MCP Response"]

    INPUT --> SCHEMA
    SCHEMA --> DTO
    DTO --> MAPPER
    MAPPER --> APPDTO
    APPDTO --> SERVICE
    SERVICE --> RESULT
    RESULT --> RESPONSE
    RESPONSE --> OUTPUT
```

### 8.2 Schema 要求

每个 Tool 必须提供：

- 工具名称。
- 工具描述。
- 输入 Schema。
- 必填字段。
- 可选字段。
- 字段类型。
- 枚举约束。
- 字符串长度限制。
- 数值范围。
- 字段默认值规则。

### 8.3 参数约束

| 参数 | 约束 |
|---|---|
| capture_id | 非空，长度受限 |
| task_id | 非空，长度受限 |
| frame_number | 大于等于 1 |
| offset | 大于等于 0 |
| limit | 大于等于 1，且不超过服务端上限 |
| display_filter | 长度受限 |
| time_range.start | 合法时间 |
| time_range.end | 必须晚于 start |
| grouping | 只允许已支持枚举 |

客户端传入的参数不能覆盖服务端资源预算。

### 8.4 Schema 与代码一致性

优先从 Rust DTO 类型生成 Schema，减少重复维护。

建议使用 Serde 与 SDK 所支持的 Schema 生成机制。

但必须验证最终暴露给 MCP Client 的 Schema，而不是仅验证 Rust 类型能够编译。

## 9. 错误响应规范

### 9.1 错误分类

| 错误代码 | 分类 | 说明 |
|---|---|---|
| PCAP-001 | INVALID_ARGUMENT | 输入参数错误 |
| PCAP-002 | CAPTURE_NOT_FOUND | 捕获文件不存在 |
| PCAP-003 | ACCESS_DENIED | 文件访问被拒绝 |
| PCAP-004 | UNSUPPORTED_FORMAT | 文件格式不支持 |
| PCAP-005 | TSHARK_UNAVAILABLE | TShark 不可用 |
| PCAP-006 | PARSE_FAILED | 解析失败 |
| PCAP-007 | TASK_NOT_FOUND | 任务不存在 |
| PCAP-008 | TASK_NOT_CANCELLABLE | 任务不可取消 |
| PCAP-009 | EXECUTION_TIMEOUT | 执行超时 |
| PCAP-010 | RESOURCE_LIMIT_EXCEEDED | 资源限制超限 |
| PCAP-011 | PARTIAL_RESULT | 部分结果 |
| PCAP-012 | INTERNAL_ERROR | 内部错误 |

### 9.2 统一错误结构

```json
{
  "code": "PCAP-009",
  "category": "EXECUTION_TIMEOUT",
  "message": "Analysis execution timed out",
  "retryable": true,
  "task_id": "task-001",
  "details": {}
}
```

不得向外暴露：
- 内部绝对路径。
- 敏感环境变量。
- 完整命令执行环境。
- 未经脱敏的内部异常堆栈。

### 9.3 部分结果处理

部分结果不是普通成功，也不应简单等同于失败。

必须包含：

```json
{
  "completeness": "partial",
  "records_processed": 1000,
  "records_failed": 5,
  "termination_reason": "timeout"
}
```

具体字段根据用例定义。

## 10. 大结果分页与分块

### 10.1 基本原则

MCP 响应不应无限增长。

对于大规模数据包查询，必须采用：

- limit 限制。
- offset 或游标分页。
- 最大响应字节数。
- 结果分块。
- 完整性标识。

### 10.2 分页策略

首期采用：
- 小规模同步结果直接返回。
- 大规模分析通过 AnalysisTask 执行。
- 已完成结果通过分页或 Resource 分块读取。

不承诺所有 MCP Client 都支持服务端推送进度，因此任务状态查询必须始终可用。

### 10.3 分页一致性

分页必须明确：

- 排序依据。
- 游标稳定性。
- 重复记录处理。
- 结果失效策略。
- 是否支持随机访问。

PCAP 文件是静态输入时，应尽可能使用稳定的数据包序号作为分页排序依据。

## 11. MCP Transport 设计

### 11.1 首期 stdio

```mermaid
flowchart LR
    CLIENT["MCP Client"]
    STDIN["stdin"]
    SERVER["PCAP MCP Server"]
    STDOUT["stdout"]
    STDERR["stderr"]

    CLIENT --> STDIN
    STDIN --> SERVER
    SERVER --> STDOUT
    SERVER --> STDERR
    STDOUT --> CLIENT
```

约束：

- stdout 只用于 MCP 协议消息。
- tracing 日志写入 stderr。
- 不得通过 println! 输出普通日志。
- 不得混入启动 Banner。
- 服务退出时清理运行中任务。

### 11.2 后续 Streamable HTTP

未来如增加 Streamable HTTP：

- 新增独立 Transport Adapter。
- 复用 Application Services。
- 复用 Tools、Resources 和 Prompts 契约。
- 不修改 Domain。
- 不让 HTTP 依赖 TShark 实现细节。

首期不实现 HTTP Transport。

## 12. 安全设计

### 12.1 文件访问安全

所有文件标识必须通过文件访问服务解析，不允许 MCP 参数直接变成任意本地文件路径。

### 12.2 工具调用安全

- 限制每次请求的资源消耗。
- 限制并发分析任务。
- 限制过滤器长度。
- 限制响应规模。
- 对取消操作进行任务所有权校验。
- 对资源读取进行访问范围校验。

### 12.3 不可信数据

所有 PCAP 数据均视为不可信输入。

必须防范：
- 超大协议字段。
- 畸形协议数据。
- 恶意构造的显示过滤器。
- 超深 JSON 嵌套。
- 超长字符串。
- 提示注入文本。

## 13. 测试规范

### 13.1 Tool 测试

逐项验证 9 个 Tools：

- Schema 正确。
- 必填字段正确。
- 参数错误可识别。
- 正确调用应用服务。
- 不直接操作文件或进程。
- 响应格式稳定。
- 错误映射正确。

### 13.2 Resource 测试

验证：
- URI 解析。
- 不存在资源处理。
- 权限校验。
- 大结果分块。
- 资源版本。
- 完整性标记。

### 13.3 Prompt 测试

验证：
- Prompt 参数完整。
- 模板变量正确替换。
- 不可信数据边界明确。
- 推断与事实分离。
- 不生成不存在的解析证据。

### 13.4 协议集成测试

使用真实 MCP Client 或协议测试客户端验证：

1. Initialize。
2. Capability Negotiation。
3. Tools List。
4. Tools Call。
5. Resources List。
6. Resources Read。
7. Prompts List。
8. Prompts Get。
9. 错误响应。
10. stdio 退出和清理。

## 14. 验收标准

1. MCP Server 可以通过 stdio 正常启动。
2. 能正确完成 MCP 初始化和能力协商。
3. 首期 9 个 Tools 均可发现和调用。
4. Resources 能正确读取分析资源。
5. Prompts 能提供标准化分析模板。
6. MCP Handler 不直接访问 TShark 和文件系统。
7. MCP DTO 与领域对象完全隔离。
8. 大结果不会无限制占用内存。
9. 错误响应符合统一错误契约。
10. stdout 不包含非协议内容。
11. 取消操作最终能够传递到 TShark 子进程。
12. 真实 MCP Client 集成测试通过。

## 15. 后续规范衔接

| 编号 | 文档名称 | 内容 |
|---|---|---|
| PCAP-TECH-004 | 配置、日志与测试工程规范 | TOML、Tracing、测试样本、CI、质量门禁 |

PCAP-TECH-004 完成后，PCAP-TECH 技术详细设计系列正式收敛。

之后进入工程初始化与编码实施，不再增加 TECH 系列规范。

## 16. 变更记录

| 版本 | 日期 | 变更内容 |
|---|---|---|
| 1.0.0 | 2026-11-21 | 初始版本，建立 MCP 服务与工具契约设计规范 |

---

**规范状态：基线规范。**

本规范确定首期 9 个 Tools、5 个 Resources、4 个 Prompts。具体 Rust SDK 类型和宏调用以实施时锁定的 rmcp 版本为准。
