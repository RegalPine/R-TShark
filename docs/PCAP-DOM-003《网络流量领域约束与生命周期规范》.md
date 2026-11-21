# PCAP-DOM-003《网络流量领域约束与生命周期规范》

| 文档属性 | 内容 |
|---|---|
| 文档编号 | PCAP-DOM-003 |
| 文档名称 | 网络流量领域约束与生命周期规范 |
| 所属项目 | Rust PCAP MCP |
| 所属系列 | PCAP-DOM 领域模型规范 |
| 文档版本 | v1.0 |
| 文档状态 | 初始基线 |
| 规范性质 | 领域约束与生命周期规范 |
| 上游规范 | PCAP-DOM-001、PCAP-DOM-002 |
| 下游规范 | PCAP-APP 应用服务设计、PCAP-IMPL 技术实现 |

---

## 1. 文档目的

### 1.1 编写目的

本文档定义网络流量分析领域对象的业务不变量、状态迁移、生命周期、时间语义和数据一致性要求。

主要解决：

1. 捕获资源、捕获记录和数据包在处理过程中的状态变化。
2. 协议解析成功、部分成功和失败的语义。
3. 分析任务的生命周期及状态迁移。
4. 分析结果的完整性和有效性。
5. Flow 与 Session 的创建、更新、结束和关联规则。
6. 时间戳、数据长度、统计指标之间的一致性。
7. 分析取消、超时和异常终止时的领域数据处理。
8. 分析证据与分析结论之间的追溯关系。

### 1.2 规范原则

| 原则 | 规范要求 |
|---|---|
| 状态显式化 | 对象状态不得通过隐含字段推断 |
| 转换合法性 | 状态迁移必须经过明确的合法性检查 |
| 事实不可篡改 | 原始捕获事实不得被分析结果覆盖 |
| 部分结果可表达 | 部分解析、部分分析必须有明确状态 |
| 时间语义一致 | 时间字段必须保持统一语义 |
| 统计可复算 | 统计结果必须明确来源和口径 |
| 证据可追溯 | 推断和规则结果必须能够追溯输入依据 |
| 失败可恢复 | 技术失败不得导致领域状态无法解释 |

---

## 2. 领域状态分类

### 2.1 状态适用范围

不同领域对象使用不同状态体系，禁止建立一个通用状态字段表达所有对象的生命周期。

| 对象 | 状态类型 |
|---|---|
| CaptureResource | 资源状态 |
| CaptureRecord | 记录有效性状态 |
| Packet | 解析状态 |
| AnalysisTask | 任务状态 |
| AnalysisResult | 结果完整性状态 |
| Flow | 流状态 |
| Session | 会话状态 |
| AnalysisEvidence | 证据类型与有效性状态 |

### 2.2 状态与属性的区别

状态表示对象在生命周期中的阶段。

属性表示对象当前具有的事实或特征。

例如：

```text
AnalysisTask
    status = Running
    submitted_at = ...
    started_at = ...
```

不能将 `started_at != null` 直接作为 Running 状态的唯一判断条件。

状态字段必须是明确的领域状态。

---

## 3. 捕获资源生命周期

### 3.1 CaptureResource 状态

建议状态：

| 状态 | 英文 | 说明 |
|---|---|---|
| Registered | 已登记 | 资源已进入系统 |
| Validating | 验证中 | 正在检查文件格式及完整性 |
| Available | 可用 | 满足分析输入要求 |
| Invalid | 无效 | 文件格式或必要元信息不符合要求 |
| Unavailable | 不可访问 | 资源暂时无法读取 |
| Archived | 已归档 | 不再作为常规分析输入 |

### 3.2 状态迁移

```mermaid
stateDiagram-v2
    [*] --> Registered
    Registered --> Validating
    Validating --> Available
    Validating --> Invalid
    Available --> Unavailable
    Unavailable --> Available
    Available --> Archived
    Invalid --> Registered: 重新登记
    Archived --> Registered: 重新启用
```

### 3.3 状态迁移规则

| 原状态 | 目标状态 | 条件 |
|---|---|---|
| Registered | Validating | 启动资源验证 |
| Validating | Available | 验证通过 |
| Validating | Invalid | 验证失败 |
| Available | Unavailable | 资源访问失败 |
| Unavailable | Available | 资源恢复并通过检查 |
| Available | Archived | 执行归档 |
| Invalid | Registered | 修正或重新登记资源 |
| Archived | Registered | 明确执行重新启用 |

### 3.4 不变量

1. CaptureResourceId 创建后不可变。
2. 资源格式一经确认，不得无依据修改。
3. 已登记资源必须具有可识别的来源信息。
4. 资源验证失败必须记录失败原因。
5. 资源不可访问不代表文件内容已经损坏。
6. 资源归档不代表删除原始文件。
7. 文件内容发生变化时，原有校验信息必须失效或重新计算。
8. 资源在分析过程中发生变化时，应能够检测输入完整性风险。

### 3.5 文件一致性

分析任务开始前，应记录输入资源的必要完整性信息：

- CaptureResourceId。
- 文件大小。
- 校验算法。
- 校验值（如已计算）。
- 文件格式。
- 分析开始时的资源版本或快照标识（如适用）。

分析期间发现资源内容发生变化，应根据一致性策略终止分析或将结果标记为输入不一致。

---

## 4. 捕获记录生命周期

### 4.1 CaptureRecord 状态

| 状态 | 英文 | 说明 |
|---|---|---|
| Discovered | 已发现 | 从捕获文件识别出记录 |
| Validated | 已验证 | 记录结构符合基本格式要求 |
| Truncated | 已截断 | 记录数据长度不足 |
| Invalid | 无效 | 记录结构无法接受 |
| ReadFailed | 读取失败 | 读取记录时发生错误 |

### 4.2 生命周期

```mermaid
stateDiagram-v2
    [*] --> Discovered
    Discovered --> Validated
    Discovered --> Truncated
    Discovered --> Invalid
    Discovered --> ReadFailed
    Validated --> [*]
    Truncated --> [*]
    Invalid --> [*]
    ReadFailed --> [*]
```

### 4.3 约束

1. 捕获记录序号在同一捕获资源范围内唯一。
2. 无效记录仍然属于捕获文件检查结果。
3. 记录截断不能直接推导出协议层解析失败。
4. 记录读取失败不能直接解释为数据包无效。
5. CaptureRecord 与 Packet 之间最多建立一个直接来源关联。
6. 无法形成有效 Packet 的记录必须保留可追溯信息。

---

## 5. 数据包解析生命周期

### 5.1 DissectionStatus

数据包解析状态定义为：

| 状态 | 英文 | 说明 |
|---|---|---|
| Pending | 待解析 | 尚未执行协议解析 |
| Parsing | 解析中 | 正在执行解析 |
| Parsed | 已解析 | 解析结果满足完整性要求 |
| PartiallyParsed | 部分解析 | 部分协议层或字段无法解析 |
| Failed | 解析失败 | 无法形成可接受的解析结果 |
| Unsupported | 不支持 | 当前解析能力无法处理该数据包 |

### 5.2 状态迁移

```mermaid
stateDiagram-v2
    [*] --> Pending
    Pending --> Parsing
    Parsing --> Parsed
    Parsing --> PartiallyParsed
    Parsing --> Failed
    Parsing --> Unsupported
    Parsed --> [*]
    PartiallyParsed --> [*]
    Failed --> [*]
    Unsupported --> [*]
```

### 5.3 解析状态判定

**Parsed**

满足：

- 数据包基本结构已识别。
- 必要协议解析结果已形成。
- 解析结果不存在影响当前分析目标的重大缺失。

**PartiallyParsed**

出现以下情况之一：

- 链路层已解析，但上层协议未识别。
- 某些协议层解析成功，其他层解析失败。
- 数据包截断导致部分字段缺失。
- 协议字段存在不完整或异常值。

**Failed**

无法形成可接受的数据包解析结果。

**Unsupported**

解析能力明确不支持当前数据包类型或协议。

### 5.4 不变量

1. PacketId 创建后不可变。
2. PacketNumber 在同一捕获资源中必须具有唯一顺序编号。
3. CapturedLength 不得大于 OriginalLength，除非对应格式语义明确允许其他解释。
4. 解析状态必须与捕获记录状态分离。
5. Failed 不意味着原始数据不存在。
6. Unsupported 不意味着数据包格式错误。
7. 部分解析结果必须保留已成功识别的协议层。
8. 未知协议不得自动分类为恶意协议。
9. 解析失败不得静默转换为成功但无协议层的结果。

---

## 6. 协议层及字段约束

### 6.1 ProtocolLayer 约束

1. 同一 Packet 内的 LayerIndex 必须唯一。
2. LayerIndex 应保持可确定的解析顺序。
3. 父层引用必须指向同一数据包内存在的协议层。
4. 不允许出现循环父子关系。
5. 不要求所有协议层都存在父层。
6. 解析顺序不应被简单等同于 OSI 层级顺序。
7. 协议层解析失败时，应保留必要的失败信息。

### 6.2 ProtocolField 约束

1. 字段必须能够关联所属协议层。
2. 同一字段可以出现多次。
3. 重复字段必须保留出现顺序或 occurrence。
4. 字段值必须保留类型语义。
5. 无法识别的字段值必须允许保留原始表示。
6. 字段缺失不等于字段值为空。
7. 不得将协议字段的原始值和显示值混为同一语义。

### 6.3 字段值完整性

建议将字段解析结果区分为：

- Present：字段存在且成功解析。
- Missing：字段不存在。
- Invalid：字段存在但值无效。
- Unavailable：当前解析结果无法提供该字段。

以上状态应与字段值本身分开表达。

---

## 7. 网络端点生命周期及约束

### 7.1 Endpoint 生命周期

NetworkEndpoint 是分析上下文内的对象。

它的生命周期与单个数据包不同。

```mermaid
flowchart TD
    A["观察到数据包"]
    B["提取端点信息"]
    C["规范化 EndpointKey"]
    D{"端点是否已存在"}
    E["创建 NetworkEndpoint"]
    F["更新观察统计"]
    G["关联通信关系"]

    A --> B --> C --> D
    D -->|否| E
    D -->|是| F
    E --> G
    F --> G
```

### 7.2 端点约束

1. EndpointKey 必须由端点类型和规范化标识构成。
2. 不同命名空间中的相同字符串不能直接判定为相同端点。
3. IPv4 与 IPv6 地址必须区分。
4. 传输协议和端口是传输端点识别的重要上下文。
5. 端点不能因为相同 IP 地址而被推断为相同物理设备。
6. 不同分析任务中的端点身份默认相互独立。
7. 地址缺失时不得生成伪造的完整端点标识。

### 7.3 端点观察时间

端点可以维护：

- FirstObservedTime。
- LastObservedTime。

约束：

```text
FirstObservedTime <= LastObservedTime
```

该时间区间仅描述当前捕获数据中的观察范围，不等于端点真实存在时间。

---

## 8. Flow 生命周期及约束

### 8.1 Flow 状态

| 状态 | 英文 | 说明 |
|---|---|---|
| Active | 活跃 | 正在接收属于该流的数据包 |
| Idle | 空闲 | 在指定观察时间内未发现新数据包 |
| Completed | 已完成 | 根据流识别规则达到结束条件 |
| Incomplete | 不完整 | 捕获范围或数据不足以确定完整流状态 |
| Expired | 已过期 | 达到聚合或保留策略定义的过期条件 |

### 8.2 Flow 生命周期

```mermaid
stateDiagram-v2
    [*] --> Active
    Active --> Idle
    Idle --> Active: 新数据包到达
    Active --> Completed: 满足结束条件
    Idle --> Completed: 达到结束条件
    Active --> Incomplete: 分析提前结束
    Idle --> Incomplete: 捕获范围结束
    Idle --> Expired: 达到过期策略
    Completed --> [*]
    Incomplete --> [*]
    Expired --> [*]
```

### 8.3 Flow 创建规则

1. 发现满足识别规则的数据包时创建 Flow。
2. FlowKey 必须基于明确的流识别规则。
3. Flow 识别规则必须可追溯。
4. 双向归并必须保留原始数据包方向。
5. 非 TCP/UDP 数据包不得强制构造 TCP/UDP 五元组。
6. 无法满足识别条件的数据包可以保留为未关联流对象的独立分析记录。

### 8.4 Flow 统计不变量

设流内数据包集合为 \(P\)。

\[
PacketCount = |P|
\]

\[
CapturedBytes = \sum_{p \in P} CapturedLength(p)
\]

\[
OriginalBytes = \sum_{p \in P} OriginalLength(p)
\]

如果方向信息完整：

\[
PacketCount = ForwardPackets + ReversePackets
\]

\[
CapturedBytes = ForwardBytes + ReverseBytes
\]

若存在无法确定方向的数据包，必须单独记录，不能为了满足等式而随意归入某个方向。

### 8.5 Flow 时间约束

```text
FirstObservedTime <= LastObservedTime
```

Flow Duration：

\[
Duration = LastObservedTime - FirstObservedTime
\]

该值是捕获数据中的观察持续时间，不应直接解释为真实网络连接持续时间。

---

## 9. Session 生命周期及约束

### 9.1 Session 状态

Session 的状态应体现协议特定语义。

通用状态建议：

| 状态 | 英文 | 说明 |
|---|---|---|
| Observed | 已观察 | 已发现会话相关数据 |
| Establishing | 建立中 | 会话建立过程可观察 |
| Established | 已建立 | 有证据表明会话已经建立 |
| Closing | 关闭中 | 已观察到关闭过程 |
| Closed | 已关闭 | 已观察到符合协议语义的关闭条件 |
| Reset | 重置 | 已观察到重置行为 |
| Incomplete | 不完整 | 无法确认完整会话生命周期 |
| Unknown | 未知 | 当前证据不足以判定 |

### 9.2 TCP Session 状态机

```mermaid
stateDiagram-v2
    [*] --> Observed
    Observed --> Establishing
    Establishing --> Established
    Establishing --> Incomplete
    Observed --> Incomplete
    Established --> Closing
    Established --> Reset
    Closing --> Closed
    Closing --> Incomplete
    Reset --> Closed
    Established --> Incomplete
    Closed --> [*]
    Incomplete --> [*]
```

### 9.3 Session 约束

1. SessionKey 必须依据协议特定关联规则生成。
2. Session 的建立必须有相应证据。
3. 无法观察到握手过程时，不能直接认定 Session 未建立。
4. 捕获文件结束时会话仍未结束，应标记为 Incomplete 或其他明确的未完成状态。
5. TCP Reset 与正常关闭必须区分。
6. Session 的 Initiator 和 Responder 只有在具备足够证据时才能确定。
7. Session 持续时间不能由数据包数量推导。
8. 不同协议的 Session 状态机不能强制共享 TCP 状态语义。

### 9.4 DNS 事务约束

DNS 事务的请求与响应关联必须依据协议上下文。

至少考虑：

- 事务 ID。
- 查询与响应方向。
- 源与目的端点。
- DNS 消息类型。
- 必要时的传输上下文。

当关联条件不充分时，应保留未匹配请求或响应，不得强制组成完整事务。

---

## 10. 分析任务生命周期

### 10.1 AnalysisTask 状态

| 状态 | 英文 | 说明 |
|---|---|---|
| Pending | 等待执行 | 任务已创建 |
| Running | 执行中 | 正在处理 |
| Completed | 已完成 | 任务成功完成 |
| PartiallyCompleted | 部分完成 | 部分处理成功 |
| Failed | 失败 | 任务未能完成有效工作 |
| Cancelled | 已取消 | 任务被主动取消 |
| TimedOut | 已超时 | 任务超过允许执行时间 |

### 10.2 状态机

```mermaid
stateDiagram-v2
    [*] --> Pending
    Pending --> Running
    Pending --> Cancelled
    Running --> Completed
    Running --> PartiallyCompleted
    Running --> Failed
    Running --> Cancelled
    Running --> TimedOut
    Completed --> [*]
    PartiallyCompleted --> [*]
    Failed --> [*]
    Cancelled --> [*]
    TimedOut --> [*]
```

### 10.3 合法迁移

| 原状态 | 目标状态 | 迁移条件 |
|---|---|---|
| Pending | Running | 执行条件满足 |
| Pending | Cancelled | 启动前取消 |
| Running | Completed | 全部目标范围处理成功 |
| Running | PartiallyCompleted | 部分范围成功，部分范围未完成 |
| Running | Failed | 任务无法产生有效结果 |
| Running | Cancelled | 主动取消 |
| Running | TimedOut | 达到任务时间限制 |

终态原则上不可逆。

如果需要重新执行，应创建新的 AnalysisTask，而不是将已完成任务重新设置为 Pending。

### 10.4 任务完成判定

**Completed**

必须满足：

- 目标分析范围处理完成。
- 结果满足对应任务类型的最低完整性要求。
- 必要的统计和证据关联已完成。
- 不存在影响结果有效性的未处理错误。

**PartiallyCompleted**

适用于：

- 部分数据包解析成功。
- 部分分析阶段完成。
- 任务被提前终止但已形成有效结果。
- 某些协议或字段不支持，但其他分析仍然有效。

**Failed**

适用于：

- 输入资源无法读取。
- 必要解析过程失败。
- 任务未产生满足最低要求的有效结果。
- 领域前置条件无法满足。

### 10.5 任务状态与技术执行状态

AnalysisTask 是领域对象。

TShark 子进程和 Tokio Task 是技术执行实体。

两者不能混为一谈。

例如：

```text
AnalysisTask:
    status = Cancelled

TShark Process:
    termination_status = Killed

Application Execution:
    cleanup_status = Completed
```

取消任务后，必须继续完成外部进程终止、管道关闭和资源清理。

---

## 11. 分析结果生命周期

### 11.1 AnalysisResult 状态

分析结果建议区分：

- Draft：结果生成中。
- Available：结果可供查询。
- Partial：结果仅覆盖部分目标范围。
- Invalidated：结果因输入或规则变化而失效。

### 11.2 状态迁移

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Available
    Draft --> Partial
    Draft --> Invalidated
    Available --> Invalidated
    Partial --> Invalidated
    Available --> [*]
    Partial --> [*]
    Invalidated --> [*]
```

### 11.3 结果不变量

1. AnalysisResult 必须关联一个 AnalysisTask。
2. 结果必须记录生成时间。
3. 结果必须明确分析范围。
4. 结果必须声明完整性。
5. 结果中的统计值必须有明确口径。
6. 结果引用的证据必须可以定位。
7. 结果不能覆盖原始捕获事实。
8. 结果失效时不得继续被标记为当前有效结果。
9. 同一分析任务可以产生多个不同类型的结果。

### 11.4 结果失效条件

可能导致结果失效的因素：

- 输入捕获文件发生变化。
- 输入文件校验值变化。
- 分析规则发生变化。
- 协议字段映射发生影响语义的变化。
- 统计计算逻辑发生不兼容变化。
- 结果关联的证据无法再被验证。

结果失效不意味着必须删除结果。

应保留必要的历史信息和失效原因。

---

## 12. 分析证据生命周期

### 12.1 证据有效性

证据应区分：

- Available：证据可以正常访问。
- Unavailable：证据暂时无法访问。
- Invalidated：证据来源或语义已经失效。

### 12.2 证据约束

1. 每个证据必须有明确的来源引用。
2. 证据类型必须与来源对象类型相容。
3. 证据生成时间必须明确。
4. 推断结论应关联支撑它的一个或多个证据。
5. 证据本身不等于结论。
6. 证据缺失不能被解释为反向事实。
7. 规则版本必须可追溯。
8. 无法访问原始数据时，应明确说明证据可追溯能力受限。

### 12.3 证据与结论关系

```mermaid
flowchart TD
    A["Packet"]
    B["Protocol Field"]
    C["Traffic Metric"]
    D["Rule Evaluation"]
    E["Analysis Evidence"]
    F["Inference Conclusion"]

    A --> E
    B --> E
    C --> E
    E --> D
    D --> F
```

该过程体现从原始事实到推断结论的证据链。

不能跳过证据来源，直接把 AI 生成的自然语言描述当作解析事实。

---

## 13. 时间一致性约束

### 13.1 时间字段分类

| 时间字段 | 语义 |
|---|---|
| CaptureTimestamp | 数据包捕获时间 |
| FirstObservedTime | 对象首次被观察时间 |
| LastObservedTime | 对象最后被观察时间 |
| SubmittedAt | 任务提交时间 |
| StartedAt | 任务开始时间 |
| CompletedAt | 任务完成时间 |
| GeneratedAt | 结果生成时间 |

### 13.2 基本不变量

对任务：

\[
SubmittedAt \le StartedAt
\]

当 StartedAt 存在时适用。

\[
StartedAt \le CompletedAt
\]

当 CompletedAt 存在时适用。

对聚合对象：

\[
FirstObservedTime \le LastObservedTime
\]

对时间区间：

\[
StartTime \le EndTime
\]

### 13.3 时间异常

捕获时间戳可能存在：

- 时间戳缺失。
- 精度不足。
- 时钟漂移。
- 时间回退。
- 不同接口时间基准不一致。

因此：

1. 不得仅凭数据包编号推断真实时间。
2. 不得在没有明确规则时自动修正捕获时间。
3. 时间戳异常应作为数据质量问题记录。
4. 统计窗口必须明确边界。
5. 时间排序必须说明使用的时间字段。

### 13.4 时间窗口

默认采用左闭右开区间：

\[
[start, end)
\]

相邻窗口：

\[
[t_0,t_1), [t_1,t_2)
\]

不得重复统计边界时间点上的数据包。

---

## 14. 数据长度与统计一致性

### 14.1 长度约束

对单个数据包：

\[
CapturedLength \ge 0
\]

\[
OriginalLength \ge 0
\]

在正常捕获语义下：

\[
CapturedLength \le OriginalLength
\]

如果输入格式或特殊数据记录不满足上述假设，应保留原始信息并标记异常，不能静默修正。

### 14.2 统计指标约束

平均包长：

\[
AveragePacketLength =
\frac{\sum CapturedLength}{PacketCount}
\]

前提：

\[
PacketCount > 0
\]

数据包速率：

\[
PacketRate =
\frac{PacketCount}{Duration}
\]

字节速率：

\[
ByteRate =
\frac{ByteCount}{Duration}
\]

当 Duration 为零或不存在时，速率应标记为不可计算，不得返回无意义的无限值或任意默认值。

### 14.3 统计口径

每个统计结果必须说明：

- 使用的长度字段。
- 参与统计的数据包范围。
- 是否排除解析失败的数据包。
- 是否包含截断数据包。
- 是否包含重复捕获记录。
- 统计时间窗口。
- 统计方向。

### 14.4 聚合一致性

如果统计范围完全相同，且不存在遗漏或重复：

\[
TotalPackets =
\sum_{i=1}^{n} PacketCount_i
\]

对于不同聚合维度，例如按协议、端点、方向统计，必须明确维度是否互斥。

如果聚合分类存在重叠，不能简单将子项相加后与总量比较。

---

## 15. 数据完整性与部分成功约束

### 15.1 部分成功场景

| 场景 | 领域处理 |
|---|---|
| 文件完整，部分协议无法解析 | PartiallyParsed |
| 部分数据包读取失败 | 任务可部分完成 |
| 某些协议不支持 | 保留 Unsupported 信息 |
| 统计阶段失败但数据包解析成功 | 允许形成部分结果 |
| 任务被主动取消 | Cancelled，可保留已完成阶段结果 |
| 超时后仍有有效分析数据 | TimedOut，可保留部分结果 |
| 原始文件发生变化 | 结果应标记输入一致性风险 |

### 15.2 部分结果规则

1. 部分结果必须声明实际覆盖范围。
2. 不得将未处理数据包视为零流量。
3. 未知统计值与零值必须区分。
4. 缺失字段与空字段必须区分。
5. 任务失败不应自动删除已产生的有效分析证据。
6. 结果完整性应与任务终态分别表达。

### 15.3 缺失值语义

以下情况不能混用：

| 情况 | 语义 |
|---|---|
| 0 | 已知值为零 |
| None / Null | 值不存在或未知 |
| Missing | 数据中没有该字段 |
| Unavailable | 当前处理能力无法提供 |
| Invalid | 数据存在但不符合约束 |
| Not Applicable | 该属性不适用于当前对象 |

---

## 16. 取消、超时和失败约束

### 16.1 取消

任务取消必须满足：

1. 领域任务状态进入 Cancelled。
2. 应用层停止后续分析步骤。
3. 外部 TShark 进程必须被明确终止。
4. 子进程 stdout/stderr 必须完成关闭和回收。
5. 临时资源必须根据清理策略处理。
6. 已产生的有效结果可以保留。
7. 结果必须明确其部分完整性。

### 16.2 超时

超时必须明确：

- 超时发生时间。
- 任务允许执行时长。
- 超时发生阶段。
- 是否产生部分结果。
- 外部进程是否成功终止。

TimedOut 不应简单等同于 Failed。

### 16.3 失败

失败信息应至少能够表达：

- 失败阶段。
- 领域失败类别。
- 是否可以重试。
- 是否产生部分结果。
- 是否需要重新验证输入资源。

底层操作系统错误、进程退出码和领域失败原因必须分层表达。

---

## 17. 并发与一致性约束

### 17.1 并发分析

同一捕获资源可以被多个分析任务读取，但必须保证：

1. 输入资源在任务执行期间保持一致。
2. 不同任务的结果相互隔离。
3. 任务状态更新不发生非法覆盖。
4. 分析结果具有独立身份。
5. 资源访问策略不得破坏原始捕获文件。

### 17.2 任务幂等性

对于相同输入、相同分析配置和相同规则版本，可以通过分析指纹识别等价分析请求。

建议分析指纹至少考虑：

```text
Capture Resource Identity
+ Input Content Checksum
+ Analysis Type
+ Analysis Scope
+ Filter
+ Analysis Configuration
+ Rule Version
+ Semantic Mapping Version
```

指纹相同不意味着必须复用结果。

是否复用由应用层缓存策略决定。

### 17.3 重试

重试必须区分：

- 任务整体重试。
- 分析阶段重试。
- 数据包解析重试。
- 外部进程执行重试。

不得在没有幂等性保证的情况下重复产生不可区分的领域结果。

---

## 18. 领域事件规范

### 18.1 领域事件定义

领域事件用于表达已经发生的领域事实。

事件不是普通日志，也不是技术进程通知。

### 18.2 首期领域事件

| 事件名称 | 触发时机 |
|---|---|
| CaptureResourceRegistered | 捕获资源登记成功 |
| CaptureResourceValidated | 捕获资源验证完成 |
| CaptureRecordDiscovered | 发现捕获记录 |
| PacketDissectionCompleted | 数据包解析完成 |
| PacketDissectionPartiallyCompleted | 数据包部分解析完成 |
| AnalysisTaskStarted | 分析任务开始 |
| AnalysisTaskCompleted | 分析任务完成 |
| AnalysisTaskPartiallyCompleted | 分析任务部分完成 |
| AnalysisTaskFailed | 分析任务失败 |
| AnalysisTaskCancelled | 分析任务取消 |
| AnalysisTaskTimedOut | 分析任务超时 |
| AnalysisResultGenerated | 分析结果生成 |
| AnalysisResultInvalidated | 分析结果失效 |

### 18.3 事件基本属性

```text
DomainEvent
├── event_id
├── event_type
├── aggregate_id
├── occurred_at
├── schema_version
└── payload
```

事件应描述业务事实。

例如：

`AnalysisTaskCompleted` 表示分析任务完成，而不是 TShark 进程退出码为 0。

### 18.4 首期实现边界

首期不要求引入消息队列或分布式事件总线。

领域事件可以先作为应用层内部事件或任务执行结果的一部分。

---

## 19. Rust 实现约束

### 19.1 状态枚举

```rust
pub enum AnalysisTaskStatus {
    Pending,
    Running,
    Completed,
    PartiallyCompleted,
    Failed,
    Cancelled,
    TimedOut,
}
```

### 19.2 状态迁移方法

```rust
impl AnalysisTask {
    pub fn start(&mut self) -> Result<(), DomainError> {
        if self.status != AnalysisTaskStatus::Pending {
            return Err(DomainError::InvalidStateTransition);
        }

        self.status = AnalysisTaskStatus::Running;
        Ok(())
    }
}
```

示例仅说明领域行为应由对象或领域服务控制，不代表最终错误类型和所有状态迁移实现。

### 19.3 不变量封装

领域对象不应允许外部代码任意修改受约束字段。

推荐：

- 私有字段。
- 受控构造函数。
- 明确的状态迁移方法。
- 值对象构造校验。
- 领域错误类型。
- 必要时使用不可变对象。

### 19.4 错误分类

建议领域错误至少区分：

| 错误类别 | 说明 |
|---|---|
| InvalidValue | 值对象校验失败 |
| InvalidStateTransition | 非法状态迁移 |
| InvariantViolation | 违反领域不变量 |
| IdentityConflict | 身份冲突 |
| MissingReference | 关联对象不存在 |
| InvalidRelationship | 关系不合法 |
| UnsupportedOperation | 当前领域能力不支持 |

操作系统错误、TShark 退出码和 MCP 协议错误不属于 DomainError。

---

## 20. 领域约束汇总

| 编号 | 约束 | 优先级 |
|---|---|---|
| INV-001 | CaptureResourceId 创建后不可变 | 必须 |
| INV-002 | CaptureRecord 在同一资源内唯一 | 必须 |
| INV-003 | PacketId 在所属捕获资源内唯一 | 必须 |
| INV-004 | CaptureRecord 最多关联一个 Packet | 必须 |
| INV-005 | CapturedLength 与 OriginalLength 分离 | 必须 |
| INV-006 | 解析状态与记录状态分离 | 必须 |
| INV-007 | ProtocolLayer 必须属于一个 Packet | 必须 |
| INV-008 | 协议层父子关系不得形成环 | 必须 |
| INV-009 | 字段值必须保留类型语义 | 必须 |
| INV-010 | EndpointKey 必须具有命名空间 | 必须 |
| INV-011 | FlowKey 必须对应明确识别规则 | 必须 |
| INV-012 | SessionKey 必须遵循协议特定规则 | 必须 |
| INV-013 | Flow 与 Session 不得混为一体 | 必须 |
| INV-014 | 时间区间不得反向 | 必须 |
| INV-015 | 统计结果必须声明计算口径 | 必须 |
| INV-016 | AnalysisTask 状态迁移必须合法 | 必须 |
| INV-017 | 任务终态不得直接回退 | 必须 |
| INV-018 | 部分结果必须声明完整性 | 必须 |
| INV-019 | 分析证据必须具有来源引用 | 必须 |
| INV-020 | 推断结论必须与解析事实分离 | 必须 |
| INV-021 | 任务取消必须执行资源清理 | 必须 |
| INV-022 | 分析输入必须保持一致性 | 必须 |
| INV-023 | 未知值不得自动转换为零值 | 必须 |
| INV-024 | 领域模型不得依赖外部解析引擎 | 必须 |

---

## 21. 领域模型验收标准

实现必须通过以下检查：

### 21.1 对象状态

- [ ] 捕获资源状态迁移合法。
- [ ] 捕获记录状态与解析状态分离。
- [ ] Packet 解析状态完整。
- [ ] Flow 状态迁移合法。
- [ ] Session 状态体现协议特定语义。
- [ ] AnalysisTask 状态迁移合法。
- [ ] AnalysisResult 完整性可表达。

### 21.2 数据一致性

- [ ] 数据包长度约束得到验证。
- [ ] 时间字段约束得到验证。
- [ ] 流量统计能够复算。
- [ ] 方向统计能够区分。
- [ ] 部分解析结果得到保留。
- [ ] 未知值与零值得到区分。

### 21.3 证据追溯

- [ ] 结果可以关联分析任务。
- [ ] 证据可以关联原始数据包。
- [ ] 证据可以关联协议字段。
- [ ] 规则版本可以追溯。
- [ ] 推断结论与解析事实分离。

### 21.4 技术边界

- [ ] Domain Crate 不依赖 TShark。
- [ ] Domain Crate 不依赖 MCP SDK。
- [ ] Domain Crate 不依赖 Tokio。
- [ ] 领域状态不直接由操作系统进程状态替代。
- [ ] 任务取消能够触发外部资源清理。

---

## 22. PCAP-DOM 系列正式收敛

PCAP-DOM 领域模型规范系列共 3 份，至此全部完成。

| 编号 | 文档名称 | 核心职责 | 状态 |
|---|---|---|---|
| PCAP-DOM-001 | 网络流量领域本体规范 | 定义领域概念、分类及语义边界 | 已完成 |
| PCAP-DOM-002 | 网络流量领域对象与关系规范 | 定义实体、值对象、属性和关系 | 已完成 |
| PCAP-DOM-003 | 网络流量领域约束与生命周期规范 | 定义不变量、状态机和一致性规则 | 已完成 |

本系列不再增加新的 DOM 子规范。

后续实现工作应直接引用这三份规范，不应重复定义相同的领域概念。

---

## 23. 下一阶段建议

领域模型已经确定，下一阶段建议进入 **PCAP-APP 应用架构与用例设计系列**。

建议固定为 3 份：

| 编号 | 文档名称 | 主要内容 |
|---|---|---|
| PCAP-APP-001 | 分析用例与应用服务规范 | 定义分析用例、应用服务和业务编排 |
| PCAP-APP-002 | 分析流程与任务执行规范 | 定义任务执行、阶段编排、并发、取消与超时 |
| PCAP-APP-003 | 应用接口与领域协作规范 | 定义 Repository、Port 协作及 MCP 接入边界 |

应用架构系列完成后，即可进入接口契约和具体工程实现，不再无限扩展架构规范。

---

## 24. 变更记录

| 版本 | 日期 | 变更说明 |
|---|---|---|
| v1.0 | 2026-11-21 | 初始版本，定义领域约束、生命周期及一致性规则 |