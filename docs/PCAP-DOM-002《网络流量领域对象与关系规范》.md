# PCAP-DOM-002《网络流量领域对象与关系规范》

| 文档属性 | 内容 |
|---|---|
| 文档编号 | PCAP-DOM-002 |
| 文档名称 | 网络流量领域对象与关系规范 |
| 所属项目 | Rust PCAP MCP |
| 所属系列 | PCAP-DOM 领域模型规范 |
| 文档版本 | v1.0 |
| 文档状态 | 初始基线 |
| 规范性质 | 领域对象与关系规范 |
| 上游规范 | PCAP-DOM-001 |
| 下游规范 | PCAP-DOM-003 |

---

## 1. 文档目的

### 1.1 编写目的

本文档定义网络流量分析领域的核心对象、对象身份、属性结构及对象关系，将 PCAP-DOM-001 中的领域本体转换为可实现的领域模型。

重点解决：

1. 哪些领域概念属于实体，哪些属于值对象。
2. 各领域对象具有哪些规范化属性。
3. 对象身份如何确定。
4. 对象之间具有什么关系。
5. 关系的 Domain、Range、基数和方向如何定义。
6. 如何将领域模型映射为 Rust 类型。
7. 如何避免领域对象与 TShark 输出结构耦合。

### 1.2 设计约束

- 领域模型不得依赖 TShark。
- 领域模型不得依赖 MCP 协议。
- 领域模型不得依赖文件系统路径。
- 领域模型不得依赖 Tokio 异步运行时。
- 领域模型不得直接使用 JSON Value 作为所有属性的统一类型。
- 领域对象必须具有明确的身份或值相等语义。
- 大规模数据包集合必须采用引用或迭代方式表达，避免将全部数据包装入单个内存对象。

---

## 2. 领域对象分类

### 2.1 对象类型

本系统采用以下领域对象分类：

| 对象类别 | 英文 | 身份特征 | 相等性规则 |
|---|---|---|---|
| 实体 | Entity | 具有稳定身份 | 根据身份判断 |
| 值对象 | Value Object | 不具有独立身份 | 根据全部有效属性判断 |
| 聚合根 | Aggregate Root | 管理聚合边界及一致性 | 根据聚合身份判断 |
| 领域事件 | Domain Event | 表示已经发生的领域事实 | 根据事件身份及发生上下文判断 |
| 领域服务 | Domain Service | 表达不适合归属单一对象的领域行为 | 不参与领域数据相等判断 |

### 2.2 核心实体

| 编号 | 实体 | 英文名称 | 建议聚合边界 |
|---|---|---|---|
| E-01 | 捕获资源 | CaptureResource | CaptureResource |
| E-02 | 捕获记录 | CaptureRecord | CaptureResource 内部记录 |
| E-03 | 数据包 | Packet | Packet 分析结果 |
| E-04 | 分析任务 | AnalysisTask | AnalysisTask |
| E-05 | 分析结果 | AnalysisResult | AnalysisTask 结果集合 |
| E-06 | 网络端点 | NetworkEndpoint | 分析上下文内的端点索引 |
| E-07 | 通信关系 | Communication | 分析上下文内的通信关系 |
| E-08 | 网络流 | Flow | 分析上下文内的流量聚合 |
| E-09 | 网络会话 | Session | 分析上下文内的会话聚合 |
| E-10 | 分析证据 | AnalysisEvidence | AnalysisResult 证据集合 |

说明：

聚合边界是领域一致性管理边界，不意味着必须把所有关联对象嵌入同一个 Rust 结构体。

### 2.3 核心值对象

| 编号 | 值对象 | 英文名称 |
|---|---|---|
| V-01 | 捕获资源标识 | CaptureResourceId |
| V-02 | 捕获记录序号 | RecordIndex |
| V-03 | 数据包标识 | PacketId |
| V-04 | 数据包序号 | PacketNumber |
| V-05 | 时间戳 | CaptureTimestamp |
| V-06 | 数据长度 | PacketLength |
| V-07 | 链路类型 | LinkType |
| V-08 | 协议标识 | ProtocolId |
| V-09 | 协议字段 | ProtocolField |
| V-10 | 协议字段值 | ProtocolFieldValue |
| V-11 | 网络地址 | NetworkAddress |
| V-12 | MAC 地址 | MacAddress |
| V-13 | 网络端口 | Port |
| V-14 | 传输协议类型 | TransportProtocol |
| V-15 | 端点标识 | EndpointKey |
| V-16 | 流标识 | FlowKey |
| V-17 | 会话标识 | SessionKey |
| V-18 | 时间区间 | TimeRange |
| V-19 | 流量指标 | TrafficMetric |
| V-20 | 过滤条件 | PacketFilter |
| V-21 | 解析状态 | DissectionStatus |
| V-22 | 证据引用 | EvidenceReference |
| V-23 | 捕获接口信息 | CaptureInterface |
| V-24 | 分析范围 | AnalysisScope |

---

## 3. 标识体系

### 3.1 标识设计原则

领域标识必须满足：

1. 在其所属分析上下文中具有唯一性。
2. 不依赖对象可变属性。
3. 不依赖 TShark 的内部索引。
4. 能够表达对象所属捕获资源或分析任务。
5. 能够在序列化和反序列化后保持一致。

### 3.2 标识分类

| 标识 | 唯一范围 | 生成或确定方式 |
|---|---|---|
| CaptureResourceId | 系统资源范围 | 系统生成 |
| AnalysisTaskId | 系统任务范围 | 系统生成 |
| PacketId | 捕获资源范围 | 捕获资源标识 + 记录序号 |
| RecordIndex | 捕获资源范围 | 捕获记录顺序 |
| AnalysisResultId | 分析任务范围 | 系统生成 |
| EndpointKey | 分析上下文范围 | 端点规范化属性 |
| FlowKey | 分析上下文范围 | 流识别规则 |
| SessionKey | 分析上下文范围 | 会话关联规则 |
| EvidenceId | 分析结果范围 | 系统生成 |

### 3.3 PacketId

PacketId 必须能够稳定引用捕获资源中的数据包。

建议逻辑结构：

```text
PacketId
├── CaptureResourceId
└── RecordIndex
```

示例：

```text
capture-001:packet-000001
```

PacketNumber 是面向用户的顺序编号；PacketId 是领域身份。二者不应混为一谈。

### 3.4 标识与哈希

内容哈希可以用于捕获文件完整性校验和去重，但不应直接作为所有领域对象的唯一身份。

原因：

- 不同捕获文件可能包含内容相同的数据包。
- 同一个数据包内容可能在不同时间、不同网络环境中重复出现。
- 内容相同不代表业务语义上的同一个事件。

---

## 4. 捕获资源对象

### 4.1 CaptureResource

**对象类型：** 实体、聚合根。

#### 属性定义

| 属性 | 类型语义 | 必填 | 可变性 |
|---|---|---:|---|
| id | CaptureResourceId | 是 | 不可变 |
| name | ResourceName | 是 | 可变 |
| format | CaptureFormat | 是 | 不可变 |
| size | ByteSize | 是 | 随资源变化需重新校验 |
| checksum | ContentChecksum | 否 | 随资源变化需重新校验 |
| format_version | FormatVersion | 否 | 不可变 |
| interfaces | CaptureInterface 集合 | 否 | 不可变 |
| record_count | RecordCount | 否 | 可补充 |
| capture_time_range | TimeRange | 否 | 可补充 |
| registered_at | Timestamp | 是 | 不可变 |

#### 行为定义

- 注册捕获资源。
- 验证资源元信息。
- 关联捕获接口。
- 记录文件格式。
- 记录文件校验结果。
- 查询资源可用性。

#### 不属于领域对象的属性

以下信息属于基础设施定位信息，不得作为领域身份：

- 绝对文件路径。
- 操作系统文件描述符。
- TShark 进程编号。
- 临时文件句柄。

资源访问位置应由适配器层管理。

---

## 5. 捕获记录对象

### 5.1 CaptureRecord

**对象类型：** 实体。

捕获记录是捕获资源中的一个记录单元。

#### 属性定义

| 属性 | 类型语义 | 必填 |
|---|---|---:|
| resource_id | CaptureResourceId | 是 |
| index | RecordIndex | 是 |
| captured_length | PacketLength | 是 |
| original_length | PacketLength | 是 |
| timestamp | CaptureTimestamp | 否 |
| interface | CaptureInterface Reference | 否 |
| link_type | LinkType | 否 |
| record_status | CaptureRecordStatus | 是 |
| packet_id | PacketId | 否 |

### 5.2 CaptureRecordStatus

建议状态：

- Valid：记录有效。
- Truncated：记录存在截断。
- Invalid：记录结构无效。
- Unreadable：记录无法读取。

记录状态不能与协议解析状态混用。

### 5.3 领域约束

1. RecordIndex 在同一 CaptureResource 内唯一。
2. captured_length 必须大于或等于零。
3. original_length 必须大于或等于 captured_length，适用格式及捕获语义允许时。
4. 无法解析为 Packet 的记录仍然可以存在。
5. PacketId 只有在形成有效 Packet 时才存在。

---

## 6. 数据包对象

### 6.1 Packet

**对象类型：** 实体。

Packet 表示一个可识别的网络数据包实例。

#### 属性定义

| 属性 | 类型语义 | 必填 |
|---|---|---:|
| id | PacketId | 是 |
| resource_id | CaptureResourceId | 是 |
| record_index | RecordIndex | 是 |
| number | PacketNumber | 是 |
| timestamp | CaptureTimestamp | 否 |
| captured_length | PacketLength | 是 |
| original_length | PacketLength | 是 |
| link_type | LinkType | 否 |
| dissection_status | DissectionStatus | 是 |
| protocol_layers | ProtocolLayer 集合 | 否 |
| raw_data_reference | RawDataReference | 否 |

### 6.2 ProtocolLayer

**对象类型：** 值对象。

ProtocolLayer 表示某个数据包中被解析识别出的协议层实例。

#### 属性定义

| 属性 | 类型语义 | 必填 |
|---|---|---:|
| protocol_id | ProtocolId | 是 |
| layer_index | LayerIndex | 是 |
| parent_layer_index | LayerIndex | 否 |
| fields | ProtocolField 集合 | 否 |
| payload_reference | PayloadReference | 否 |
| parsing_status | LayerParsingStatus | 是 |

### 6.3 ProtocolField

**对象类型：** 值对象。

| 属性 | 类型语义 | 必填 |
|---|---|---:|
| field_id | ProtocolFieldId | 是 |
| display_name | FieldDisplayName | 否 |
| value | ProtocolFieldValue | 是 |
| raw_value | RawFieldValue | 否 |
| field_type | ProtocolFieldType | 是 |
| occurrence | FieldOccurrence | 是 |

同一个协议字段可能在一个协议解析结果中出现多次，因此必须支持 occurrence。

### 6.4 ProtocolFieldValue

字段值需要支持：

- 字符串。
- 有符号整数。
- 无符号整数。
- 浮点数。
- 布尔值。
- 字节序列。
- 地址类型。
- 时间类型。
- 复合值。
- 未知类型的原始表示。

未知字段值应保留原始表示，不得在转换失败时静默丢弃。

---

## 7. 协议定义对象

### 7.1 ProtocolDefinition

**对象类型：** 值对象或受版本管理的共享定义对象。

ProtocolDefinition 表达协议本身的元信息，不表达某个数据包中的解析实例。

| 属性 | 类型语义 | 必填 |
|---|---|---:|
| id | ProtocolId | 是 |
| name | ProtocolName | 是 |
| display_name | ProtocolDisplayName | 否 |
| categories | ProtocolCategory 集合 | 是 |
| standard_reference | StandardReference | 否 |
| version | ProtocolVersion | 否 |

协议定义可以由注册表维护，但不需要在首期实现完整协议知识库。

### 7.2 ProtocolFieldDefinition

字段定义与字段解析值分离。

| 属性 | 说明 |
|---|---|
| id | 字段标识 |
| protocol_id | 所属协议 |
| name | 字段名称 |
| data_type | 字段类型 |
| description | 语义说明 |
| unit | 单位 |
| standard_reference | 标准依据 |

### 7.3 字段映射

建议建立解析引擎字段与领域字段之间的映射：

```text
TShark Field Name
        |
        v
Field Mapping
        |
        v
ProtocolFieldDefinition
        |
        v
ProtocolField
```

例如：

```text
TShark: tcp.srcport
Domain: transport.tcp.source_port
```

领域字段标识不应被 TShark 字段名称永久绑定。

---

## 8. 网络端点对象

### 8.1 NetworkEndpoint

**对象类型：** 分析上下文内的实体或可索引领域对象。

端点必须在明确的地址命名空间中进行识别。

#### 属性定义

| 属性 | 类型语义 | 必填 |
|---|---|---:|
| key | EndpointKey | 是 |
| endpoint_type | EndpointType | 是 |
| network_address | NetworkAddress | 否 |
| mac_address | MacAddress | 否 |
| transport_protocol | TransportProtocol | 否 |
| port | Port | 否 |
| application_identity | ApplicationIdentity | 否 |

### 8.2 EndpointKey

EndpointKey 根据端点类型采用不同的规范化组成方式。

| 端点类型 | 组成属性 |
|---|---|
| MAC Endpoint | MAC 地址 |
| IPv4 Endpoint | IPv4 地址 |
| IPv6 Endpoint | IPv6 地址 |
| Transport Endpoint | 地址 + 传输协议 + 端口 |
| Application Endpoint | 应用协议上下文 + 可识别服务标识 |

### 8.3 端点与设备

本系统不将 NetworkEndpoint 与 PhysicalDevice 合并。

设备身份识别属于外部资产管理或网络拓扑领域。

同一个端点在不同分析上下文中是否属于同一现实设备，不能仅凭地址判断。

---

## 9. 通信关系对象

### 9.1 Communication

**对象类型：** 分析上下文内的实体。

Communication 表达两个端点之间的通信关系。

#### 属性定义

| 属性 | 类型语义 | 必填 |
|---|---|---:|
| id | CommunicationId | 是 |
| source_endpoint | EndpointKey | 是 |
| destination_endpoint | EndpointKey | 是 |
| transport_protocol | TransportProtocol | 否 |
| first_observed_at | Timestamp | 否 |
| last_observed_at | Timestamp | 否 |
| packet_count | PacketCount | 是 |
| byte_count | ByteCount | 是 |

### 9.2 通信方向

Communication 的端点顺序必须有明确语义。

对于方向无关的通信聚合，可以定义 Canonical Endpoint Pair：

```text
min(Endpoint A, Endpoint B)
max(Endpoint A, Endpoint B)
```

但是方向性统计仍然必须分别保留。

不能为了去重而丢失源端点和目的端点信息。

---

## 10. Flow 对象

### 10.1 Flow

**对象类型：** 分析上下文内的实体。

Flow 表示依据特定流量识别规则聚合的数据包集合。

#### 属性定义

| 属性 | 类型语义 | 必填 |
|---|---|---:|
| id | FlowId | 是 |
| key | FlowKey | 是 |
| identification_rule | FlowIdentificationRule | 是 |
| source_endpoint | EndpointKey | 否 |
| destination_endpoint | EndpointKey | 否 |
| transport_protocol | TransportProtocol | 否 |
| first_observed_at | Timestamp | 否 |
| last_observed_at | Timestamp | 否 |
| packet_count | PacketCount | 是 |
| captured_bytes | ByteCount | 是 |
| original_bytes | ByteCount | 是 |
| direction | FlowDirection | 是 |

### 10.2 FlowKey

对于支持五元组识别的流量：

```text
FlowKey
├── Source Address
├── Destination Address
├── Source Port
├── Destination Port
└── Transport Protocol
```

但必须支持其他识别规则。

建议定义：

- FiveTupleFlowKey。
- NetworkLayerFlowKey。
- ProtocolSpecificFlowKey。
- CustomFlowKey。

### 10.3 双向流归并

双向流必须通过规范化端点对识别。

原始方向信息必须保留，以便计算：

- Forward Packet Count。
- Reverse Packet Count。
- Forward Bytes。
- Reverse Bytes。

不能只保留一个合并后的总量。

---

## 11. Session 对象

### 11.1 Session

**对象类型：** 分析上下文内的实体。

Session 表示依据协议语义识别出的逻辑通信过程。

#### 属性定义

| 属性 | 类型语义 | 必填 |
|---|---|---:|
| id | SessionId | 是 |
| key | SessionKey | 是 |
| protocol | ProtocolId | 是 |
| initiator | EndpointKey | 否 |
| responder | EndpointKey | 否 |
| started_at | Timestamp | 否 |
| ended_at | Timestamp | 否 |
| session_state | SessionState | 是 |
| packet_count | PacketCount | 是 |
| byte_count | ByteCount | 是 |

### 11.2 SessionKey

SessionKey 由协议特定规则确定。

例如：

- TCP 连接关联规则。
- DNS 事务关联规则。
- TLS 会话关联规则。

不同协议不能强制共用同一套会话标识算法。

### 11.3 Flow 与 Session 关联

一个 Session 可以关联一个或多个 Flow。

一个 Flow 可以参与一个或多个 Session 的关联分析，但必须由具体协议及关联规则决定。

该关系不是默认的一对一关系。

---

## 12. 分析任务对象

### 12.1 AnalysisTask

**对象类型：** 实体、聚合根。

#### 属性定义

| 属性 | 类型语义 | 必填 |
|---|---|---:|
| id | AnalysisTaskId | 是 |
| capture_resource_id | CaptureResourceId | 是 |
| task_type | AnalysisTaskType | 是 |
| scope | AnalysisScope | 是 |
| filter | PacketFilter | 否 |
| configuration | AnalysisConfiguration | 是 |
| status | AnalysisTaskStatus | 是 |
| submitted_at | Timestamp | 是 |
| started_at | Timestamp | 否 |
| completed_at | Timestamp | 否 |
| failure | AnalysisFailure | 否 |

### 12.2 AnalysisScope

AnalysisScope 定义分析对象的范围：

- 全部捕获记录。
- 指定数据包范围。
- 指定时间范围。
- 指定协议。
- 指定端点。
- 指定流。
- 指定会话。

多个范围条件组合时，必须明确组合语义。

### 12.3 PacketFilter

PacketFilter 是领域过滤条件的抽象。

它可以通过不同适配器转换为：

- TShark Display Filter。
- 领域内部过滤谓词。
- 其他协议解析引擎的过滤表达式。

Capture Filter 与 Display Filter 不应在同一个无类型字符串字段中混用。

### 12.4 AnalysisTaskStatus

任务状态建议：

- Pending。
- Running。
- Completed。
- PartiallyCompleted。
- Failed。
- Cancelled。
- TimedOut。

具体状态迁移规则由 PCAP-DOM-003 定义。

---

## 13. 分析结果对象

### 13.1 AnalysisResult

**对象类型：** 实体。

分析结果是分析任务产生的可追溯结果。

#### 属性定义

| 属性 | 类型语义 | 必填 |
|---|---|---:|
| id | AnalysisResultId | 是 |
| task_id | AnalysisTaskId | 是 |
| result_type | AnalysisResultType | 是 |
| generated_at | Timestamp | 是 |
| scope | AnalysisScope | 是 |
| summary | ResultSummary | 否 |
| statistics | TrafficMetric 集合 | 否 |
| evidence_references | EvidenceReference 集合 | 否 |
| completeness | ResultCompleteness | 是 |

### 13.2 ResultCompleteness

| 状态 | 语义 |
|---|---|
| Complete | 指定范围内分析完整 |
| Partial | 仅完成部分分析 |
| Unknown | 无法确定完整性 |

分析结果必须声明完整性，避免将部分解析结果误认为完整分析。

---

## 14. 分析证据对象

### 14.1 AnalysisEvidence

**对象类型：** 实体。

#### 属性定义

| 属性 | 类型语义 | 必填 |
|---|---|---:|
| id | EvidenceId | 是 |
| evidence_type | EvidenceType | 是 |
| source_reference | EvidenceSourceReference | 是 |
| description | EvidenceDescription | 否 |
| observed_at | Timestamp | 否 |
| generated_at | Timestamp | 是 |
| rule_reference | RuleReference | 否 |
| confidence | ConfidenceScore | 否 |

### 14.2 EvidenceSourceReference

证据来源可以是：

- CaptureResource。
- CaptureRecord。
- Packet。
- ProtocolLayer。
- ProtocolField。
- Flow。
- Session。
- TrafficMetric。

引用应采用类型明确的引用对象，避免只有一个无上下文的字符串 ID。

### 14.3 ConfidenceScore

置信度只适用于推断性分析结果。

解析事实不应被统一赋予一个模糊的置信度数值。

对于规则结果，可以表达规则匹配状态及其规则版本，而不是默认套用概率分值。

---

## 15. 核心关系定义

### 15.1 关系建模约定

本规范采用：

- Domain：关系起始对象类型。
- Range：关系目标对象类型。
- Cardinality：关系基数。
- Inverse：反向关系。
- Ownership：对象所有权语义。

### 15.2 关系清单

| ID | 关系名称 | Domain | Range | 基数 | 反向关系 |
|---|---|---|---|---|---|
| R-01 | contains_record | CaptureResource | CaptureRecord | 1:N | belongs_to_resource |
| R-02 | produces_packet | CaptureRecord | Packet | 1:0..1 | originates_from_record |
| R-03 | contains_layer | Packet | ProtocolLayer | 1:N | belongs_to_packet |
| R-04 | instantiates_protocol | ProtocolLayer | ProtocolDefinition | N:1 | has_instances |
| R-05 | contains_field | ProtocolLayer | ProtocolField | 1:N | belongs_to_layer |
| R-06 | identifies_endpoint | Packet | NetworkEndpoint | N:M | identified_by_packet |
| R-07 | participates_in | NetworkEndpoint | Communication | N:M | involves_endpoint |
| R-08 | belongs_to_flow | Packet | Flow | N:M | contains_packet |
| R-09 | participates_in_session | Packet | Session | N:M | contains_packet |
| R-10 | associates_flow | Flow | Session | N:M | associated_flows |
| R-11 | produces_result | AnalysisTask | AnalysisResult | 1:N | generated_by_task |
| R-12 | supports_result | AnalysisEvidence | AnalysisResult | N:1 | supported_by |
| R-13 | references_packet | AnalysisEvidence | Packet | N:M | referenced_by_evidence |
| R-14 | references_field | AnalysisEvidence | ProtocolField | N:M | referenced_by_evidence |

说明：

1. R-06 中，一个数据包可能识别多个端点。
2. R-08 和 R-09 允许数据包参与多个不同分析规则形成的聚合对象。
3. R-12 表示证据支持分析结果，不代表证据必然证明结论。
4. 关系的实际可选性还受分析范围和解析完整性影响。

### 15.3 关系图

```mermaid
flowchart TD
    CR["CaptureResource"]
    REC["CaptureRecord"]
    PKT["Packet"]
    PL["ProtocolLayer"]
    PD["ProtocolDefinition"]
    PF["ProtocolField"]
    EP["NetworkEndpoint"]
    COM["Communication"]
    FLOW["Flow"]
    SES["Session"]
    TASK["AnalysisTask"]
    RES["AnalysisResult"]
    EVI["AnalysisEvidence"]

    CR -->|"1:N"| REC
    REC -->|"1:0..1"| PKT
    PKT -->|"1:N"| PL
    PL -->|"N:1"| PD
    PL -->|"1:N"| PF
    PKT <-->|"N:M"| EP
    EP <-->|"N:M"| COM
    PKT <-->|"N:M"| FLOW
    PKT <-->|"N:M"| SES
    FLOW <-->|"N:M"| SES
    TASK -->|"1:N"| RES
    RES <-->|"N:1"| EVI
    EVI <-->|"N:M"| PKT
    EVI <-->|"N:M"| PF
```

---

## 16. 聚合边界

### 16.1 聚合根

首期建议采用以下聚合根：

| 聚合根 | 管理对象 | 一致性责任 |
|---|---|---|
| CaptureResource | CaptureResource | 资源身份和元信息 |
| AnalysisTask | AnalysisTask | 任务状态及配置 |
| AnalysisResult | AnalysisResult | 结果元信息和证据引用 |

### 16.2 Packet 聚合策略

Packet 可以作为独立领域实体进行分析和引用。

但不能将一个捕获文件中的所有 Packet 作为 CaptureResource 聚合根的内嵌集合。

原因：

- 捕获文件可能包含数百万甚至更多数据包。
- 聚合边界不能造成全量内存加载。
- 数据包解析和统计通常采用流式处理。
- 单个聚合根不应承担无限增长的子对象集合。

### 16.3 Flow 与 Session 聚合策略

Flow 和 Session 是分析上下文内的聚合对象。

其成员数据包应优先通过标识引用或迭代结果访问，不应默认保存所有完整 Packet 对象。

---

## 17. Rust 领域类型映射规范

### 17.1 基本原则

Rust 类型设计必须体现领域语义，而不是简单复制 TShark JSON 结构。

推荐：

- `struct` 表达实体和值对象。
- `enum` 表达有限分类和状态。
- `newtype` 表达领域标识及受约束的基本值。
- `Vec<T>` 表达有界或适量集合。
- 迭代器、流式接口或 Repository 表达大规模数据访问。
- 明确区分领域对象与外部 DTO。

### 17.2 标识类型

建议形式：

```rust
pub struct CaptureResourceId(String);

pub struct AnalysisTaskId(String);

pub struct PacketId {
    pub resource_id: CaptureResourceId,
    pub record_index: RecordIndex,
}

pub struct RecordIndex(u64);

pub struct PacketNumber(u64);
```

构造函数应承担格式和取值校验职责。

### 17.3 值对象

```rust
pub struct PacketLength {
    pub bytes: u64,
}

pub struct CaptureTimestamp {
    pub seconds: i64,
    pub nanos: u32,
}

pub struct TimeRange {
    pub start: CaptureTimestamp,
    pub end: CaptureTimestamp,
}

pub enum TransportProtocol {
    Tcp,
    Udp,
    Sctp,
    Other(String),
}
```

具体时间精度、合法范围及区间约束由后续生命周期规范细化。

### 17.4 协议字段值

```rust
pub enum ProtocolFieldValue {
    String(String),
    SignedInteger(i64),
    UnsignedInteger(u64),
    Float(f64),
    Boolean(bool),
    Bytes(Vec<u8>),
    Address(NetworkAddress),
    Composite(Vec<ProtocolFieldValue>),
    Unknown(String),
}
```

注意：

- `Unknown` 用于保留未知或暂不支持的值类型。
- 不应把所有字段值都强制转换为字符串。
- 对于浮点值，应注意 NaN 等特殊值对相等性和序列化的影响。
- 大型原始字节数据可以采用外部数据引用，避免复制。

### 17.5 协议解析对象

```rust
pub struct ProtocolLayer {
    pub protocol_id: ProtocolId,
    pub layer_index: u32,
    pub parent_layer_index: Option<u32>,
    pub fields: Vec<ProtocolField>,
    pub parsing_status: LayerParsingStatus,
}

pub struct ProtocolField {
    pub field_id: ProtocolFieldId,
    pub value: ProtocolFieldValue,
    pub occurrence: u32,
}
```

### 17.6 数据包对象

```rust
pub struct Packet {
    pub id: PacketId,
    pub number: PacketNumber,
    pub timestamp: Option<CaptureTimestamp>,
    pub captured_length: PacketLength,
    pub original_length: PacketLength,
    pub link_type: Option<LinkType>,
    pub dissection_status: DissectionStatus,
}
```

完整解析层可以通过独立查询或 Repository 获取。

这样可以避免对大量数据包进行全量协议树物化。

### 17.7 Flow 与 Session

```rust
pub struct Flow {
    pub id: FlowId,
    pub key: FlowKey,
    pub first_observed_at: Option<CaptureTimestamp>,
    pub last_observed_at: Option<CaptureTimestamp>,
    pub packet_count: u64,
    pub captured_bytes: u64,
    pub direction: FlowDirection,
}

pub struct Session {
    pub id: SessionId,
    pub key: SessionKey,
    pub protocol: ProtocolId,
    pub state: SessionState,
    pub packet_count: u64,
    pub byte_count: u64,
}
```

以上为领域模型示意结构，不是最终代码文件定义。

### 17.8 类型映射禁止事项

禁止：

1. 在 Domain Crate 中直接引入 TShark JSON 类型。
2. 将 `serde_json::Value` 作为 Packet 的唯一属性模型。
3. 将 `std::process::Child` 放入领域对象。
4. 将 `tokio::process::Child` 放入领域对象。
5. 将 MCP Tool 参数结构直接作为领域实体。
6. 将文件绝对路径作为 CaptureResourceId。
7. 将所有关联对象直接内嵌在 Packet 中。
8. 将所有 Packet 放入 CaptureResource 的 `Vec<Packet>`。

---

## 18. 领域模型与外部数据模型映射

### 18.1 映射边界

系统应明确区分：

```text
TShark Output
     |
     v
TShark Adapter DTO
     |
     v
Application Mapping
     |
     v
Domain Model
     |
     v
Analysis Result
     |
     v
MCP Response DTO
```

### 18.2 适配器职责

TShark Adapter 负责：

- 读取 TShark 输出。
- 解析输出格式。
- 将工具字段转换为适配器 DTO。
- 识别解析错误。
- 保留原始字段证据。
- 将适配器 DTO 转换为领域可接受的输入。

### 18.3 应用层职责

Application 负责：

- 组织领域对象创建。
- 调用领域服务。
- 组织分析用例。
- 管理分析任务。
- 汇总分析结果。
- 处理领域对象与 MCP DTO 的转换。

### 18.4 领域层职责

Domain 负责：

- 对象身份。
- 值对象约束。
- 领域关系。
- 领域规则。
- 统计语义。
- 分析证据关联。

---

## 19. 领域对象完整分类表

| 领域对象 | 对象类型 | 是否核心 | 首期实现 |
|---|---|---:|---:|
| CaptureResource | Entity / Aggregate Root | 是 | 是 |
| CaptureRecord | Entity | 是 | 是 |
| Packet | Entity | 是 | 是 |
| ProtocolDefinition | Value Object / Shared Definition | 是 | 是 |
| ProtocolLayer | Value Object | 是 | 是 |
| ProtocolField | Value Object | 是 | 是 |
| NetworkEndpoint | Contextual Entity | 是 | 是 |
| Communication | Contextual Entity | 是 | 是 |
| Flow | Contextual Entity | 是 | 是 |
| Session | Contextual Entity | 是 | 是 |
| AnalysisTask | Entity / Aggregate Root | 是 | 是 |
| AnalysisResult | Entity / Aggregate Root | 是 | 是 |
| AnalysisEvidence | Entity | 是 | 是 |
| ThreatActor | Entity | 否 | 否 |
| Vulnerability | Entity | 否 | 否 |
| PhysicalDevice | Entity | 否 | 否 |
| NetworkTopology | Aggregate | 否 | 否 |

ThreatActor、Vulnerability、PhysicalDevice 和 NetworkTopology 不属于首期核心领域对象。

未来需要时应通过独立领域边界集成，而不是直接扩充当前核心模型。

---

## 20. 规范符合性检查

领域模型实现必须满足：

- [ ] 所有实体具有明确身份。
- [ ] 所有值对象具有明确相等性语义。
- [ ] 所有标识具有明确唯一范围。
- [ ] CaptureResource 与 CaptureRecord 分离。
- [ ] CaptureRecord 与 Packet 分离。
- [ ] ProtocolDefinition 与 ProtocolLayer 分离。
- [ ] Flow 与 Session 分离。
- [ ] 端点与物理设备分离。
- [ ] 所有关系具有 Domain 和 Range。
- [ ] 所有关系明确基数及方向。
- [ ] 聚合根不包含无限增长的对象集合。
- [ ] 大规模数据包支持流式访问。
- [ ] 领域对象不依赖 TShark。
- [ ] 领域对象不依赖 MCP。
- [ ] 领域对象不依赖 Tokio。
- [ ] 外部 DTO 与领域对象分离。
- [ ] 分析结果可以关联证据。

---

## 21. 后续规范衔接

PCAP-DOM 系列固定为三份：

| 编号 | 文档名称 | 内容 | 状态 |
|---|---|---|---|
| PCAP-DOM-001 | 网络流量领域本体规范 | 核心概念及语义边界 | 已完成 |
| PCAP-DOM-002 | 网络流量领域对象与关系规范 | 实体、值对象、属性、关系及类型映射 | 已完成 |
| PCAP-DOM-003 | 网络流量领域约束与生命周期规范 | 不变量、状态机、生命周期、时间与一致性 | 待编写 |

下一份规范将重点定义：

1. 各领域对象的不变量。
2. 捕获记录与数据包的生命周期。
3. 分析任务和分析结果状态迁移。
4. Flow 与 Session 的识别和结束条件。
5. 时间语义及统计一致性。
6. 部分解析、失败和取消情况下的数据完整性。
7. 领域事件及对象状态一致性。

---

## 22. 变更记录

| 版本 | 日期 | 变更说明 |
|---|---|---|
| v1.0 | 2026-11-21 | 初始版本，定义核心领域对象及其关系 |