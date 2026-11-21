# PCAP-DOM-001《网络流量领域本体规范》

| 文档属性 | 内容 |
|---|---|
| 文档编号 | PCAP-DOM-001 |
| 文档名称 | 网络流量领域本体规范 |
| 所属项目 | Rust PCAP MCP |
| 所属系列 | PCAP-DOM 领域模型规范 |
| 文档版本 | v1.0 |
| 文档状态 | 初始基线 |
| 规范性质 | 领域语义规范 |
| 上游规范 | PCAP-ARCH-001、PCAP-ARCH-002、PCAP-ARCH-003 |
| 下游规范 | PCAP-DOM-002、PCAP-DOM-003 |

---

## 1. 文档目的

### 1.1 编写目的

本文档定义基于 PCAP/PCAPNG 文件的网络流量分析领域本体，统一系统中涉及的数据、协议、通信、端点、会话、流量分析和解析结果等核心概念。

本规范重点解决以下问题：

1. 网络流量分析领域究竟包含哪些核心概念。
2. 数据包、协议层、网络端点、通信、会话和流之间是什么语义关系。
3. 原始捕获数据、协议解析结果和分析结果之间如何区分。
4. TShark 输出的技术结构如何映射为独立于解析引擎的领域语义。
5. AI Agent 能够通过 MCP 获得哪些具有明确语义的分析对象。

### 1.2 设计原则

| 原则 | 说明 |
|---|---|
| 领域独立性 | 领域概念不得依赖 TShark 的内部数据结构 |
| 协议中立性 | 不将 TCP、UDP、HTTP 等具体协议固化为领域顶层结构 |
| 分层表达 | 区分捕获数据、解析数据、标准化数据和分析数据 |
| 事实与推断分离 | 解析事实、计算结果和推断结论必须明确区分 |
| 可追溯性 | 分析结果必须能够追溯到原始数据及解析证据 |
| 时间语义明确 | 区分捕获时间、事件时间、分析时间和时间区间 |
| 可扩展性 | 支持新的链路层、网络层、传输层和应用层协议 |
| 有界建模 | 不将网络安全、威胁情报和完整网络运维体系纳入首期核心领域 |

---

## 2. 领域边界

### 2.1 核心领域定义

网络流量分析领域（Network Traffic Analysis Domain）是围绕网络数据捕获记录，对数据包进行协议解析、语义标准化、通信关系识别、流量统计和证据关联的业务领域。

其核心输入是 PCAP/PCAPNG 捕获文件，其核心处理对象是捕获记录及其协议解析结果，其核心输出是可查询、可聚合、可追溯的网络流量分析数据。

### 2.2 领域范围

| 领域范围 | 纳入情况 | 说明 |
|---|---|---|
| 捕获文件管理 | 纳入 | PCAP/PCAPNG 文件及其元信息 |
| 数据包分析 | 纳入 | 数据包基本属性和解析结果 |
| 协议解析 | 纳入 | 协议识别、协议层及字段解析 |
| 网络端点分析 | 纳入 | IP、MAC、端口及其他端点标识 |
| 通信关系分析 | 纳入 | 源端点、目的端点及通信关系 |
| 会话与流分析 | 纳入 | 双向通信、单向流及流量聚合 |
| 时间分析 | 纳入 | 时间排序、时间窗口和时序统计 |
| 流量统计 | 纳入 | 数据包数量、字节数、速率和分布 |
| 异常特征识别 | 有限纳入 | 基于明确规则或统计特征识别异常 |
| 网络攻击归因 | 不纳入核心 | 不负责将流量特征直接认定为攻击者身份 |
| 威胁情报平台 | 不纳入 | 不承担完整威胁情报管理 |
| 网络设备管理 | 不纳入 | 不负责路由器、交换机等设备配置 |
| 实时流量采集 | 首期不纳入 | 首期以离线 PCAP/PCAPNG 分析为主 |
| 深度 AI 推理 | 不纳入核心 | 可以由外部 Agent 或分析服务完成 |

### 2.3 系统边界

```mermaid
flowchart TB
    A["PCAP / PCAPNG 捕获文件"]
    B["捕获数据读取"]
    C["TShark 协议解析"]
    D["领域语义标准化"]
    E["通信与流量分析"]
    F["分析结果与证据"]
    G["MCP Tools / Resources"]
    H["AI Agent"]

    A --> B
    B --> C
    C --> D
    D --> E
    E --> F
    F --> G
    G <--> H

    X["外部威胁情报"]
    Y["外部 AI 推理服务"]
    Z["实时网络采集"]

    X -. "未来可集成" .-> E
    Y -. "外部能力" .-> H
    Z -. "未来扩展" .-> B
```

系统负责从捕获文件到可解释分析结果的完整处理链路，但不负责取代外部威胁情报系统、网络采集系统或通用 AI 推理系统。

---

## 3. 领域本体顶层分类

### 3.1 顶层本体

本系统将网络流量分析领域划分为八个顶层概念类别。

| 本体分类 | 英文名称 | 主要职责 |
|---|---|---|
| 捕获资源 | Capture Resource | 描述捕获文件及其来源 |
| 捕获记录 | Capture Record | 描述从捕获资源读取的数据记录 |
| 网络数据包 | Packet | 描述一次被捕获的网络数据包 |
| 协议语义 | Protocol Semantics | 描述协议及其解析层次 |
| 网络端点 | Network Endpoint | 描述网络通信参与方 |
| 通信关系 | Communication | 描述端点之间的通信关系 |
| 流量聚合 | Traffic Aggregation | 描述流、会话和统计聚合 |
| 分析证据 | Analysis Evidence | 描述分析结果及其证据依据 |

### 3.2 顶层概念关系

```mermaid
flowchart TD
    CR["Capture Resource"]
    REC["Capture Record"]
    PKT["Packet"]
    PRO["Protocol Semantics"]
    EP["Network Endpoint"]
    COM["Communication"]
    AGG["Traffic Aggregation"]
    EVI["Analysis Evidence"]

    CR -->|"包含"| REC
    REC -->|"描述或承载"| PKT
    PKT -->|"包含解析信息"| PRO
    PKT -->|"识别通信参与方"| EP
    EP -->|"构成"| COM
    PKT -->|"参与聚合"| AGG
    COM -->|"形成聚合对象"| AGG
    AGG -->|"产生"| EVI
    PKT -->|"提供证据"| EVI
    PRO -->|"提供解析证据"| EVI
```

说明：

- 捕获资源是数据来源，不等同于数据包。
- 捕获记录是文件中的记录单元，不必然等同于完整有效的数据包。
- 数据包是网络流量分析的基础对象。
- 协议语义描述数据包的协议结构及其字段。
- 网络端点描述通信参与者，不等同于物理设备。
- 通信关系描述端点之间的交互。
- 流量聚合描述多个数据包在一定规则下形成的分析对象。
- 分析证据描述分析结论与其来源之间的关联。

---

## 4. 捕获资源本体

### 4.1 Capture Resource

**定义：** Capture Resource 是承载网络捕获记录的外部数据资源。

首期主要表现为 PCAP 或 PCAPNG 文件。

### 4.2 捕获资源类型

| 类型 | 英文 | 说明 |
|---|---|---|
| PCAP 文件 | PCAP File | 传统 PCAP 格式文件 |
| PCAPNG 文件 | PCAPNG File | 支持多接口及扩展元信息的捕获文件 |
| 捕获文件副本 | Capture Copy | 原始捕获文件的副本 |
| 临时捕获文件 | Temporary Capture | 为分析任务生成的临时捕获文件 |

### 4.3 捕获资源基本语义

捕获资源应能够表达：

- 资源唯一标识。
- 文件名称及文件格式。
- 文件大小。
- 文件校验信息。
- 捕获文件的可访问状态。
- 文件格式版本及相关元信息。
- 捕获接口及链路类型信息。
- 文件记录数量（已知时）。
- 捕获时间范围（可推导时）。

### 4.4 资源与文件的区别

Capture Resource 是领域概念，文件路径是基础设施定位信息。

两者不能混为一谈。

例如：

```text
Capture Resource
    resource_id = capture-001
    format = PCAPNG
    file_size = 10485760
    checksum = ...
    
Infrastructure Location
    path = /data/captures/sample.pcapng
```

领域层不得直接将绝对文件路径作为捕获资源的唯一身份。

---

## 5. 捕获记录本体

### 5.1 Capture Record

**定义：** Capture Record 是从捕获资源中读取的一个记录单元，包含捕获文件中记录的原始数据及相关捕获元信息。

Capture Record 是文件读取和数据包领域对象之间的衔接概念。

### 5.2 Capture Record 与 Packet

二者并非无条件等价。

| 概念 | 含义 |
|---|---|
| Capture Record | 捕获文件中的记录单元 |
| Packet | 网络数据包领域对象 |
| Parsed Packet | 已经完成协议解析的数据包 |

在正常捕获记录中，一个 Capture Record 通常对应一个 Packet。

但是，由于格式损坏、记录截断、数据读取失败等原因，捕获记录可能无法形成完整有效的数据包。

因此：

- 一个 Capture Record 最多对应一个有效 Packet。
- 无效记录仍然可以被识别和记录。
- 不能因为解析失败就丢弃捕获记录本身。
- 解析状态必须与捕获记录状态分离。

### 5.3 捕获记录基本属性

| 属性 | 语义 |
|---|---|
| Record Index | 在捕获资源中的记录序号 |
| Captured Length | 实际捕获的数据长度 |
| Original Length | 原始数据包长度 |
| Capture Timestamp | 捕获时间戳 |
| Interface Reference | 捕获接口引用 |
| Link Type | 链路层类型 |
| Raw Data | 原始记录数据 |

### 5.4 长度语义

必须区分：

- Captured Length：实际保存到捕获文件中的字节长度。
- Original Length：原始数据包长度。
- Payload Length：特定协议层定义的有效载荷长度。

三者不能相互替代。

例如，网络抓包使用了截断策略时，Captured Length 可能小于 Original Length。

---

## 6. 网络数据包本体

### 6.1 Packet

**定义：** Packet 是网络通信过程中传输、并被捕获系统记录的一次数据包实例。

Packet 是整个领域的基础分析对象。

### 6.2 数据包核心属性

| 属性 | 英文 | 语义 |
|---|---|---|
| 数据包标识 | Packet ID | 当前分析上下文内唯一标识 |
| 数据包序号 | Packet Number | 在捕获文件中的顺序编号 |
| 捕获时间 | Capture Timestamp | 数据包被捕获的时间 |
| 捕获长度 | Captured Length | 捕获数据实际长度 |
| 原始长度 | Original Length | 原始数据包长度 |
| 链路类型 | Link Type | 数据链路层封装类型 |
| 解析状态 | Dissection Status | 协议解析是否成功 |
| 协议集合 | Protocol Stack | 已识别的协议层集合 |
| 原始数据引用 | Raw Data Reference | 对原始数据的引用 |

### 6.3 数据包状态

```mermaid
stateDiagram-v2
    [*] --> Captured
    Captured --> PendingDissection
    PendingDissection --> Parsed
    PendingDissection --> PartiallyParsed
    PendingDissection --> DissectionFailed
    Parsed --> [*]
    PartiallyParsed --> [*]
    DissectionFailed --> [*]
```

解析失败不意味着捕获数据不存在，也不意味着捕获文件无效。

### 6.4 数据包与协议层

一个数据包可以包含多个协议层。

例如：

```text
Ethernet
  └── IPv4
      └── TCP
          └── HTTP
```

该结构是某个数据包的协议封装与解析结果，不意味着所有数据包都必须具有相同的协议层级。

协议层级可能因链路类型、封装方式、隧道协议和解析能力而变化。

### 6.5 数据包与有效载荷

必须区分以下概念：

| 概念 | 含义 |
|---|---|
| Frame Data | 捕获到的完整帧数据 |
| Protocol Header | 协议头部 |
| Protocol Payload | 某一协议层的载荷 |
| Application Payload | 应用层有效载荷 |
| Raw Payload | 原始字节载荷 |

Payload 是相对于某一协议层而言的，不应被视为数据包中唯一且固定的区域。

---

## 7. 协议语义本体

### 7.1 Protocol

**定义：** Protocol 是对网络通信中数据交换规则、数据结构和处理行为的规范性描述。

协议是领域中的概念，不是某一次解析结果。

### 7.2 Protocol Layer

**定义：** Protocol Layer 是某个数据包中被识别出来的协议实例或协议解析层。

例如：

- Ethernet II。
- IPv4。
- IPv6。
- TCP。
- UDP。
- DNS。
- HTTP。
- TLS。

Protocol 与 Protocol Layer 的区别：

| 概念 | 语义 |
|---|---|
| Protocol | 协议规范或协议类别 |
| Protocol Layer | 某个数据包中实际出现的协议实例 |
| Protocol Field | 协议层中的字段 |
| Protocol Field Value | 字段对应的解析值 |

### 7.3 协议分类

本系统采用分层分类方式，但不强制要求所有协议严格归属某个固定 OSI 层级。

| 分类 | 英文 | 示例 |
|---|---|---|
| 链路层协议 | Link Layer Protocol | Ethernet、IEEE 802.11 |
| 网络层协议 | Network Layer Protocol | IPv4、IPv6、ARP |
| 传输层协议 | Transport Layer Protocol | TCP、UDP、SCTP |
| 应用层协议 | Application Layer Protocol | HTTP、DNS、SMTP |
| 隧道与封装协议 | Tunneling / Encapsulation | VXLAN、GRE、IP-in-IP |
| 安全与加密协议 | Security Protocol | TLS、IPsec |
| 控制与管理协议 | Control Protocol | ICMP、ICMPv6 |

协议可以具有多个分类标签，不能简单假设所有协议只属于一个分类。

### 7.4 Protocol Field

**定义：** Protocol Field 是协议定义中的字段语义在特定数据包解析结果中的具体体现。

例如：

| 协议 | 字段 | 语义 |
|---|---|---|
| IPv4 | ip.src | 源 IPv4 地址 |
| IPv4 | ip.dst | 目的 IPv4 地址 |
| TCP | tcp.srcport | TCP 源端口 |
| TCP | tcp.dstport | TCP 目的端口 |
| TCP | tcp.flags | TCP 标志位 |
| UDP | udp.length | UDP 长度 |
| DNS | dns.qry.name | DNS 查询名称 |

字段名称与 TShark 的字段缩写可以关联，但领域语义不得依赖某个解析工具的字段命名规则。

### 7.5 协议解析事实

协议解析结果应明确区分：

1. 已识别协议。
2. 已解析字段。
3. 未解析或未知字段。
4. 解析异常。
5. 解析器无法确定的语义。

不得将未识别协议直接解释为恶意协议或异常流量。

---

## 8. 网络端点本体

### 8.1 Network Endpoint

**定义：** Network Endpoint 是网络通信中可以被识别和引用的通信参与方。

端点不是物理设备的同义词。

一个设备可能具有多个网络端点；一个端点也可能在不同时间被不同设备使用。

### 8.2 端点分类

| 类型 | 英文 | 示例 |
|---|---|---|
| MAC 端点 | MAC Endpoint | 00:11:22:33:44:55 |
| IPv4 端点 | IPv4 Endpoint | 192.0.2.10 |
| IPv6 端点 | IPv6 Endpoint | 2001:db8::10 |
| 传输端点 | Transport Endpoint | TCP/443 |
| 应用端点 | Application Endpoint | DNS 服务端点 |
| 复合端点 | Composite Endpoint | IP + TCP Port |

### 8.3 端点标识语义

端点标识必须包含必要的命名空间和协议上下文。

例如：

```text
IPv4 Endpoint:
    address = 192.0.2.10

TCP Endpoint:
    address = 192.0.2.10
    transport_protocol = TCP
    port = 443
```

以下概念不能混淆：

- IP 地址不是设备身份。
- MAC 地址不是永久设备身份。
- 端口号不是应用程序身份。
- DNS 名称不等于 IP 地址。
- 同一个 IP 地址可能对应多个服务端点。

### 8.4 端点方向性

通信分析中需要区分：

- Source Endpoint：源端点。
- Destination Endpoint：目的端点。
- Initiator Endpoint：发起端点。
- Responder Endpoint：响应端点。

Source/Destination 表示单个数据包的方向。

Initiator/Responder 表示通信建立或分析过程中识别出的角色。

两组概念不能直接等价。

---

## 9. 通信关系本体

### 9.1 Communication

**定义：** Communication 是两个或多个网络端点之间发生的数据交换关系。

首期重点处理两个端点之间的通信。

### 9.2 Communication 的基本属性

| 属性 | 语义 |
|---|---|
| Source Endpoint | 当前数据包的源端点 |
| Destination Endpoint | 当前数据包的目的端点 |
| Transport Protocol | 使用的传输协议 |
| Communication Direction | 通信方向 |
| First Observed Time | 首次观察时间 |
| Last Observed Time | 最后观察时间 |
| Packet Count | 关联数据包数量 |
| Byte Count | 关联字节数量 |

### 9.3 通信方向

```mermaid
flowchart LR
    A["Endpoint A"]
    B["Endpoint B"]

    A -->|"A → B"| B
    B -->|"B → A"| A
```

通信方向是数据包层面的客观属性。

不能因为观察到 A 向 B 发送数据，就断言 A 是客户端、B 是服务器。

客户端与服务器角色需要额外协议语义或会话行为证据。

---

## 10. 会话与流量本体

### 10.1 Flow

**定义：** Flow 是根据预先定义的流量识别规则，将具有相同通信标识特征的数据包归入的有序或可聚合数据集合。

对于 TCP/UDP 等传输协议，常见识别键为五元组：

```text
Source IP
Destination IP
Source Port
Destination Port
Transport Protocol
```

但是，五元组并非所有网络流量的通用标识规则。

对于非 TCP/UDP 流量，应采用与协议类型相适应的识别规则。

### 10.2 Session

**定义：** Session 是在特定协议语义和会话识别规则下，对一次逻辑通信过程的建模。

Flow 与 Session 不同：

| 比较项 | Flow | Session |
|---|---|---|
| 主要依据 | 流量标识规则 | 协议及通信过程语义 |
| 核心对象 | 数据包集合 | 逻辑通信过程 |
| 生命周期 | 由流量规则确定 | 由会话规则确定 |
| 方向 | 可单向或双向 | 通常体现通信双方角色 |
| 协议依赖 | 相对较低 | 可能较高 |
| 示例 | TCP 五元组流 | TCP 连接、DNS 事务 |

### 10.3 单向流与双向流

- Unidirectional Flow：只表达一个方向的数据包集合。
- Bidirectional Flow：将两个相反方向的单向流归并为一个双向流。

双向流的归并需要明确规范化规则，不能依赖数据包出现顺序。

### 10.4 TCP 会话

TCP 会话具有连接建立、数据传输和连接终止等协议语义。

```mermaid
stateDiagram-v2
    [*] --> Observed
    Observed --> Establishing
    Establishing --> Established
    Establishing --> Incomplete
    Established --> Closing
    Established --> Reset
    Closing --> Closed
    Reset --> Closed
    Incomplete --> [*]
    Closed --> [*]
```

以上状态是基于捕获证据推导的观察状态，不保证完整反映真实网络连接状态。

例如，抓包从连接中途开始时，系统可能无法观察到 SYN 握手过程。

### 10.5 DNS 事务

DNS 事务是应用层请求与响应之间的逻辑关联。

不能仅凭两个数据包的时间接近，就认定它们属于同一个 DNS 事务。

事务关联应依据协议字段和关联规则，例如事务 ID、消息方向、端点及其他必要上下文。

---

## 11. 时间语义本体

### 11.1 时间概念

| 时间概念 | 英文 | 语义 |
|---|---|---|
| 捕获时间 | Capture Time | 数据包被捕获的时间 |
| 事件时间 | Event Time | 网络事件实际发生或被认为发生的时间 |
| 处理时间 | Processing Time | 系统处理数据的时间 |
| 分析时间 | Analysis Time | 分析任务执行的时间 |
| 首次观察时间 | First Observed Time | 某对象首次出现在捕获数据中的时间 |
| 最后观察时间 | Last Observed Time | 某对象最后一次出现在捕获数据中的时间 |

### 11.2 时间语义约束

1. 捕获时间不一定等于真实事件发生时间。
2. 处理时间不能代替捕获时间。
3. 不同捕获接口的时间戳可能存在时钟偏差。
4. 数据包编号顺序不必然等于时间戳顺序。
5. 时间窗口聚合必须声明边界规则。
6. 不完整抓包不能据此推导完整会话持续时间。

### 11.3 时间区间

时间区间采用明确的起止边界语义。

推荐默认使用左闭右开区间：

```text
[start_time, end_time)
```

这样可以避免相邻统计窗口重复计算边界数据包。

---

## 12. 流量统计本体

### 12.1 Traffic Metric

**定义：** Traffic Metric 是对数据包、流、会话或通信关系进行量化描述的指标。

### 12.2 核心统计指标

| 指标 | 英文 | 统计对象 |
|---|---|---|
| 数据包数量 | Packet Count | 数据包 |
| 捕获字节数 | Captured Bytes | 数据包 |
| 原始字节数 | Original Bytes | 数据包 |
| 平均包长 | Average Packet Length | 数据包集合 |
| 最小包长 | Minimum Packet Length | 数据包集合 |
| 最大包长 | Maximum Packet Length | 数据包集合 |
| 流持续时间 | Flow Duration | Flow |
| 会话持续时间 | Session Duration | Session |
| 数据包速率 | Packet Rate | 时间窗口 |
| 字节速率 | Byte Rate | 时间窗口 |
| 上行字节数 | Forward Bytes | 通信方向 |
| 下行字节数 | Reverse Bytes | 通信方向 |

### 12.3 指标定义要求

所有统计指标必须明确：

- 统计对象。
- 统计范围。
- 计量单位。
- 时间窗口。
- 计算公式。
- 数据缺失处理规则。
- 是否包含截断或解析失败的数据包。

例如，平均包长必须说明使用 Captured Length 还是 Original Length。

### 12.4 统计与事实的关系

统计结果是基于输入数据计算得到的派生事实。

它不是原始捕获事实。

例如：

```text
事实：
    捕获记录 1 的 Captured Length = 100

事实：
    捕获记录 2 的 Captured Length = 200

派生结果：
    Captured Bytes = 300
```

派生结果必须能够追溯其计算范围和输入对象。

---

## 13. 分析证据本体

### 13.1 Analysis Evidence

**定义：** Analysis Evidence 是支撑分析结果的原始数据、解析事实、统计结果或规则执行记录。

### 13.2 证据分类

| 类型 | 英文 | 示例 |
|---|---|---|
| 捕获证据 | Capture Evidence | 原始数据包及其编号 |
| 协议证据 | Protocol Evidence | TCP SYN 标志 |
| 字段证据 | Field Evidence | DNS 查询域名 |
| 统计证据 | Statistical Evidence | 短时间内大量连接 |
| 规则证据 | Rule Evidence | 命中某条检测规则 |
| 推断证据 | Inference Evidence | 基于多个事实形成的推断 |

### 13.3 事实、规则与推断

必须严格区分以下三种结果：

**解析事实（Parsed Fact）**

由解析引擎从数据包中识别出来的协议结构和字段值。

**规则结果（Rule Result）**

根据预先定义的规则，对解析事实进行匹配得到的结果。

**推断结论（Inference Conclusion）**

基于一个或多个事实、规则结果或统计特征形成的解释性判断。

例如：

```text
解析事实：
    某数据包包含 TCP SYN 标志

规则结果：
    观察到大量短时间 TCP SYN 请求

推断结论：
    该流量可能具有 SYN Flood 特征
```

最后一项不能直接作为已确认攻击事实。

### 13.4 证据追溯

分析结果应能够关联：

- 捕获资源。
- 数据包编号。
- 协议层。
- 协议字段。
- 关联 Flow 或 Session。
- 使用的规则版本。
- 分析任务。
- 结果生成时间。

证据关联的具体数据结构由 PCAP-DOM-002 定义。

---

## 14. 分析任务本体

### 14.1 Analysis Task

**定义：** Analysis Task 是针对指定捕获资源执行的一次有明确输入、分析范围、处理策略和结果输出的分析活动。

分析任务属于领域活动概念，不等同于 Tokio Task 或操作系统进程。

### 14.2 分析任务分类

| 类型 | 英文 | 说明 |
|---|---|---|
| 文件检查 | Capture Inspection | 检查捕获文件格式及基本信息 |
| 数据包解析 | Packet Dissection | 对数据包执行协议解析 |
| 过滤分析 | Filtered Analysis | 按过滤条件选取数据包 |
| 流量统计 | Traffic Statistics | 对流量进行聚合统计 |
| 流分析 | Flow Analysis | 识别和分析网络流 |
| 会话分析 | Session Analysis | 识别和分析协议会话 |
| 协议分析 | Protocol Analysis | 对特定协议进行分析 |
| 综合分析 | Comprehensive Analysis | 组合多种分析能力 |

### 14.3 分析任务与分析结果

一个分析任务可以产生多个分析结果。

分析结果必须关联任务上下文，避免脱离输入和执行条件而被误用。

---

## 15. 领域本体完整关系图

```mermaid
erDiagram
    CAPTURE_RESOURCE ||--o{ CAPTURE_RECORD : contains
    CAPTURE_RECORD ||--o| PACKET : represents
    PACKET ||--o{ PROTOCOL_LAYER : contains
    PROTOCOL_LAYER }o--|| PROTOCOL : instantiates
    PROTOCOL_LAYER ||--o{ PROTOCOL_FIELD : contains
    PACKET }o--o{ NETWORK_ENDPOINT : identifies
    NETWORK_ENDPOINT }o--o{ COMMUNICATION : participates
    PACKET }o--o{ FLOW : belongs_to
    PACKET }o--o{ SESSION : participates_in
    COMMUNICATION }o--o{ FLOW : represented_by
    FLOW }o--o{ SESSION : associated_with
    ANALYSIS_TASK ||--o{ ANALYSIS_RESULT : produces
    ANALYSIS_RESULT }o--o{ ANALYSIS_EVIDENCE : supported_by
    ANALYSIS_EVIDENCE }o--o{ PACKET : references
    ANALYSIS_EVIDENCE }o--o{ PROTOCOL_FIELD : references
```

注：本图用于表达领域概念之间的总体语义关系，并非最终数据库 ER 模型。具体关系基数、可选性、关系方向及生命周期约束将在 PCAP-DOM-002 和 PCAP-DOM-003 中正式定义。

---

## 16. 领域术语表

| 术语 | 中文名称 | 规范定义 |
|---|---|---|
| Capture Resource | 捕获资源 | 承载捕获记录的数据资源 |
| Capture Record | 捕获记录 | 捕获文件中的记录单元 |
| Packet | 数据包 | 被捕获的网络数据包实例 |
| Protocol | 协议 | 网络通信规则及数据结构规范 |
| Protocol Layer | 协议层 | 数据包中识别出的协议实例 |
| Protocol Field | 协议字段 | 协议定义中的字段语义 |
| Network Endpoint | 网络端点 | 可识别的网络通信参与方 |
| Communication | 通信关系 | 网络端点之间的数据交换关系 |
| Flow | 流 | 按流量识别规则聚合的数据包集合 |
| Session | 会话 | 按协议语义识别的逻辑通信过程 |
| Payload | 有效载荷 | 相对于某协议层定义的数据内容 |
| Traffic Metric | 流量指标 | 对流量对象进行量化的指标 |
| Analysis Task | 分析任务 | 一次有明确输入与输出的分析活动 |
| Analysis Result | 分析结果 | 分析任务产生的结果 |
| Analysis Evidence | 分析证据 | 支撑分析结果的可追溯依据 |
| Parsed Fact | 解析事实 | 解析引擎识别出的客观数据 |
| Rule Result | 规则结果 | 规则匹配产生的结果 |
| Inference Conclusion | 推断结论 | 基于证据形成的解释性判断 |

---

## 17. 领域本体约束

以下约束属于后续所有领域模型设计的基础约束：

1. 捕获资源、捕获记录和数据包必须是不同的领域概念。
2. 捕获记录不保证一定能够形成有效数据包。
3. 协议定义与协议层实例必须分离。
4. 协议字段必须保留所属协议及解析上下文。
5. 网络端点不能直接等同于物理设备。
6. 数据包的源/目的方向不能直接等同于客户端/服务器角色。
7. Flow 与 Session 不得合并为同一个概念。
8. 五元组只适用于相应协议类型的流量识别场景。
9. 捕获时间与处理时间必须分别表达。
10. Captured Length 与 Original Length 必须分别保留。
11. 统计结果必须具有明确的统计口径。
12. 解析事实、规则结果和推断结论必须分离。
13. 所有重要分析结果必须具备证据追溯能力。
14. 领域对象不得依赖 TShark 字段缩写作为唯一语义定义。
15. 不得将 MCP Tool、TShark Process、Tokio Task 等技术组件定义为领域实体。

---

## 18. 与 TShark 的语义映射原则

TShark 是外部协议解析引擎，其输出是领域数据的来源之一，而不是领域本体本身。

| TShark 概念或输出 | 领域映射 |
|---|---|
| Capture File | Capture Resource |
| Frame | Capture Record / Packet |
| Frame Number | Packet Number |
| Frame Time | Capture Timestamp |
| Frame Length | Original Length |
| Captured Frame Length | Captured Length |
| Protocol Tree | Protocol Layer 集合 |
| Display Filter | 分析查询过滤条件 |
| Protocol Field | Protocol Field |
| Conversations | 通信关系或聚合分析输入 |
| Endpoints | 网络端点聚合分析输入 |
| Follow TCP Stream | TCP 流量重组分析能力 |

映射时必须保留原始字段与标准化字段之间的对应关系。

不能假设 TShark 的所有输出都具有相同的完整性，也不能将其命令输出格式直接暴露为领域模型。

---

## 19. 面向 MCP 的领域语义输出要求

MCP 是领域能力的访问接口，不是领域本体的组成部分。

MCP 输出应围绕领域概念组织。

建议首期提供以下能力类别：

| 能力类别 | 领域对象 | 典型用途 |
|---|---|---|
| 捕获文件检查 | Capture Resource | 查看文件格式、大小和基本信息 |
| 数据包查询 | Packet | 按编号、过滤条件查询数据包 |
| 协议分析 | Protocol / Protocol Layer | 查看协议分布和字段信息 |
| 端点分析 | Network Endpoint | 分析通信端点及流量分布 |
| 通信分析 | Communication | 查看端点之间的通信关系 |
| 流分析 | Flow | 分析单向或双向流量 |
| 会话分析 | Session | 分析协议会话 |
| 统计分析 | Traffic Metric | 统计流量指标 |
| 证据查询 | Analysis Evidence | 追溯分析结论依据 |

MCP 接口不应要求 Agent 理解 TShark 的内部参数、原始命令行输出或进程管理细节。

---

## 20. 本规范验收标准

本规范满足以下条件后，视为完成：

- [x] 明确网络流量分析领域边界。
- [x] 建立领域顶层本体分类。
- [x] 定义捕获资源与捕获记录。
- [x] 定义数据包与协议语义。
- [x] 定义网络端点与通信关系。
- [x] 明确 Flow 与 Session 的区别。
- [x] 定义时间语义。
- [x] 定义流量统计语义。
- [x] 定义分析证据及事实、规则、推断的区别。
- [x] 定义分析任务本体。
- [x] 明确 TShark 与领域语义之间的映射边界。
- [x] 为后续领域对象设计建立统一术语。

---

## 21. 后续规范衔接

PCAP-DOM 系列固定为以下三份：

| 编号 | 文档名称 | 交付重点 | 状态 |
|---|---|---|---|
| PCAP-DOM-001 | 网络流量领域本体规范 | 概念、分类、术语、语义边界 | 已完成 |
| PCAP-DOM-002 | 网络流量领域对象与关系规范 | 实体、值对象、属性、关系、基数、Domain/Range | 待编写 |
| PCAP-DOM-003 | 网络流量领域约束与生命周期规范 | 不变量、状态机、生命周期、时间与一致性约束 | 待编写 |

PCAP-DOM-002 必须以本规范确定的概念为基础，不得重新发明或随意合并领域概念。

---

## 22. 变更记录

| 版本 | 日期 | 变更说明 |
|---|---|---|
| v1.0 | 2026-11-21 | 初始版本，建立网络流量分析领域本体基线 |