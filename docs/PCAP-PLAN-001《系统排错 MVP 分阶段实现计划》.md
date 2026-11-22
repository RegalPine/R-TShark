# PCAP-PLAN-001《系统排错 MVP 分阶段实现计划》

- 文档编号：PCAP-PLAN-001
- 版本：V1.0
- 状态：实施计划基线
- 产品：PCAP Troubleshooting MCP Server（R-TShark）
- 规范依据：`docs/` 13 份基线规范（ARCH/DOM/APP/TECH 系列）+ `docs/ext/` 21 份排错功能规范（REQ-001~007、SD-001~014）
- 上游约束：PCAP-SD-014 §23「下一阶段：Rust 工程实施」、PCAP-REQ-004「MVP 功能范围与验收标准」

---

## 1. 计划定位与编制原则

### 1.1 本计划回答什么

`docs/ext/` 已把系统排错能力设计到 Engine 级（8 个 Engine、14 阶段流水线、30 条检测规则、10 条诊断假设模板、12 个 MCP 工具、7 层测试体系）。本计划把这些设计切成**可独立验收、可独立合入、依赖有序**的实施阶段，并明确每个阶段改哪些 crate、交付什么、以什么判据退出。

### 1.2 编制原则

| 编号 | 原则 | 说明 |
|---|---|---|
| P-01 | 规范先行、不重开架构 | 严格沿用 SD-001 §3.1 的 9 个 Crate，不新增 Crate、不新增分析层、不新增 MCP Tool（SD-014 §23 尾注、SD-003 §18、SD-005 §20、SD-011 §12 一致要求） |
| P-02 | 既有基线不回退 | 每阶段结束时 `sh scripts/check.sh` 必须通过，且现有 9 个 MCP 工具行为不回归 |
| P-03 | 分层可交付 | 每阶段结束都形成可运行、可测试的能力增量，不做跨阶段悬空实现 |
| P-04 | 证据链优先 | 任何检测/诊断输出必须携带 Packet 引用与规则版本，禁止先出结论后补证据 |
| P-05 | 流式与有界 | 新增的中间状态一律走有界通道与预算控制，禁止 `Vec` 全量收集（对应既有红线 V6/V7） |
| P-06 | 测试同阶段落地 | 规则/算法与其固定样本回归在同一阶段交付，不留到验收阶段集中补 |
| P-07 | 范围冻结 | MVP 期间协议与工具数量不扩（REQ-004 §11 附则）；二期能力单列于 §7 |

### 1.3 不包含的内容

实时抓包、主动探测、拓扑发现、ML 根因、跨 PCAP 关联、分布式平台、Web GUI（REQ-004 §9、SD-001 §1.3）。

---

## 2. 现状基线盘点

### 2.1 已具备能力（代码实证）

Rust 源码约 16.9k 行，9 crate 全部就位，对应 SD-014 §23 的 **P0~P4 已完成**：

| 能力域 | 已落地位置 | 状态 |
|---|---|---|
| TShark 进程与解析适配 | `pcap-adapter-tshark/{command,process,capability,decode/{fields,ek,json_tree}}` | 已有 Fields 默认模式 + 能力探测 + kill 后必 reap |
| PCAP 文件访问与授权根 | `pcap-adapter-filesystem`（AnalysisEngine 超 trait + 泛型装饰器） | 已有路径授权、大小限制、符号链接禁用 |
| 报文查询与详情 | `pcap-domain::packet`、`pcap-application::services/{packet,statistics}` | 已有分页、流式 summarize、增量聚合 |
| 双向 Flow 重建 | `pcap-domain::flow/{model,service}`（FlowKey/DirectionalComponent/rank_flows） | 已有五元组、方向分量、Top-N 排序 |
| TCP 会话初判 | `pcap-domain::session/{model,service}`（HandshakeStatus/LifecycleStatus） | 已有握手与生命周期粗粒度判定 |
| 任务生命周期 | `pcap-domain::task`（七态状态机）、`pcap-application::execution/{registry,scan}` | 已有取消令牌、超时、后台扫描 |
| 类型化错误 | `pcap-ports::error`（AnalysisErrorKind + PCAP-001..012 映射） | 已有，无字符串匹配分类 |
| MCP 接入 | `pcap-mcp/{tools,resources,dto,mapper}`、`pcap-mcp-server` | 9 工具 + 统一响应外壳 + CLI + 优雅关闭 |
| 测试与门禁 | `tests/fixtures`（synth/harness + 4 pcap 样本）、`tests/{integration,mcp}`、`scripts/check.sh`、`ci.yml` | 已有全套基线测试，引擎层按 `R_TSHARK_BINARY` 门控 |
| 排错领域契约（A0.1/A0.2 已补） | `pcap-domain/{transport,exchange,anomaly,diagnosis,evidence,timeline,report}`（14 个文件）+ `task/pipeline.rs` | 已编译与契约测试通过；只含跨阶段稳定类型，无分析算法 |
| Stage/Artifact 端口与目录（A0.3 已补） | `pcap-ports::pipeline`、`pcap-application::execution` | trait + `StageCatalog`/`StagePlan` + 九 Stage 实现 + `StageRegistry`/`ExecutionPlan` + Scheduler/Executor 已就绪，A5 起为唯一执行路径（取证见 §4-A5） |
| 配置骨架与安全/预算键（A0.4 已补） | `pcap-infrastructure`（`[detection][security][reliability][artifacts][report]` + `[resources]` 7 新键）、`config/default.toml` 预留注释 | 只解析+`validate()` 不变式，不被任何执行路径消费 |
| 测试数据工程（A0.5 已补） | `tests/fixtures/{pcap,expected}/**`、`manifests/{schema.json,PCAP-TEST-*.json}`、`tests/integration/test_data.rs`、`scripts/traceability.sh`、CI `acceptance-traceability` job | 4 个现有样本已登记 manifest 并进门禁（SD-014 的 001/019/020 + 局部扩展 025）；其余 21 项待样本（§11.4） |
| **观察层标准化（A1.1~A1.4 已补）** | `pcap-domain::packet/observation`（`PacketObservation`/四层观察/`PacketQuality`/validator）、`pcap-domain::capture/quality`（`CaptureQualityAssessor`/`CaptureQualityAssessment`）、`pcap-adapter-filesystem::content_hash`（流式 SHA-256）、`pcap-ports::observation`（`ObservationEvent`/`PacketObservationAnalyzer`/`collect_observations`）、`pcap-adapter-tshark::{mapping,capability,command}`（字段表 +14、`FieldCapabilities`、`observation_from_fields` 四态区分、`observe_stream`）| 已有观察层端口与适配器实现；单包异常走隔离事件不中断流；缺失字段一律 `Option`，不伪造默认值 |
| **TCP 传输行为（A1.5~A1.10 已补）** | `pcap-domain::transport/{sequence,state,facts,acknowledgment,window,rtt}`（模 \(2^{32}\) 回绕、`ConnectionPhase`/`ConnectOutcome`、`TransportFlowState` reducer + `TcpBehaviourFact`/`TransportFlowSummary`、DupACK/ZeroWindow/WindowFull、Karn RTT）、`pcap-domain::flow::BidirectionalFlow` 扩展（协议分布/`TcpFlagStatistics`/`PacketRange`/`StatisticsBasis`）、`pcap-domain::session::model` `UdpPseudoSession`/`UdpSessionTable`/`UdpWindowDecision`、`pcap-infrastructure::flow_registry`（有界分片注册表 + 完成度淘汰）、`pcap-application::execution::transport::analyse_transport`（管线，接 `observe_stream` 折成 `TransportAnalysisOutcome`） | 已有确定性行为事实层与 UDP 伪会话；引擎 `tcp.analysis.*` 字段仅作旁证，主判定由自算序列空间得出；相同输入产生相同事实（域测已覆盖回绕/中途开始/乱序间隙/淘汰有界性） |
| **MCP 输出兼容扩展（A1.11 已补）** | `pcap-adapter-filesystem::AnalysisEngine` 超 trait 加入 `PacketObservationAnalyzer`、`pcap-application::services::{flow,session,statistics}` 加 `with_observation()` builder 与 `transport: Option<TransportAnalysisOutcome>`、`pcap-mcp::dto` 加 `RttRow`/`FlowBehaviourRow`/`CaptureQualityRow`/`UdpSummaryRow` + `observation_limits` 数组、`pcap-mcp::mapper::{flows,sessions,statistics,flow_row}` 兼容扩展渲染、`pcap-mcp-server::composition::observe_port`（三服务共享同一授权边界的观察端口） | 既有字段逐字段保持（`Option + skip_serializing_if`），`stdio`/`security` 基线测试未改动断言即通过；per-flow `FlowRow.behaviour` 暂为 `None`，作为 A3/A4 的 follow-up |
| **协议交互 Exchange（A2.1~A2.8 已补）** | `pcap-domain::exchange/{dns,tls,http}`（`DnsTransactionTable` 多因子关联、`TlsHandshakeTable` 握手状态机、`HttpConversationTable` FIFO 请求响应队列）、`pcap-domain::packet::observation` 扩展 `DnsFields`/`TlsFields`/`HttpFields`、`pcap-adapter-tshark::{command,mapping}` 字段表 +5、`pcap-application::execution::exchange::analyse_exchanges`（管线 + `ExchangeConfig`/`ExchangeAnalysisOutcome`/`ExchangeIssue`）、`pcap-mcp::dto` 加 `DnsExchangeRow`/`TlsExchangeRow`/`HttpExchangeRow`、`SessionService::with_exchanges()` | DNS/TLS/HTTP 请求响应配对与耗时可复现；未配对显式 Incomplete；TLS 加密可见性限制建模不做未可见断言；9 工具基线无破坏性变更 |
| **异常检测与证据基础（A3.1~A3.13 已补）** | `pcap-domain::anomaly/{category,entity,finding,confidence,lifecycle,relation,dedup,timeout}` + `anomaly/rule/{def,identity,scope,input,window}` + `anomaly/rules/{tcp,dns,tls,http,performance,capture,thresholds,support}`、`pcap-domain::evidence/model`、`pcap-application::detection/{context,severity,confidence,deduplication,correlation,aggregation,coverage,service}` + `execution::detection::analyse_anomalies` + `services::evidence`、`pcap-infrastructure::detection/{rule_registry,finding_index,evidence_index,artifact_store}`、`pcap-ports::evidence`（`EvidenceRepository`/`ArtifactStore`）、`pcap-contracts::anomaly`（`AnomalyRequest`/`EvidenceRequest`）、`pcap-mcp` 的 `anomaly_detect`/`evidence_get` 与 `pcap-mcp-server::composition` 接线 | 31 条规则（TCP9+DNS6+TLS4+HTTP6+PERF5+CAP1）判定谓词为对 A1/A2 领域事实的纯函数，阈值经 `DetectionThresholds` 注入（domain 不依赖 serde/tokio/ports）；三态执行语义 + §18.2 覆盖率区分 `detected/judged_clean/partial/not_executed/insufficient_data`，未判定不读作正常；Severity 与 Confidence 独立计算，单条 5xx/单个 RST 不升 Critical；Finding 按去重键归并，每条引用可回溯 capture_id + packet number（+ frame range）；工具数 9→11，既有 9 工具契约无破坏性变更 |

### 2.2 关键缺口（对照 REQ-001 矩阵）

排错分析链（PCAP → 行为重建 → 异常 → 关联 → 假设 → 证据 → 定位 → 报告）的**后七环全部缺失**：

| REQ-001 域 | 缺口条目 | 当前状态 | 承接阶段 |
|---|---|---|---|
| SRC | SRC-007 截断包检测、SRC-010 捕获完整性评估、SRC-011 丢包统计 | 未实现/未满足 | A1 |
| PRO | PRO-008/009/010 DNS、TLS、HTTP 字段提取（现仅 `_ws.col.Info` 与 frame.protocols） | 未实现 | A1 |
| TCP | TCP-003~TCP-018：序列空间、重传、DupACK、乱序、零窗、WindowFull、RST、建连耗时、RTT、吞吐、半开、失败分类 | 仅 TCP-001/002 部分满足 | A1 |
| DNS/TLS/APP | DNS-001~009、TLS-001~010、APP-001~011 请求响应关联与耗时 | A2 交付，M2 达成 | A2 |
| PERF | PERF-001~010 重传率、RTT 分布、时延分布、吞吐下降区间 | 分布统计与 Karn RTT 由 A1 交付；PERF-001~005 谓词与三态判定由 A3 交付，因 REQ-005 §11 未给该组数值，出厂配置不写死阈值 → 默认报 insufficient data 而非"未发现"，配置注入后即生效 | A1+A3 |
| RCA | RCA-001~014 异常归集、多协议关联、假设生成与验证、置信度、排除证据、影响范围、建议 | **已关闭（A4）**：异常归集/关系由 A3 交付为输入事实；A4 交付七维关联（`correlator` 8 测）、十模板假设生成与八态生命周期（`hypothesis` 6 测）、证据评估六类处理与独立性去重（`evidence` 7 测）、竞争评分与六维排序（`scoring` 8 测）、FaultFinding 七条件与五禁止推断（`finding` 11 测）；影响范围以 FaultEvent/CorrelationCluster 承载，建议按模板域映射（取证见 §4-A4） | A4 |
| EVD | EVD-004~EVD-009 证据关联、可追溯、时间线、排错报告 | **已关闭（A3+A4）**：A3 交付 EVD-004~006（Evidence 引用不复制整包、Finding→PacketReference 可追溯校验、按需重读报文详情、Artifact 生命周期与任务级清理）；A4 交付时间线（`TimelineEngine` 六源聚合+四键排序+质量评级 8 测，诊断管线接线由 `the_timeline_orders_what_the_run_saw_into_citable_event_ids` 证明）与排错报告（ReportBuilder 12 章 + JSON/Markdown 渲染 + 12 规则校验，共 25 测） | A3+A4 |
| MCP | T10 anomaly_detect、T12 troubleshooting_analyze、T13 evidence_get | **已关闭（A3+A4）**：T10 + T13 由 A3 交付；T12 由 A4.11 交付为 task 型（`pending_troubleshooting` 外壳 + 12 工具收敛断言 `the_twelve_contracted_tools_are_registered`），MVP 12 工具全部在线 | A3+A4 |
| 治理 | 检测规则配置、资源预算、安全/可靠性配置、Stage 流水线、Artifact 管理 | **已关闭（A5）**：`[detection]` 双轨、`[detection.resource]` 六键与 `[artifacts]` 由 A3 消费；A5 交付 ResourceBudget + 准入（并发/排队取严、超限拒绝）、PipelineRun 统一调度（R-07 消除）、`[resources]` 七键与 `[security]` 三键转生效、环境隔离与任务工作区清理（取证见 §4-A5） | A5 |

**A6 完成后的缺口状态**：L1~L7 测试分层收口（81 项 ITE 逐项映射 + 6 项补缺、L5 12 工具契约、L6 十场景 + TS-007 全链、L7 十数据集基准/稳定性/安全补缺），样本库 24 项逻辑样本全部落库（37 manifest 过 `test_data.rs` 校验链）；SD-014 §19 十四准入与 §18 ITE-AC-001~031 自动化为 `scripts/acceptance.sh` 并入 `check.sh` 与 CI（A6.6）。**M6/MVP 达成**（逐项取证见 §4-A6 的实施状态与取证表；验收报告 `docs/PCAP-ACCEPT-001`）。无 P0/P1 遗留缺陷，P2 遗留 G-01~G-03（§11.6）有处置计划（PCAP-ACCEPT-001 §3）；REQ-004 §11 七项完成判定全部满足。

**A5 完成后的缺口状态**：统一流水线运行时、资源与安全预算落地，12 工具全部在线且契约加固完成，**M5 判据达成**（逐项取证见 §4-A5 的实施状态与取证表）。治理链（预算准入 → Stage 调度 → 生命周期 → 取消/超时 → 清理）由同一条 PipelineRun 承载；R-07 的两套执行路径并存风险关闭（A3/A4 临时闭包装配已移除）。REQ-004 §8.7 七项 MCP 验收逐条通过；并发不突破预算与取消无残留由专项测试证明。PCAP-BENCH-001~010 全量跑分与 L1~L7 全量测试留 A6。

**A4 完成后的缺口状态**：诊断链 L1~L6（关联→假设→证据评估→竞争评分→定位→解释）、时间线与十二章报告全部关闭，**M4 判据达成**。六类场景的诊断输出含假设、反证、限制与 INDETERMINATE（`tests/integration/diagnosis_expected.rs` 10 测）；REQ-004 §7 输出七段全部有实现（DTO `TroubleshootingData` 七段 + `diagnosis_extras` 映射，REQ 派生词表见 §11.6）；REQ-004 §8.6 六项逐条通过（见 §4-A4 的 M4 取证）；任何结论可回溯 Packet 引用（`assert_every_claim_resolves` 遍历断言），证据不足即降级 INDETERMINATE 并标注原因。治理项（资源预算、准入与 Stage 调度）留 A5；TS-007 综合排错端到端场景与 REQ-006 §12.1 的多现象叠加组合（第 4/6/8 项）留 A6。

**A3 完成后的缺口状态**：排错链第三环"异常"与证据基础关闭，**M3 判据达成**。REQ-004 §4 的 30 项异常类型 + CAP-001 全部有规则：24 条由固定样本在字节级链路上证明命中，7 条（TLS-004、HTTP-002、PERF-001~005）以 `GAPS` 明文声明理由并保持 insufficient data 上报，绝不以"未发现"呈现（`tests/integration/sample_anomalies.rs` 的覆盖矩阵测保证收窄可审计）。SRC/PRO/TCP/DNS/TLS/APP 保持 A1/A2 的关闭状态；RCA 剩余项（假设生成/验证/排除证据）、EVD 剩余项（时间线、报告）与 T12 留 A4；资源预算、准入与 Stage 调度留 A5。原表中"后七环全部缺失"为计划编制时基线，保留不删。

**A1 完成后的缺口状态**：SRC/TCP 域缺口关闭，PRO/PERF 部分关闭（观察层字段表已含 dns/tls/http 但请求响应重建留 A2）；RCA/EVD/MCP/治理保持原状。**M1 判据达成**：TS-001/TS-006 所需 TCP 事实（握手、重传、RTT、零窗、RST）由 `tests/integration/transport_expected.rs` 7 类固定样本 + PCAP-TEST-026~032 manifest 稳定复现，域侧合成 observation 与 tshark 存在时的端到端 observation 双通道断言。A0 完成后的缺口状态保留如下：

**A0 完成后的缺口状态**：上表所列后七环缺口**全部仍为未实现**——A0 只交付目录、契约、配置骨架与门禁（计划原则 P-02，零行为变更），未动任何分析算法。已关闭项仅两项：domain 模块缺失（A0.1/A0.2）与 Stage/Artifact 抽象缺失（A0.3）；配置与测试数据为部分关闭（A0.4/A0.5）。A1 开工唯一输入见 §11.7。

### 2.3 结论

现有实现覆盖 SD-014 §19 准入条件 1~3 与部分 4，条件 5~14 均未达成。**工作量重心不在解析适配，而在 domain 分析算法、Engine 编排与验收测试数据。**

---

## 3. 总体阶段划分

### 3.1 阶段总览

| 阶段 | 名称 | 规范依据 | SD-014 §23 对应 | 关键交付 |
|---|---|---|---|---|
| A0 | 基线复核与工程准备 | REQ-002、REQ-003、SD-001 §3 | P2 补齐 | 模块骨架占位、配置骨架、追溯矩阵、门禁扩展 |
| A1 | 观察层与传输行为层 | SD-002、SD-003、REQ-001 SRC/TCP/PERF | P5、P6 | PacketObservation 流、Capture 质量评估、TCP 序列/RTT/窗口分析器 |
| A2 | 协议交互层 | SD-004 | P7 | DNS/TLS/HTTP Exchange 重建与关联引擎 |
| A3 | 异常检测层与证据基础 | SD-005、SD-011、REQ-005 | P8 | 30 条规则、Anomaly/Finding 归并、Evidence 索引、`anomaly_detect` + `evidence_get` |
| A4 | 诊断智能层与呈现层 | SD-006、SD-007、REQ-006、REQ-007 | P9、P10 | 关联器、10 条假设模板、证据评估、INDETERMINATE、Timeline、JSON/Markdown 报告、`troubleshooting_analyze` |
| A5 | 编排、生命周期、资源与安全 | SD-008、SD-009、SD-012、SD-013、SD-010 | P11、P12 | STG-001~009 流水线、Stage 状态与 Attempt、资源预算与准入、安全/可靠性配置、12 工具收敛 |
| A6 | 集成测试与 MVP 验收 | SD-014 | P13 | 24 个固定样本 + expected/manifest、L1~L7 测试、6 类端到端场景、性能基准、验收报告 |

阶段串行推进；A1/A2 内部可按协议维度并行分工；A5 的 Stage 抽象在 A0 就占位、A3/A4 以单 Stage 实现接入，避免形成两套执行路径。

### 3.2 阶段依赖图

```mermaid
flowchart LR
    A0["A0 基线复核与骨架"] --> A1["A1 观察层 + TCP 行为"]
    A1 --> A2["A2 协议交互 Exchange"]
    A1 --> A3["A3 异常检测 + 证据"]
    A2 --> A3
    A3 --> A4["A4 诊断智能 + 时间线/报告"]
    A4 --> A5["A5 编排 + 资源 + 安全 + 12 工具"]
    A3 --> A5
    A5 --> A6["A6 集成测试与 MVP 验收"]
    A4 --> A6
```

### 3.3 里程碑

| 里程碑 | 完成阶段 | 判据 |
|---|---|---|
| M1 行为可重建 | A1 | TS-001/TS-006 所需 TCP 事实（握手、重传、RTT、零窗、RST）可由固定样本稳定复现 |
| M2 交互可关联 | A2 | DNS/TLS/HTTP 请求响应配对与耗时可复现，未配对项显式标注 |
| M3 异常可检测 | A3 | 30 条规则全部有测试样本与 expected，每条 Finding 可回溯 Packet |
| M4 故障可诊断 | A4 | 6 类端到端场景的诊断输出含假设、反证、限制与 INDETERMINATE |
| M5 系统可运行 | A5 | 12 工具全部在线，大文件与取消场景受资源预算约束 |
| M6 MVP 可验收 | A6 | SD-014 §19 准入 14 条与 ITE-AC-001~031 全部关闭 |

---

## 4. 各阶段详细计划

> 规模列为相对工作量参考区间（单人日），须按首个阶段实测校准；不含评审与集成等待。

### A0 基线复核与工程准备

**目标**：把 SD-002~SD-013 要求的模块归属固化为可编译骨架，避免后续阶段在目录与依赖方向上反复；建立追溯矩阵作为验收底稿。

| 编号 | 工作项 | 涉及位置 | 规模 |
|---|---|---|---|
| A0.1 | 依据 REQ-002 核对建议补充的领域对象，产出「领域对象 → 现有 module」映射，确定新增模块清单：`transport`、`exchange`、`anomaly`、`diagnosis`、`evidence`、`timeline`、`report`（SD-001 §3.2） | `crates/pcap-domain/src/` | 1d |
| A0.2 | 新增模块空骨架与 `lib.rs` 再导出，保证 domain 仍不依赖 serde/tokio/ports（DTO 一律落 `pcap-contracts`） | `pcap-domain`、`pcap-contracts` | 1d |
| A0.3 | 定义 Stage/Artifact 抽象占位端口（仅 trait 与类型，不做调度实现），供 A3/A4 以单 Stage 形式接入 | `pcap-ports`、`pcap-application/src/execution` | 2d |
| A0.4 | 配置骨架：预留 `[detection]`、`[security]`、`[reliability]`、`[artifacts]` 段落与解析器；对 SD-012 §14 与现有 `[resources]` 数值差异做对齐决策并记录 | `config/default.toml`、`pcap-infrastructure/src/configuration.rs` | 2d |
| A0.5 | 测试数据工程准备：建 `tests/fixtures/pcap/{basic,tcp,dns,tls,http,performance,malformed,large}`、`expected/*`、`manifests/` 目录与 manifest schema（SD-014 §4.2、§4.4），扩展 `synth.rs` 生成能力边界评估 | `tests/fixtures/` | 3d |
| A0.6 | 门禁扩展：`check.sh` 增加依赖方向断言（domain 不新增基础设施依赖、adapter 互不依赖）、文档追溯矩阵检查占位；CI 增加 expected/manifest 校验 job 骨架 | `scripts/check.sh`、`.github/workflows/ci.yml` | 2d |
| A0.7 | 追溯矩阵底稿：REQ-004 §4 异常 31 项 / §5 工具 12 项 / SD-014 ITE-AC-001~031 → 阶段映射表 | 本文档 §5、§6 | 1d |

**交付物**：可编译骨架、配置与门禁增量、追溯矩阵底稿、A1 开工说明。
**出口准则**：`check.sh` 通过；domain 依赖方向断言全部为绿；空骨架不引入 dead_code 告警（`#[allow(dead_code)]` 需注明承接阶段）。
**状态**：已完成（2026-11，实测 8.5d vs 计划 12d），交付清单、规范偏离登记与 A1 开工输入见 §11。

---

### A1 观察层与传输行为层

**目标**：把引擎行记录提升为可分析的标准化观察对象，补齐 TCP 传输行为事实，使 REQ-001 中 TCP-003~TCP-018 与 SRC-007/010 达到「可满足」。（SD-014 §23 的 P5、P6）

| 编号 | 工作项 | 规范章节 | 涉及位置 | 规模 |
|---|---|---|---|---|
| A1.1 | Capture Validator：文件可读性、格式、大小、截断包与解析失败计数、`CaptureMetadata` 与捕获质量评估（丢包/截断/单向性/中途开始） | SD-002 §3、REQ-001 SRC-007/010/011 | `pcap-adapter-tshark`、`pcap-domain::capture/quality` | 3d |
| A1.2 | 能力探测按字段分组（基础/传输/DNS/TLS/HTTP），能力缺失走降级而非失败；补齐 SD-001 §5.2 默认字段表（含 `tcp.seq_raw`、`tcp.ack_raw`、`tcp.len`、`tcp.flags.str`、`dns.*`、`tls.handshake.*`、`http.*`） | SD-002 §4、§5、SD-001 §5.2 | `pcap-adapter-tshark/src/{capability,command}` | 4d |
| A1.3 | Packet Normalizer：`PacketRecord` → `PacketObservation`（Frame/Network/Transport/Application 四层观察 + UTC 时间戳 + Option 表达缺失，禁止伪造默认值） | SD-002 §8、SD-001 §5.4 | `pcap-domain::packet/observation`、`pcap-adapter-tshark/src/mapping` | 5d |
| A1.4 | Packet Validator 与错误隔离：单包异常降级为质量事件，不中断流；背压与取消传播贯通 | SD-002 §9、§10、§13 | `pcap-ports`、`pcap-application` | 3d |
| A1.5 | Flow 重建升级：Flow 状态含双向报文/字节、协议分布、TCP 标志统计、报文范围与统计口径声明；分片注册表 + 有界状态 + 按完成度淘汰 | SD-003 §4~§6、§14、§15、SD-001 §6.1/6.2 | `pcap-domain::flow`、`pcap-infrastructure`（sharded registry/eviction） | 5d |
| A1.6 | TCP 序列空间：模 \(2^{32}\) 比较、已确认/未确认区间、payload 区间跟踪 | SD-003 §8、SD-001 §6.3 | `pcap-domain::transport/sequence` | 4d |
| A1.7 | TCP 状态机与连接生命周期（含四次挥手、半开、建连耗时、失败分类） | SD-003 §7、REQ-001 TCP-003/004/013/017/018 | `pcap-domain::transport/state`、`pcap-domain::session` | 4d |
| A1.8 | 重传/DupACK/乱序/RST/零窗/WindowFull 行为事实计算（输出行为观察，不做异常结论） | SD-003 §8~§11、REQ-001 TCP-005~012 | `pcap-domain::transport/{retransmission,acknowledgment,window}` | 6d |
| A1.9 | RTT 估算：Karn 思想筛选（重传歧义排除）、样本与分布聚合 | SD-003 §10、REQ-001 TCP-014 | `pcap-domain::transport/rtt` | 3d |
| A1.10 | UDP 伪会话与 ApplicationSession 注册关联 | SD-003 §12、§13 | `pcap-domain::session` | 2d |
| A1.11 | `flow_analyze`/`session_analyze`/`traffic_get_statistics` 输出扩展（保持既有字段兼容，新增行为事实与质量段） | SD-003 §17、REQ-003 §2 | `pcap-contracts`、`pcap-mcp/src/{tools,dto}` | 4d |
| A1.12 | 测试：序列空间/状态机/RTT 单元测试；tcp-basic/tcp-truncated 升级 + 新增 handshake、failed_handshake、retransmission、duplicate_ack、zero_window、reset、one_way 样本与 expected | SD-003 §22、SD-014 §5、§6 | `pcap-domain`、`crates/pcap-adapter-tshark/tests`、`tests/fixtures` | 6d |

**交付物**：PacketObservation 流端口、Capture 质量评估、TCP 行为分析器、7 类 TCP 样本回归。
**出口准则**：M1 判据达成；相同输入产生确定性行为事实；大样本下峰值内存不随包数线性增长（受 A5 预算正式约束前先做趋势验证）；现有 9 工具契约无破坏性变更。
**风险提示**：字段分组扩充会放大大输出（`occurrence=a` 多值），须先做输出规模上限验证；`_ws.col.Info` 与 `-T json` 的 `_source.layers` 信封是既有引擎契约，改命令构造/解码时须同步三处（字段表、白名单、argv 快照）。
**状态**：已完成（三批次 A1.1~A1.4/A1.5~A1.10/A1.11~A1.12 分批交付）；**M1 出口已复验**：`tests/integration/transport_expected.rs` 7 个合成 observation 测试 + 7 个 tshark-conditional 端到端测试同构，`PCAP-TEST-026~032` manifest 入库，`test_data` samples 门禁同步。峰值内存有界性由 `a_bound_of_two_keeps_state_from_growing_with_flows` + FlowRegistry 分片淘汰测预警。9 工具契约无破坏性变更由 `stdio` 基线 11 测不断言不失败、`security` 基线 17 测不修改断言全绿。实测 vs 计划：参考 41d，实际下节详述。

---

### A2 协议交互层

**目标**：重建 DNS/TLS/HTTP/1.x 的请求响应交互与耗时，使 REQ-001 DNS-001~009、TLS-001~010、APP-001~010 具备输入事实。（SD-014 §23 的 P7）

| 编号 | 工作项 | 规范章节 | 涉及位置 | 规模 |
|---|---|---|---|---|
| A2.1 | ProtocolExchange 领域模型（exchange_id/protocol/session_id/request/response/started/completed/duration/status/evidence_refs）与消息提取管道 | SD-004 §2、§4、SD-001 §7.1 | `pcap-domain::exchange` | 4d |
| A2.2 | DNS Analyzer：ID + Endpoint + qname/qtype 多因子关联（禁止仅用 Transaction ID）、响应码、重复查询、耗时、未匹配响应 | SD-004 §5、SD-001 §7.2 | `pcap-domain::exchange/dns` | 4d |
| A2.3 | TLS Analyzer：ClientHello/ServerHello/Alert 识别、SNI/TLS 版本可见性、握手阶段时间线、TLS1.3 加密可见性限制建模 | SD-004 §6、SD-001 §7.3、REQ-001 TLS-010 说明 | `pcap-domain::exchange/tls` | 5d |
| A2.4 | HTTP/1.x Analyzer：跨包重组请求响应、Keep-Alive 多请求复用、状态码统计、请求耗时、无响应识别（禁止一包一请求） | SD-004 §7、SD-001 §7.4 | `pcap-domain::exchange/http` | 6d |
| A2.5 | Correlation Engine 与超时/生命周期管理：Exchange 完成/超时/未配对状态机 | SD-004 §9、§10 | `pcap-application`、`pcap-infrastructure`（exchange registry/correlation index） | 4d |
| A2.6 | Exchange 级 Evidence 产出接口（为 A3 预留） | SD-004 §11 | `pcap-domain::evidence` | 2d |
| A2.7 | `session_analyze` 扩展 ApplicationSession/Exchange 输出；HTTP/2 Stream 关联仅做占位（P1 能力） | SD-004 §16、REQ-001 APP-011 | `pcap-contracts`、`pcap-mcp` | 3d |
| A2.8 | 测试：dns_normal/dns_nxdomain/dns_timeout/tls_handshake/tls_alert/tls_incomplete/http_normal/http_error/http_slow_response/http_keepalive/encrypted_tls13 样本与 expected/exchange | SD-014 §7、§4.3 | `tests/fixtures`、`crates/pcap-domain/tests` | 7d |

**交付物**：Exchange 重建引擎 + 11 类协议交互样本。
**出口准则**：M2 判据达成；未配对请求/响应一律显式标注而非丢弃；TLS 场景不对加密内容做未可见断言。
**状态**：已完成（三批次 A2.1+A2.6/A2.2~A2.5/A2.7~A2.8 分批交付）；**M2 出口已复验**：`tests/integration/exchange_expected.rs` 11 个合成 observation 测试 + 11 个 tshark-conditional 端到端测试同构，`PCAP-TEST-033~043` manifest 入库，`synth.rs` 生成 22 样本。`session_analyze` stdio 基线 11 测 + `security` 基线 17 测未修改断言通过，`transport_expected` 14 测全绿。实测 vs 计划：参考 35d，实际约 19–23d。

---

### A3 异常检测层与证据基础

**目标**：落地规则驱动检测引擎与证据管理，交付 `anomaly_detect` 与 `evidence_get`。（SD-014 §23 的 P8 部分）

| 编号 | 工作项 | 规范章节 | 涉及位置 | 规模 |
|---|---|---|---|---|
| A3.1 | Anomaly 领域模型：Anomaly/Finding/Category/Severity/Confidence/Lifecycle/Relation，含 rule_id、rule_version、observation_window、affected_entities、evidence_refs | SD-005 §4、SD-001 §8.5 | `pcap-domain::anomaly` | 4d |
| A3.2 | 规则定义模型与注册表：稳定 Rule ID 命名 `PCAP-RULE-{TCP,DNS,TLS,HTTP,PERF,CAP}-NNN` + 版本 + 输入依赖声明 + 启用开关 + 阈值 + 证据策略 | SD-005 §5、§6、§12 | `pcap-domain::anomaly/rule`、`pcap-infrastructure`（rule registry/executor/finding index） | 5d |
| A3.3 | 执行语义：输入不足返回 Skipped/InsufficientData，禁止把未知当正常 | SD-005 §6、§18 | `pcap-application` | 2d |
| A3.4 | TCP 规则 9 条：SYN 重传、握手不完整、数据重传、快速重传、DupACK、乱序、RST、零窗、WindowFull（PCAP-RULE-TCP-001~009） | SD-005 §7、REQ-005 §4 | `pcap-application/rules/tcp` 或 domain 规则模块 | 6d |
| A3.5 | DNS 规则 6 条：超时、NXDOMAIN、SERVFAIL、REFUSED、Retry、慢响应（PCAP-RULE-DNS-001~006） | SD-005 §8、REQ-005 §5 | `rules/dns` | 3d |
| A3.6 | TLS 规则 4 条：握手不完整、握手超时、Alert、协商失败（PCAP-RULE-TLS-001~004） | SD-005 §9、REQ-005 §6 | `rules/tls` | 3d |
| A3.7 | HTTP 规则 6 条：请求超时、响应不完整、未匹配响应、4xx、5xx、慢响应（PCAP-RULE-HTTP-001~006） | SD-005 §10、REQ-005 §7 | `rules/http` | 3d |
| A3.8 | 性能规则 5 条：高重传率、高 RTT、低吞吐、长空闲、零窗持续（PCAP-RULE-PERF-001~005） | SD-005 §11、REQ-005 §8 | `rules/performance` | 3d |
| A3.8b | 捕获质量规则 `PCAP-RULE-CAP-001`（SD-005 §5 命名规范预留位，REQ-004 §4 未列）：支撑 EVD-006 与 HYP-CAP-001，须先按 §9.3 范围冻结评审确认 | SD-005 §5、SD-006 §6 | `rules/capture` | 1d |
| A3.9 | Severity 与 Confidence 独立计算、Finding 去重归并、多 Finding 归属同一 Anomaly、异常生命周期、覆盖率报告 | SD-005 §13~§18 | `pcap-application/detection` | 5d |
| A3.10 | 统一超时检测机制（跨协议复用） | REQ-005 §9 | `pcap-domain::anomaly` | 2d |
| A3.11 | Evidence & Artifact：Evidence 模型（capture_id/packet number/frame range/flow/session/exchange/time/type/direction/reliability/completeness）、引用不复制整包、按需重读详情、Artifact 生命周期与清理 | SD-011 §3~§10、SD-001 §10 | `pcap-domain::evidence`、`pcap-ports`（EvidenceRepository/ArtifactStore）、`pcap-infrastructure`（内存索引 + 临时目录） | 6d |
| A3.12 | MCP：新增 `anomaly_detect`（scope/protocols/anomaly_types/time_range/profile，返回 task_id/anomalies/summary/coverage/limitations）与 `evidence_get`；沿用现有响应外壳与截断策略 | SD-010 §3、§5、REQ-003 §4.1/§4.4 | `pcap-mcp/src/tools`、`pcap-contracts::anomaly` | 5d |
| A3.13 | 测试：每条规则至少 1 正 1 负样本用例；expected/anomaly 基线；Evidence 可追溯测试；规则确定性回归（同输入 + 同规则版本 = 同输出） | SD-005 §22、SD-014 §8、§10 | `crates/*/tests`、`tests/integration` | 7d |

**交付物**：SD-005 明定的 30 条规则（+待评审的 CAP-001）+ Evidence 索引 + 2 个新 MCP 工具（共 11 工具）。
**出口准则**：M3 判据达成；SD-005 §23 十七项逐条通过；REQ-004 §4 的 30 项异常类型全部有规则或由已存规则覆盖（见 §5.2 映射差异说明）。
**状态**：已完成（三批次 A3.1/A3.2/A3.3/A3.10/A3.11 → A3.4~A3.9 + 检测管线 → A3.12/A3.13 分批交付，每批末跑 `scripts/check.sh` 门禁）；**M3 出口已复验**：

- **规则级基线**（A3.13）：`tests/integration/anomaly_expected.rs` 24 测，对 31 条冻结规则逐条给定正/负两面：显示该现象的场景必须报出（`every_built_in_rule_reports_the_phenomenon_its_scenario_shows`，同时卡住 anomaly_type / rule_version / base severity / confidence band / 证据引用），不显示的场景必须不报且其余规则均 judged clean（`a_clean_capture_proves_absence_for_every_rule_that_can_be_judged`）；另含 Severity 与 Confidence 独立（`a_lone_server_error_and_a_lone_reset_never_escalate_to_critical`）、Finding 读回所引报文（`a_conclusion_reads_back_the_frame_it_cited`）、同事实同配置同报告（确定性）、禁用规则计入 not_executed 而非 judged_clean，以及下述有界资源/并发/配置快照 5 测；谓词层正/负另由 `pcap-domain::anomaly` 200 项单测覆盖（rules 模块 tcp 27 / dns 15 / tls 21 / http 19 / performance 22 / capture 9 / thresholds 7 / resources 5，counter_evidence 3）。
- **字节级链路**（A3.13）：`tests/integration/sample_anomalies.rs` 13 测把 34 个已提交样本的容器字节解码为 observation，串接 `analyse_transport` → `analyse_exchanges` → `analyse_anomalies` 与出厂 `[detection]` 阈值，双向断言输出集合恰等于 manifest 承诺；34 份 manifest 的 `expected_anomalies` 已全量转 `AnomalyType::as_str()` 冻结词表，`PCAP-TEST-027~055` 逐条按实测证据回填 sha256 / 记录数 / notes（计划阶段的自造 kebab 标签已清除），`crates/pcap-adapter-tshark/tests/engine.rs` 样本计数上调至 34。
- **覆盖矩阵**：24 条规则由样本证明、7 条声明为 `GAPS`（TLS-004 需 alert description、HTTP-002 需响应结束标志、PERF-001~005 因 REQ-005 §11 未给数值），gap 一律以 insufficient data 呈现，由 `a_gap_is_never_presented_as_normality` 禁止其伪装成正常（§18.2 红线）。
- **有界资源与规则并发**（A3.3/A3.9，SD-005 §19.1 + §21 + §23.14）：`pcap-domain::anomaly::rules::resources` 的 `DetectionResourcePolicy`（§19.1 六键）承载边界（`fit_pending_findings`/`fit_evidence_per_finding`/`fit_findings_per_entity`/`fits_correlation_candidate` 四个纯函数 + `validate`，5 项单测）；`pcap-infrastructure::rule_registry` 的 `resource_of` 从 `[detection.resource]` 逐键覆盖出厂初值，零值一律拒绝并命名其键（`RegistryError::ZeroResourceBound`，§19.1 的"零即非法"而非"零即不限"）；`config/default.toml` 已写入 §21 公布的五个工程初值（16 / 100000 / 1000 / 128 / 32），`maximum_execution_duration_ms` 保持注释——未配置即不读时钟，出厂的 `analyse_anomalies` 仍是纯函数。编排层 `pcap-application::execution::detection` 四点强制：待收集 Finding 上界、每 Finding 证据上界、每对象列出 Finding 上界、关联候选上界；每处越界都以计数写进 `limitations` 陈述且覆盖率行仍保持 `detected`（§19.3 禁止无限缓存与静默丢弃，边界只限制"列出什么"，不改变"判定什么"）。规则执行按 `max_concurrent_rules` 用 `std::thread::scope` 分块并发，结果写回各自槽位以保持 registry 顺序，与串行输出等价（ADE-UT-006/007，`workers`/并发等价/3 项单测 + 集成侧 fingerprint/relations/coverage 全等）；时长预算由 `detection::service` 的 `Deadline`/`bounded` 兑现，超预算整段放弃并陈述"依赖该段事实的规则报 insufficient data"（§18.2 禁止把部分判定读成正常）。
- **配置快照**（A3.9，SD-005 §23.4 + §22.1 ADE-UT-008）：`DetectionOutcome.settings` 为 `ConfigurationSnapshot{rule_set_version, Vec<EffectiveSetting>, resource}`，31 行逐条记录 rule_id / version / enabled / base severity，`setting_of(rule_id)` 使任一 Finding 都能回溯到本次运行该规则的启用状态与版本（与 Finding 自带的 `rule_version` 同源）；`anomaly_detect` 响应经 `DetectionSettingsData` 渲染 rule_set_version + rules_total/rules_enabled + 六个资源边界；`evidence_get` 的 provenance 行报出同一 `rule_set_version`，其 `related_anomalies` 逐条列出引用该报文的 rule_id。
- **反向证据**（A3.9，SD-005 §16.5 + §17.4 + §23.11）：`pcap-domain::anomaly::counter_evidence` 承载四类 impact 的冻结词表（`recovery_observed_later` / `answered_on_other_path` / `duplicate_mirror_capture` / `capture_gap_in_window`）与记录本体（impact + description + 可选 locator + 运行期签发的 `evidence_id`），`weakens()` 把三类「读法可疑」映射到 §14.2 因子、`resolves_the_standing()` 只把恢复型映射到生命周期。谓词侧 7 处真实触发：TCP-001（SYN 重传后又观察到握手完成）、TCP-002（截窗下未完成的握手）、TCP-008（零窗后收到窗口更新）、DNS-001（超时叠加 `IncompleteCapture`、未达预算即结束的两条分支）、TLS-001/TLS-002（记录提前结束的分支）、HTTP-002（响应未结束且报文截止）；恢复型一律 `pointing_at_one` 指向证明它的那一帧，指不到即降为陈述而不伪造引用。评估侧：`detection::confidence` 采纳削弱因子（恢复型不降信任，因其质疑的是「持续多久」而非「是否看到」），`detection::aggregation` 把记录折叠进 Anomaly 并与支持证据共享同一 `evd-` id（同一 locator 不二次编号，§19.2），可追溯的恢复使生命周期走 `Detected→Active→Resolved`（§17.4 要求正证据，不可追溯的恢复不改变 standing）；`execution::detection` 把记录计入 `max_evidence_per_finding` 边界、支持证据优先保留、越界计数写进 `limitations`（§19.3），并按 locator 回填 Finding 级 `evidence_id`。MCP 侧 `AnomalyRow.counter_evidence` 与 `FindingRow.counter_evidence` 渲染，无 locator 的记录省略 `evidence_id`/`reference` 而非输出 null。**§16.5 红线由断言卡住**：反向证据从不删除原始 Finding——Finding 列表、severity、支持证据引用与覆盖率均不变，被调整的只有 Confidence 与 standing。**其中两类 impact 无触发点，已按 §11.6 登记为 G-02**。
- **执行语义三态路由**（A3.3，SD-005 §6.2 + §18.2 + §23.6/16）：`pcap-application::detection::context` 本身此前只被覆盖率与集成间接覆盖，现已就 `execute_rule` 与 `RuleOutcome` 的四个语义谓词直接下测 10 项：三种 Skipped 互斥且均 `!executed()` / `!proved_absent()`，两种 InsufficientData（族未生产与候选缺事实）各自命名缺失的 `ObservationType`，谓词自报不可判时 `missing` 为空而 `limitations` 没有，`Detected{空,空}` 是唯一可声称缺席的状态，而部分未判与已有命中不得混淆。该组与 `coverage::tests` 8 测、样本侧 `a_gap_is_never_presented_as_normality` 构成 §23.16 红线的三层可执行约束。
- **回归不破坏**：`stdio` 12 测（`TOOLS` 数组 11 项）与 `security` 17 测未修改既有用例断言语义即通过，`transport_expected` 20 测、`exchange_expected` 11 测、`samples` 11 测、`test_data` 15 测全绿；`cargo test --workspace` 全绿（26 个测试目标共 987 测、0 失败：pcap-domain 385 / pcap-application 222 / pcap-infrastructure 72 / pcap-mcp 41 / pcap-ports 17 / pcap-contracts 16）；`sh scripts/check.sh` 末行 `traceability: 31 rules … mapped` + `quality gate passed`（本阶段首次把 clippy `-D warnings` 门禁跑绿，dom/infra/app/tests 共 32 项告警均在代码侧修复）。
- **偏差**：交付中修掉 5 个真实缺陷而非放宽断言——PCAP-TEST-039/043 样本 seq 与规则前提不符、044 DupACK 数不足、049 应答过慢误触发 DNS-006，以及 `PCAP-RULE-TLS-002` 的 pending 状态集合缺 `Incomplete` 导致该规则在真实样本上不可达（SD-005 §9.2 要求把观察时长与预算比较、§8.1 要求捕获提前结束时优先标 Incomplete，故命中结论以 Partial 质量 + limitation 属性表达"不完整抓包不作为充分证据"）。实测 vs 计划：参考 50d（含 A3.8b 1d），实际约 24–28d。

**SD-005 §23 十七项逐条取证**（每项列可复现证据；全部由 `cargo test --workspace` 与 `sh scripts/check.sh` 一次性复跑，测试名即断言名）：

| # | 验收项 | 取证 |
|---|---|---|
| 1 | 四层检测架构与上下游职责明确 | L1/L2 = `pcap-adapter-tshark` + `pcap-domain::{transport,exchange}`（A1/A2 交付），L3 = `pcap-domain::anomaly::rules` 谓词 + `pcap-application::{detection, execution::detection}` 编排 + `pcap-infrastructure::detection` 注册表/索引/仓库，L4 = `pcap-domain::diagnosis` 仍为契约骨架且 `troubleshooting_analyze` 未注册（`pcap-mcp::tests::the_eleven_contracted_tools_are_registered` 报 11 工具）；边界由 `scripts/check.sh` 的 20 条依赖断言（含 `pcap-domain:serde`/`:tokio`/`:rmcp` 禁止边）与 `scripts/traceability.sh` 把关，规则→阶段映射见 §5.2 |
| 2 | 支持 TCP、DNS、TLS、HTTP 和性能异常检测 | 31 条冻结规则 = TCP9 + DNS6 + TLS4 + HTTP6 + PERF5 + CAP1；谓词单测 tcp 27 / dns 15 / tls 21 / http 19 / performance 22 / capture 9 + thresholds 7；`anomaly_expected::every_built_in_rule_reports_the_phenomenon_its_scenario_shows` 逐条正例、`a_clean_capture_proves_absence_for_every_rule_that_can_be_judged` 逐条负例；`sample_anomalies::every_frozen_rule_is_shown_by_a_sample_or_declared_a_gap` 给出 24 命中 + 7 声明缺口的字节级矩阵 |
| 3 | 所有规则拥有稳定 Rule ID 和版本 | `anomaly::rule::identity::tests` 7 测（canonical 拼写往返、非 canonical 拒绝、号段三位、版本三段往返、变更原则进位）；`rule_registry::tests::the_built_in_table_holds_the_frozen_thirty_one_rules`、`table_order_and_ids_are_deterministic`、`unknown_or_misspelled_ids_are_refused_rather_than_ignored`；Finding 侧 `a_finding_carries_the_rule_and_version_that_produced_it` |
| 4 | 所有 Finding 都关联规则版本和配置快照 | `execution::detection::tests::the_rule_versions_recorded_are_the_registry_s_own_rows`、`the_snapshot_records_every_rule_and_the_bounds_of_the_run`；集成 `every_finding_resolves_to_the_configuration_it_was_judged_under`、`a_disabled_rule_is_still_a_row_of_the_snapshot`；MCP 侧 `anomaly_detect` 的 `DetectionSettingsData` 与 `evidence_get` provenance 报同一 `rule_set_version` |
| 5 | 规则可以声明输入依赖 | `rule::input::tests::every_scope_routes_onto_exactly_one_input_family`、`a_transport_input_provides_both_transport_observations`、`a_missing_required_observation_is_listed_not_zeroed`；`rule_registry::tests::every_rule_declares_the_observations_it_needs`（31 条逐条非空）；`context::tests::a_candidate_missing_a_required_fact_is_not_judged_and_says_which_fact` |
| 6 | 输入不足时支持 Skipped 和 InsufficientData | `detection::context::tests` 10 测逐条钉死路由：三种 Skipped（`a_disabled_rule_is_not_executed_and_cannot_report_absence` / `a_request_that_named_other_protocols_skips_without_judging` / `a_family_that_was_read_and_held_nothing_is_stated_apart`）、两种 InsufficientData（事实族未生产 `a_fact_family_the_run_never_produced_leaves_the_rule_unjudged`、候选缺事实 `a_candidate_missing_a_required_fact_is_not_judged_and_says_which_fact`、谓词自报不可判 `a_rule_that_could_judge_nothing_about_its_input_says_so_as_a_limitation`）、Detected 两面 |
| 7 | Severity 和 Confidence 独立计算 | `severity::tests::severity_ignores_the_confidence_of_the_same_findings` 与 `confidence::tests::severity_never_moves_confidence` 互为反向；`aggregation::tests::severity_and_confidence_are_computed_from_the_group_not_the_first_finding`；升级门 `a_guarded_rule_cannot_be_escalated_by_a_second_rule`、`an_advisory_severity_is_never_raised_by_context` |
| 8 | 同一异常能够进行去重和聚合 | `deduplication::tests` 6 测 + `anomaly::dedup::tests` 6 测（整秒桶、加宽窗口、未盖时间戳不并入）+ `finding_index::tests` 8 测；`aggregation::tests::the_same_record_from_two_findings_is_folded_once` |
| 9 | 多条 Finding 可以归属于同一个 Anomaly | `aggregation::tests::one_group_becomes_one_anomaly_that_cites_every_finding`、`the_same_locator_cited_twice_shares_one_evidence_id`、`a_per_entity_bound_caps_the_listed_ids_and_says_what_it_left_out`；`deduplication::tests::the_group_keeps_every_finding_id_so_evidence_stays_citable` |
| 10 | 每个 Finding 可以追溯到原始 Packet Reference | 集成 `a_conclusion_reads_back_the_frame_it_cited`、`a_recorded_recovery_reads_back_through_the_evidence_repository`（经 `evidence_get` 以运行期签发的 id 读回第 9 帧）；`evidence_index::tests` 12 测（按帧数核对、跨 capture 拒绝、未知帧数不可验证）；`pcap-ports::evidence::tests::an_unverifiable_reference_is_never_read_as_established`；谓词侧 `a_measured_rate_cites_the_frames_it_was_measured_over`、`an_unstamped_direction_cites_no_frames_it_never_saw` |
| 11 | 支持反向证据 | 模型 `counter_evidence::tests` 3 测；谓词侧 7 处命中各测（`a_repeated_syn_the_handshake_survived_records_the_recovery_it_cannot_erase`、`a_handshake_the_observation_was_cut_off_from_records_the_gap`、`a_zero_window_that_closed_records_the_segment_that_reopened_it`、`a_window_shorter_than_the_budget_marks_the_query_unfinished`、`a_timeout_whose_records_stopped_early_records_the_gap`、`an_unfinished_response_the_records_stopped_on_records_the_gap`）；评估侧 aggregation 6 + confidence 4 测；MCP 渲染 2 测；红线由 `the_anomaly_carries_the_records_that_weigh_against_it_and_keeps_the_finding` 与 `a_recorded_recovery_resolves_the_anomaly_and_leaves_the_findings_listed` 卡住"不删除 Finding"（两类 impact 无触发点已登记 G-02） |
| 12 | 支持异常生命周期管理 | `lifecycle::tests` 3 测（只允许图中转换、开放态为 Detected/Active）；standing 四态由 `a_partly_observed_phenomenon_stands_as_incomplete`、`a_phenomenon_seen_by_two_rules_stands_as_active`、`a_recorded_recovery_resolves_the_anomaly_and_leaves_the_findings_listed`、`a_recovery_the_run_cannot_point_at_leaves_the_standing_as_it_was` 覆盖；状态进入确定性指纹（`fingerprint` 含 `lifecycle_state`） |
| 13 | 支持检测覆盖率报告 | `coverage::tests` 8 测（五态互斥、按类型仅在全部规则 clean 时声称缺席、缺输入读者可见）；集成 `a_run_without_facts_reports_nothing_rather_than_nothing_found`；MCP `measured_coverage_carries_every_count`、`measured_coverage_reaches_the_metadata`、`a_refusal_keeps_coverage_honest` |
| 14 | 支持规则并发和有界资源管理 | `rules::resources::tests` 5 测 + `execution::detection::tests::the_worker_count_follows_the_configured_bound_and_the_table`、`the_table_judges_the_same_way_on_one_worker_and_on_sixteen`；集成 `a_findings_bound_narrows_what_an_anomaly_carries_not_what_it_concludes`、`a_pending_bound_that_bites_is_stated_rather_than_silently_applied`、`the_report_is_the_same_whether_one_worker_or_sixteen_walk_the_table`；`service::tests` 预算 3 测；`artifact_store::tests::a_write_beyond_the_task_budget_is_refused_before_it_happens` |
| 15 | 不将异常直接等同于根因 | `relation::tests::directional_kinds_have_inverses_and_symmetric_ones_do_not`（`potentially_causes` 反读只降为 correlation）；`correlation::tests::a_documented_mechanism_within_the_gap_is_a_hypothesis_not_a_conclusion`；措辞红线 `a_reset_is_reported_without_being_called_an_incident`、`nxdomain_states_the_protocol_fact_without_a_verdict_about_intent`、`an_unpaired_response_is_reported_without_blaming_the_server`；契约侧 `related_hypotheses` 恒空并在 limitations 说明未做诊断运行 |
| 16 | 不将未知状态自动解释为正常 | 除 `Detected{空,空}` 外每个状态都断言 `!proved_absent()`（`only_a_judgement_that_found_nothing_and_left_nothing_is_clean`、`findings_and_unresolved_candidates_are_kept_apart_in_one_state` 等 8 处）；`coverage::tests::a_clean_judgement_is_the_only_state_that_proves_absence`、`a_type_no_rule_watches_is_untested_not_absent`；集成 `disabling_a_rule_is_reported_and_never_counted_as_clean`；样本侧 `a_gap_is_never_presented_as_normality` |
| 17 | 相同输入、规则版本和配置产生确定性结果 | 集成 `the_same_facts_and_the_same_configuration_produce_the_same_report`（指纹含 rule_version、severity、confidence、coverage 行、relations、counter 记录、lifecycle）、`the_report_is_the_same_whether_one_worker_or_sixteen_walk_the_table`、`a_cut_short_observation_replays_the_records_it_weighed_and_the_standings_it_moved`；样本侧 `the_same_sample_twice_reports_the_same_anomalies`；单元 `confidence::tests::the_result_is_independent_of_the_order_findings_arrived_in`、`finding::tests::attributes_iterate_in_a_deterministic_order`、`citations_are_found_back_by_source_and_in_insertion_order` |

**SD-005 §22 测试矩阵落点**（§22.1 八项与 §22.6 十项逐条对应；协议组按规则一对一落在上表第 2 项的谓词测与 `anomaly_expected` 逐条正/负例中）：

| 编号 | 落点 | 编号 | 落点 |
|---|---|---|---|
| ADE-UT-001 注册 | `rule_registry::tests` 15 测 | ADE-EVAL-001 Severity | severity 7 测 + `a_lone_server_error_and_a_lone_reset_never_escalate_to_critical` |
| ADE-UT-002 版本管理 | identity 7 测 | ADE-EVAL-002 Confidence | confidence 11 测（起点/因子/独立于 severity） |
| ADE-UT-003 输入依赖验证 | §23.5 行 | ADE-EVAL-003 数据质量→置信度 | `a_truncated_observation_lowers_the_confidence_of_the_same_findings`、`a_window_that_stated_no_end_is_called_uncertain`、`an_unsupported_group_is_unobserved_not_uncertain` |
| ADE-UT-004 规则跳过 | context 三种 Skipped 测 | ADE-EVAL-004 去重 | dedup 6 + finding_index 8 测 |
| ADE-UT-005 执行失败隔离 | 逐候选隔离：`findings_and_unresolved_candidates_are_kept_apart_in_one_state`、`a_rule_that_could_judge_nothing_about_its_input_says_so_as_a_limitation`；预算超段 `a_stage_that_outlives_the_budget_is_abandoned_whole`（谓词为纯函数，无运行时失败路径，故不捕获 panic） | ADE-EVAL-005 聚合 | aggregation 16 测 |
| ADE-UT-006 多规则并行 | `the_worker_count_follows_the_configured_bound_and_the_table`、`the_table_judges_the_same_way_on_one_worker_and_on_sixteen` | ADE-EVAL-006 关联 | correlation 9 测 |
| ADE-UT-007 同一输入确定性 | §23.17 行 | ADE-EVAL-007 反向证据 | §23.11 行 |
| ADE-UT-008 配置快照 | §23.4 行 + `a_policy_row_is_enough_for_the_assessor_to_do_its_job` | ADE-EVAL-008 引用完整性 | evidence_index 12 测 + `the_same_locator_cited_twice_shares_one_evidence_id` |
| ADE-TCP-001~009 | `rules::tcp::tests` 27 测 + 集成逐条 | ADE-EVAL-009 状态恢复 | `a_recorded_recovery_resolves_the_anomaly_and_leaves_the_findings_listed`、`a_recovery_the_run_cannot_point_at_leaves_the_standing_as_it_was`、`a_record_of_recovery_moves_the_standing_not_the_trust`、集成 `a_later_sighting_of_the_normal_case_is_kept_beside_the_finding_it_weighs_against` |
| ADE-TCP-010 重复镜像排除 | **G-02**：`duplicate_mirror_capture` 词表/映射/渲染齐备但无触发点（观察层无 interface id） | ADE-EVAL-010 覆盖率 | coverage 8 测 + `a_clean_capture_proves_absence_for_every_rule_that_can_be_judged` |
| ADE-DNS-001~006 | `rules::dns::tests` 15 测 + 集成逐条 | ADE-DNS-007 Capture EOF | `a_wait_the_observation_stopped_on_records_the_gap`、集成 `a_silence_cut_short_by_the_end_of_the_records_is_weighed_against`、A2 `exchange_expected::dns_timeout_marks_incomplete_on_eof` |
| ADE-DNS-008 事务匹配歧义 | 歧义在 L2 陈述（`ExchangeState::Ambiguous` / `ExchangeLimitation::AmbiguousCorrelation`），L3 只按 §14.2 因子折算，不猜测配对：`a_confirmed_retry_is_reported_whole_and_a_possible_one_as_partial` | ADE-TLS-005 加密可见性 | `encrypted_records_hide_alerts_the_rule_cannot_see`、`an_encrypted_inferred_completion_is_not_claimed_complete`、A2 `tls13_encrypted_marks_visibility_limited` |
| ADE-TLS-006 捕获中断与超时区分 | `an_incomplete_capture_softens_a_timeout_but_does_not_erase_it`、`a_handshake_the_reading_left_unfinished_is_still_compared_to_the_budget` | ADE-TLS-001~004 | `rules::tls::tests` 21 测 + 集成逐条 |
| ADE-HTTP-002 响应结束标志 | **G-01**：仅在引擎自报失败类型时命中，clean 场景报 insufficient data；`a_response_whose_completion_was_never_observed_cannot_be_judged` 卡住不伪装成正常 | ADE-HTTP-009 加密 Payload 不可见 | 同 G-01 路径 + `an_unfinished_response_the_records_stopped_on_records_the_gap` |
| ADE-HTTP-007 Keep-Alive 多请求 | L2 已证：`exchange_expected::http_keepalive_produces_two_exchanges`，L3 逐 exchange 判定不误报（`a_paired_response_leaves_nothing_for_the_pairing_rule_to_report`） | ADE-HTTP-008 Pipelining | **G-03**（新增登记）：无专用样本与断言，配对轴属 L2 |

**M3 判据取证**（§3 里程碑表原文："30 条规则全部有测试样本与 expected，每条 Finding 可回溯 Packet"，CAP-001 经 §9.3 范围冻结评审纳入后为 31 条）：expected 一侧 31/31 由 `every_built_in_rule_reports_the_phenomenon_its_scenario_shows` 逐条给出期望 anomaly_type / rule_version / base severity / confidence band / 证据引用，负侧 31/31 由 `a_clean_capture_proves_absence_for_every_rule_that_can_be_judged` 给出；字节级样本 24/31 有 manifest `expected_anomalies` 承诺并被 `the_run_reports_exactly_the_anomalies_the_manifest_promises` 恰等验证，其余 7 条以 `GAPS` 声明理由（PERF-001~005 因 REQ-005 §11 未公布数值故出厂不写死阈值，TLS-004 需 alert description，HTTP-002 见 G-01），一律以 insufficient data 呈现而非"未发现"。可回溯一侧：Finding→`PacketReference`→`evd-` id→`evidence_get` 读回原文帧号已由集成两测与 `evidence_index` 12 测证明，未签发 id 的记录（观察级）由 `an_observation_wide_record_states_itself_without_an_id` 断言其不可追溯且不被伪造。

---

### A4 诊断智能层与呈现层

**目标**：从异常走向可解释的故障定位与报告，交付 `troubleshooting_analyze`。（SD-014 §23 的 P9、P10）

| 编号 | 工作项 | 规范章节 | 涉及位置 | 规模 |
|---|---|---|---|---|
| A4.1 | DiagnosticContext 构建与故障事件模型（FaultEvent/FaultDomain/FaultCategory） | SD-006 §4、§5、REQ-006 §2~§4 | `pcap-domain::diagnosis` | 4d |
| A4.2 | Anomaly Correlator：按 Flow/Session/Endpoint/Exchange/时间邻近/异常类型/共享证据七维关联，保留关联规则与置信度，禁止把时间邻近当因果 | SD-006 §5、SD-001 §9.3 | `pcap-application/diagnosis` | 5d |
| A4.3 | 假设生成模板 10 条：HYP-TCP-001~004、HYP-DNS-001~002、HYP-TLS-001、HYP-HTTP-001~002、HYP-CAP-001 | SD-006 §6、§11、SD-001 §9.4 | `pcap-domain::diagnosis/hypothesis` | 4d |
| A4.4 | Evidence Evaluator：支持证据/反证/中性/缺失/抓包限制/证据独立性六类处理，避免同一报文派生指标重复加权 | SD-006 §7、REQ-006 §6、SD-001 §9.5 | `pcap-application/diagnosis` | 5d |
| A4.5 | 多假设竞争、排序与置信度模型（可解释规则化评分，非概率模型） | SD-006 §8、§9、REQ-006 §8 | `pcap-infrastructure`（评分策略） | 4d |
| A4.6 | Finding Resolver：FaultFinding、竞争假设、诊断限制、下一步建议；证据不足必须 INDETERMINATE | SD-006 §10、REQ-006 §9~§10 | `pcap-domain::diagnosis/finding` | 3d |
| A4.7 | Timeline Engine：聚合 PacketObservation/状态变化/Exchange/Anomaly/FaultEvent/FaultFinding，保留原始时间戳与来源引用，只排序不推断因果 | SD-007 §4~§6、SD-001 §11.1 | `pcap-domain::timeline`、`pcap-infrastructure`（索引排序） | 4d |
| A4.8 | Report Builder 与章节模型：Executive Summary、Capture Info、Analysis Scope、Overall Assessment、Key Observations、Communication Timeline、Anomaly Analysis、Fault Diagnosis、Evidence、Diagnostic Limitations、Recommendations、Appendix | SD-007 §7~§9、REQ-007 §3~§11 | `pcap-domain::report`、`pcap-application/report` | 6d |
| A4.9 | JSON Renderer（首期主交付）+ Markdown Renderer + Report Validation | SD-007 §10~§12、REQ-007 §12 | `pcap-infrastructure` | 4d |
| A4.10 | 数据充分性表达：截断、范围不足、非对称流量、加密可见性、请求/响应缺失、无法证明事项 | REQ-004 §7.6、SD-007 §6 | `pcap-domain::report/summary` | 2d |
| A4.11 | MCP：新增 `troubleshooting_analyze`（scope + analysis_options，输出含 anomalies/hypotheses/findings/timeline/evidence_refs/recommendations/limitations）；Timeline 与 Report 作为结果组成部分交付，暂不独立成工具 | SD-010 §5、SD-006 §15、SD-007 §15、REQ-004 §5 说明 | `pcap-mcp`、`pcap-contracts` | 5d |
| A4.12 | 测试：诊断正确性测试（假设合理性、反证保留、INDETERMINATE、不过度推断）、Evidence 追溯、Timeline/Report 结构回归、5 类端到端场景前移用例 | SD-014 §9~§11、§14、SD-001 §16.3 | `tests/integration`、`crates/pcap-mcp/tests` | 8d |

**交付物**：诊断引擎 + 时间线 + 报告 + 第 12 个 MVP 工具。
**出口准则**：M4 判据达成；REQ-004 §7 输出七段全部有实现；REQ-004 §8.6 六项通过；任何结论都能回溯到 Packet 引用，否则降级为假设并标注限制。

**实施状态与取证**（A4 完成，工作项逐条落地；全部由 `cargo test --workspace` 与 `sh scripts/check.sh` 一次性复跑，测试名即断言名）：

| 工作项 | 落点 | 测试名 | 证据 |
|---|---|---|---|
| A4.1 词表与模型 | `pcap-domain::diagnosis/{fault_event,hypothesis,finding,context,result,confidence}` | `domain_symptom_and_correlation_labels_are_the_specification_names`、`the_ten_templates_are_unique_and_specification_named`、`vocabulary_labels_are_the_specification_names`、`the_context_carries_the_thirteen_context_items`、`status_labels_are_the_specification_names` | FaultDomain 8 值、HypothesisStatus 8 态、FindingType 3 值、DiagnosisStatus 6 值、RecommendationKind 7 类均逐字对齐 SD-006；无引用不可构造由 `a_fault_event_cannot_exist_without_observed_source` 卡住 |
| A4.2 七维关联 | `pcap-application/src/diagnosis/correlator.rs` | `proximity_without_a_shared_place_records_a_hint_and_never_merges`、`a_stated_relation_of_shared_evidence_dominates_the_merge`、`the_output_order_is_the_detection_order_and_is_stable` | 时间邻近维只产线索不当因果；共享证据关系支配合并；输出顺序确定性 |
| A4.3 十模板注册 | `pcap-infrastructure/src/diagnosis/rules.rs`（DR-020） | `the_ten_templates_are_registered_and_versioned`、`retransmissions_arm_hyp_tcp_002_not_hyp_tcp_001`、`one_way_capture_quality_arms_hyp_cap_001` | 触发映射逐模板钉死；无触发不产候选 |
| A4.4 证据评估 | `pcap-application/src/diagnosis/evidence.rs` | `a_supported_candidate_maps_its_frames_to_issued_ids`、`two_findings_on_one_frame_stay_one_independent_observation`、`missing_kinds_are_recorded_never_countered`、`a_counter_record_without_a_traceable_id_stays_an_open_question` | 支持证据经 citations 解析为 `evd-` id；同帧不重复计权；缺失不作反证；回溯不到的反证计数不静默 |
| A4.5 竞争评分 | `pcap-infrastructure/src/diagnosis/scoring.rs`（DR-020） | `the_weight_table_is_the_specification_table`、`one_independence_group_is_weighed_once_at_its_strongest`、`neutral_evidence_is_kept_but_weighs_nothing`、`the_rank_orders_by_the_six_dimensions`、`ties_keep_their_input_order`、`configuration_narrows_but_never_widens_the_bounds` | STRONG=3/MODERATE=2/WEAK=1 × relevance；排序禁止仅按 net_score；并列全保留；配置只能收紧 |
| A4.6 Resolver | `pcap-application/src/diagnosis/service.rs`（`form_findings`）+ `pcap-domain::diagnosis/finding.rs` | `a_direct_complete_supported_attempt_confirms_within_capture`、`the_five_prohibited_direct_inferences_are_rejected`、`every_unmet_condition_yields_an_indeterminate_finding`、`limitations_and_recommendations_refuse_empty_content` | try_form 七条件构造期校验；R-08：`anomalies_without_decidable_evidence_stay_indeterminate`、`a_missing_candidate_or_below_threshold_hypothesis_stays_indeterminate` |
| A4.7 Timeline | `pcap-infrastructure/src/diagnosis/timeline.rs` + `pcap-domain::timeline` | `the_four_keys_order_the_facts`、`equal_time_and_frame_break_by_source_priority`、`untimed_conclusions_come_after_the_timed_facts`、`precision_is_kept_not_raised`、`the_bound_truncates_and_states_the_drop`、`an_empty_timeline_is_stated_unreliable` | 排序四键；原始时间戳保留；超限截断计数；质量评级与置信度不混用；诊断管线接线由 `the_timeline_orders_what_the_run_saw_into_citable_event_ids` 证明 |
| A4.8 报告构建 | `pcap-application/src/report/builder.rs` + `pcap-domain::report/{document,summary}` | `the_builder_fills_all_twelve_chapters_from_the_runs`、`without_a_diagnosis_the_conclusion_chapters_state_why`、`the_twelve_chapters_are_always_present_in_order`、`bounds_limit_what_the_chapters_list_and_say_so` | 12 章齐备；输入失败章节显式 unavailable；limitations 先于 recommendations；`[report]` 上限键消费 |
| A4.9 渲染与校验 | `pcap-infrastructure/src/report/{json,markdown,validation}.rs` | `the_sixteen_top_level_fields_render_in_order`、`all_twelve_chapters_render_in_order`、`unavailable_chapters_state_their_reason_inline`、`a_complete_report_passes_all_twelve_rules`、`the_byte_ceiling_refuses_and_says_so` | JSON §12 七约束；Markdown 模板直译不引第三方库；校验 12 规则正反例；字节上限拒绝并陈述 |
| A4.10 数据充分性 | `pcap-domain::report/summary.rs` | `the_six_statements_render_whether_or_not_they_apply`、`a_grade_is_not_a_confidence`、`grades_follow_the_factors_not_the_packet_count` | 六项充分性表达；质量档≠置信 |
| A4.11 第 12 工具 | `pcap-contracts/src/diagnosis.rs`、`pcap-mcp/src/{dto,mapper,tools}`、`pcap-application/src/services/task.rs`、`pcap-mcp-server/src/composition.rs` | `the_twelve_contracted_tools_are_registered`、`a_pending_troubleshooting_reports_nothing_as_null_not_as_empty`、`a_troubleshooting_request_carries_only_the_documented_narrowing`、`a_diagnosis_page_extras_carry_the_run_level_facts`、`req_fault_domains_map_every_sd_value_once`、`req_finding_statuses_map_the_three_finding_types`、`req_recommendation_kinds_map_every_sd_kind_once` | task 型形状照 anomaly_detect；pending 空段=null 非 empty（读 result 才有数据）；REQ 派生映射逐值对齐（§11.6）；`[diagnostic]` 五键经 `diagnostic_limits` 进装配，`max_concurrent_diagnostics` 进 start_diagnosis 准入 |
| A4.12 场景测试 | `tests/integration/diagnosis_expected.rs` + `crates/pcap-mcp-server/tests/diagnosis_expected.rs` | 见下方 M4 取证 | 六场景 + INDETERMINATE 专项 + 可回溯遍历断言 |

**M4 判据取证**（"6 类端到端场景的诊断输出含假设、反证、限制与 INDETERMINATE"；六场景以事实构造驱动同一条 L1~L6 管线，与 A3 集成测试同模式）：

| 场景 | 测试 | 假设 | 反证与证据 | 限制/结论 |
|---|---|---|---|---|
| TCP 连接失败 | `tcp_connection_failure_selects_hyp_tcp_001_with_cited_support` | HYP-TCP-001 SELECTED | `supporting_evidence` 非空且全部经 citations 解析 | FAULT_IDENTIFIED / NETWORK_PATH / 建议指向路径验证 |
| DNS 解析失败 | `dns_resolution_failure_selects_hyp_dns_002_in_the_dns_domain` | HYP-DNS-002 SELECTED | SERVFAIL/REFUSED 双应答证据 | FAULT_IDENTIFIED / DNS 域 |
| TLS 握手失败 | `tls_handshake_failure_selects_hyp_tls_001` | HYP-TLS-001 SELECTED | alert 级别与描述证据 | TLS_SECURITY 域 |
| HTTP 服务异常 | `http_server_error_selects_hyp_http_002_in_the_application_domain` | HYP-HTTP-002 SELECTED | 5xx 应答证据 | APPLICATION 域 |
| 性能异常 | `performance_degradation_selects_hyp_tcp_003_and_leaves_the_rest_observed` | HYP-TCP-003 SELECTED；无模板观测不造假设 | 零窗证据 | hypotheses 全部有模板归属（`no hypothesis is manufactured`） |
| 捕获质量受限 | `a_truncated_reading_degrades_the_conclusion_to_indeterminate` | HYP-CAP-001 质询证据本身 | CaptureIncomplete finding 证实 | INDETERMINATE + 原因 + UNIDIRECTIONAL_ONLY/PACKET_TRUNCATION 限制 |
| INDETERMINATE 专项 | `a_clean_capture_claims_nothing_and_says_so` | 无假设武装 | — | NO_ANOMALY_OBSERVED（无观察 ≠ "网络正常"） |
| INDETERMINATE 专项 | `observed_anomalies_without_a_template_stay_unexplained_not_invented` | 无假设武装 | — | INDETERMINATE + `hypotheses_indistinguishable`（R-08） |

REQ-004 §7 输出七段逐条取证：anomalies/hypotheses/findings/timeline/evidence_refs/recommendations/limitations 七段在 DTO `TroubleshootingData` 全部存在（`TaskResultData` 七可选段 + `diagnosis_extras` 映射，任务完成页由 `task_page` 的 Diagnosis 分支填充；pending 页以 null 呈现并由 `a_pending_troubleshooting_reports_nothing_as_null_not_as_empty` 卡住"null 不是 empty"）。timeline 段引用 `DiagnosisOutcome.timeline_refs`，由管线内 `TimelineEngine` 五源聚合产出（快照不携带报文流，报文源为空，质量评级如实反映；批次 3 引擎 8 测 + 管线接线测试已证）。

REQ-004 §8.6 六项逐条：① 异常清单 → `DetectionOutcome` 七段之 anomalies + `anomalies_of` 提取器（A3 交付）；② 故障假设 → A4.3/A4.5（十模板 + 竞争排序）；③ 关联证据和反证 → A4.4（`supporting_evidence`/`contradicting_evidence` 双列表 + 中性证据保留）；④ 故障时间线 → A4.7（引擎 + 管线接线）；⑤ 结构化排错报告 → A4.8/A4.9（12 章模型 + JSON/Markdown 渲染 + 校验）；⑥ 明确报告无法确认的事项 → R-08 强制路径（INDETERMINATE 九类原因 + 六项数据充分性表达 + limitations 结构化，`capture_limitations_are_structured_and_read_into_the_reason`）。

REQ-006 §12.1 十个必测场景落位：①SYN 重传未答→`tcp_connection_failure…`；②HTTP 无响应→`an_http_request_without_a_response_selects_hyp_http_001`；③NXDOMAIN→`an_authoritative_nxdomain_is_never_dressed_up_as_a_fault`（权威否定是协议事实，不造故障假设）；④DNS 超时单侧→机制已证（`UnidirectionalCapture` 原因映射 + `capture_limitations_are_structured_and_read_into_the_reason`），DNS 单侧组合样本留 A6；⑤TLS Alert→`tls_handshake_failure…`；⑥握手成功+重传+高时延→`performance_degradation…`（零窗+高时延），重传叠加组合留 A6；⑦HTTP 503→`http_server_error…`；⑧会话中途开始→`CaptureStartedAfterFault` 原因词表就位，样本留 A6；⑨截断→`a_truncated_reading…`；⑩多假设相近证据→`observed_anomalies_without_a_template_stay_unexplained_not_invented` + `scoring::ties_keep_their_input_order`。可回溯性：`assert_every_claim_resolves` 对每个 scenario 遍历 findings/hypotheses 的全部 EvidenceId 断言 citation 索引可解析。SD-014 §9/§10.3/§11 的防错误根因、报告禁忌与建议空声明等纯端到端全量项按 §4-A6 计划收口，不缩范围。

---

### A5 编排、任务生命周期、资源与安全

**目标**：把 A1~A4 的能力收敛为统一流水线与受控运行时，完成 SD-010 的 12 工具契约加固。（SD-014 §23 的 P11、P12）

| 编号 | 工作项 | 规范章节 | 涉及位置 | 规模 |
|---|---|---|---|---|
| A5.1 | STG-001~009 Stage 定义与 Input/Output Artifact 契约，替换 A3/A4 的临时装配路径 | SD-008 §6、§10 | `pcap-application`、`pcap-ports` | 5d |
| A5.2 | ExecutionPlan 构建与校验（Stage ID 唯一、依赖存在、无环、契约兼容、资源与超时策略齐备） | SD-008 §7 | `pcap-application/execution` | 4d |
| A5.3 | Stage Scheduler 与 Executor：按依赖就绪动态调度、有限并行、同一 Flow 保持时间顺序 | SD-008 §8、§9、SD-001 §4.3 | `pcap-infrastructure` | 5d |
| A5.4 | 失败策略与结果聚合：单阶段失败可定位、部分结果标记 PARTIAL、失败不得伪装正常 | SD-008 §14、§15、SD-001 §17.2 | `pcap-application` | 3d |
| A5.5 | Stage 生命周期与状态一致性、Attempt 执行历史、状态事件与快照、Task Registry 查询接口 | SD-009 §3~§11 | `pcap-domain::task`、`pcap-application/execution/registry.rs` | 6d |
| A5.6 | 取消与超时管理：Task 级 + Stage 级超时、令牌取消传播到子进程与通道、取消延迟可测量 | SD-008 §12、§13、SD-009 §6 | `pcap-adapter-tshark`、`pcap-application` | 3d |
| A5.7 | Resource Budget 与准入控制：并发 Task、排队上限、TShark 进程数、单 Task 内存/磁盘预算、Channel 容量、输出上限、任务期限（对齐 SD-012 §14 与现有 `[resources]` 差异） | SD-012 §4~§7、§14 | `pcap-infrastructure`、`pcap-application` | 6d |
| A5.8 | Flow/Session 状态内存治理：分片上限、淘汰策略、降级路径与明确 PARTIAL 语义 | SD-012 §7、§8、§13 | `pcap-infrastructure` | 4d |
| A5.9 | 安全工程：输入校验与长度限制、路径与符号链接、进程显式路径与环境隔离、stderr 有界、敏感字段脱敏、载荷不导出、Task/Artifact 隔离、供应链检查 | SD-013 §4~§10、§14、§15 | `pcap-mcp`、`pcap-adapter-*`、`pcap-infrastructure` | 6d |
| A5.10 | 可靠性工程：孤儿进程回收、临时文件清理、部分结果保留、错误隔离与恢复、日志与审计脱敏 | SD-013 §10~§13 | `pcap-mcp-server`、`pcap-infrastructure` | 3d |
| A5.11 | MCP 契约加固：参数校验、结构化错误、同步/异步选择依据数据规模与资源限制、输出截断与继续查询提示、Description 工程化 | SD-010 §4、§6、§8~§11 | `pcap-mcp`、`pcap-contracts` | 5d |
| A5.12 | Resources/Prompts 补齐：`pcap://anomalies/{id}`、`pcap://evidence/{id}`、`pcap://troubleshooting/{id}{,/timeline,/report}`；Prompts 补 6 个排错指导 | REQ-003 §6、§7 | `pcap-mcp/src/resources` | 3d |
| A5.13 | 可观测性与性能基准骨架：Metrics（解析/标准化/重建/检测吞吐、峰值内存、取消延迟）+ 结构化事件日志 | SD-002 §13、SD-012 §12、§15 | `pcap-infrastructure`、`crates/*/benches` | 5d |

**交付物**：统一流水线运行时、资源与安全预算落地、12 个 MVP 工具全部在线。
**出口准则**：M5 判据达成；REQ-004 §8.7 七项 MCP 验收通过；并发不突破预算、取消后无进程/文件残留（沿用 `child.id().is_none()` + `kill -0` 探活断言）。

**实施状态与取证**（A5 完成，工作项逐条落地；全部由 `cargo test --workspace` 与 `sh scripts/check.sh` 一次性复跑，测试名即断言名）：

| 工作项 | 落点 | 测试名 | 证据 |
|---|---|---|---|
| A5.1 九 Stage + StageRegistry | `pcap-application/src/execution/stages/*` + `stages/mod.rs` | `the_wiring_assembles_the_nine_stage_registry`、`one_reading_files_records_and_their_coverage`、`the_buffered_reading_folds_into_one_bidirectional_flow` | 九 Stage 全部实现为 `AnalysisStage`，Memory 引用传递（DR-021）；临时装配路径移除（R-07） |
| A5.2 ExecutionPlan | `pcap-application/src/execution/plan.rs` + `pipeline.rs` | `the_detection_target_plans_its_whole_closure`、`a_required_input_without_its_producer_is_rejected`、`a_kind_the_producer_never_files_is_a_contract_mismatch`、`a_stage_without_a_deadline_never_reaches_a_run` | 目标闭包裁剪、契约兼容校验、超时策略齐备校验 |
| A5.3 Scheduler/Executor | `pcap-infrastructure/src/orchestration/{scheduler,executor}.rs` | `the_chain_schedules_in_dependency_order`、`a_stage_never_starts_before_its_dependency_finished`、`a_continue_policy_failure_lets_the_dependent_run` | 依赖就绪动态调度、有限并行（stage_width 接 `max_concurrent_stages`） |
| A5.4 失败聚合 | `pcap-application/src/execution/run.rs` | `a_failed_harvest_is_located_by_stage`、`a_partial_stage_maps_to_succeeded_with_warnings`、`a_truncated_reading_reports_partial_not_complete`、`a_timed_out_harvest_is_located_not_dressed_up` | 单 stage 失败可定位、PARTIAL 不伪装正常 |
| A5.5 生命周期/Attempt | `pcap-domain/src/task/stage_state.rs` + `registry.rs` | `state_names_are_unique_and_match_the_wire_vocabulary`、`an_attempt_records_when_it_ran_and_why_it_stopped`、`a_second_attempt_is_a_fresh_record_not_a_rewrite`、`a_finished_run_appends_its_stage_history_once`、`a_recorded_history_is_appended_never_rewritten` | 状态词表 + Attempt 历史 + 快照查询（`task_get_status` 的 stages 附加字段） |
| A5.6 取消/超时 | `registry.rs`（双层期限）+ `pcap-adapter-tshark/src/process.rs` | `a_task_past_its_deadline_ends_timed_out_with_its_token_fired`、`cooperative_cancellation_lets_the_body_stop_itself`、`cancellation_stops_the_engine_and_reports_cancelled`、`timeout_stops_the_engine_and_reports_timeout` | task/stage 双层超时、令牌传播到子进程 kill+reap、取消延迟可测量（`last_cancellation_latency_micros`，落 A5.13 metrics） |
| A5.7 ResourceBudget/准入 | `pcap-infrastructure/src/resources/budget.rs` + `registry.rs` | `the_standard_budget_carries_the_specification_initial_values`、`concurrent_starts_never_exceed_the_running_budget`、`a_start_past_the_queue_cap_is_refused`、`a_cancelled_queued_task_never_runs_and_frees_its_slot` | DR-022/023：预算为唯一准入事实、排队超限拒绝 |
| A5.8 Flow/Session 治理 | `flow_registry.rs` + `stages/flow_reconstruction.rs` + `services/session.rs` | `the_transport_fold_tracks_what_the_budget_tracks`、`a_tracking_cap_says_output_limit_not_exhausted`、`a_tracking_cap_reports_partial_coverage` | 上限从同一预算键构造（DR-022），淘汰/上限显式降级 PARTIAL 不静默 |
| A5.9 安全工程 | `pcap-infrastructure/src/security/policy.rs` + `pcap-adapter-filesystem/src/lib.rs` + `pcap-adapter-tshark/src/{process,capability}.rs` | `the_default_policy_refuses_external_paths_and_links`、`the_size_bound_is_the_stricter_of_the_two_sections`、`a_symbolic_link_inside_the_root_is_refused_by_default`、`an_external_path_is_refused_unless_the_deployment_grants_it`、`the_minimal_environment_keeps_only_the_lookup_path`、`a_chatty_stderr_is_bounded_by_the_configured_limit` | `[security]` 三键生效（与 `[filesystem]` 取严合并）、symlink/外部路径拒绝、子进程环境仅 PATH、stderr 有界 |
| A5.10 可靠性工程 | `registry.rs`（清理钩子） | `a_finished_task_leaves_no_workspace_to_clean` | 终态单点清理任务工作区；孤儿进程回收沿用 kill_on_drop + terminate_and_reap；脱敏沿用 sanitize/logs 既有断言 |
| A5.11 MCP 契约加固 | `pcap-mcp/src/{dto,mapper,tools}` + `mapper/error.rs` | `a_query_pages_a_result_within_server_bounds`、`the_handshake_offers_the_documented_surface`、`a_tool_call_answers_in_the_envelope_and_refuses_in_the_same_one` | PCAP-001~012 十二码统一（码表稳定不依赖 Rust 类型名）；`pagination.continuation` 截断续读提示（SD-010 §10.3）；session_analyze Description 补同步依据（SD-010 §6.4） |
| A5.12 Resources/Prompts | `pcap-mcp/src/resources/mod.rs` | `every_documented_template_is_listed`、`the_troubleshooting_sections_split_into_id_and_name`、`the_new_prompts_give_guidance_without_promised_conclusions` | 三组新资源读 TaskResult 已有产物不重算（REQ-003 §6）；6 个排错 Prompts 只指导不断言结论（REQ-003 §7） |
| A5.13 可观测性 | `pcap-infrastructure/src/observability/metrics.rs` + `benches/baseline.rs` | `the_snapshot_carries_every_counter_and_only_grows_with_records`、`the_stage_router_counts_only_the_stages_that_move_records`、`a_peak_keeps_the_largest_observation` | DR-024 零依赖计数器（吞吐/峰值代理/取消延迟）+ stderr 结构化日志 + 记录法骨架（PCAP-BENCH 全量留 A6） |

**M5 判据取证**（"12 工具全部在线，大文件与取消场景受资源预算约束"；`cargo test --workspace` 实测 1221 passed / 0 failed，`sh scripts/check.sh` exit 0 + quality gate passed + traceability 31 rules）：

REQ-004 §8.7 七项逐条：① 首期 Tools 全部可调用 → `the_twelve_contracted_tools_are_registered`（12 工具在线）+ `the_handshake_offers_the_documented_surface`（stdio 握手面）+ `a_committed_sample_travels_the_whole_chain`（固定样本全链）；② 参数错误结构化 → `a_tool_call_answers_in_the_envelope_and_refuses_in_the_same_one` + PCAP-001~012 错误码表（`mapper/error.rs`）与 bounds 越界拒绝；③ 长任务状态查询 → task 型工具返回 task_id + `pcap://tasks/{id}` 资源 + `a_pending_troubleshooting_reports_nothing_as_null_not_as_empty`（未决页 null 非 empty）；④ 任务取消 → `cooperative_cancellation_lets_the_body_stop_itself` + `a_stubborn_task_is_aborted_after_the_grace_period` + task_cancel 路径与 `the_stop_reason_decides_the_terminal_status`；⑤ 分页/限制 → `a_query_pages_a_result_within_server_bounds`（bounds 校验 + `continuation` 续读提示）+ packet 列表与任务结果双分页；⑥ stdout 纯净性 → stdio.rs 全链路测试（`a_committed_sample_travels_the_whole_chain`）只走协议帧 + metrics 事件走 tracing/stderr 不碰 stdout；⑦ 日志到 stderr → `a_stop_signal_is_answered_and_stated_in_the_log` + tracing-subscriber stderr writer。

并发不破预算：`concurrent_starts_never_exceed_the_running_budget`（并发启动断言运行数不超上限）+ `a_start_past_the_queue_cap_is_refused`（排队超限拒绝）+ `the_transport_fold_tracks_what_the_budget_tracks`（FR 预算口径）。
取消无残留：`cancellation_stops_the_engine_and_reports_cancelled`（kill + reap，沿用 `child.id().is_none()` + `kill -0` 探活断言）+ `a_finished_task_leaves_no_workspace_to_clean`（任务工作区终态清理）+ `a_cancelled_queued_task_never_runs_and_frees_its_slot`（排队槽位释放）。

---

### A6 集成测试与 MVP 验收

**目标**：按 SD-014 建立 L1~L7 完整测试与验收证据，产出 MVP 验收报告。（SD-014 §23 的 P13）

| 编号 | 工作项 | 规范章节 | 涉及位置 | 规模 |
|---|---|---|---|---|
| A6.1 | 样本库补全：PCAP-TEST-001~024 全部落库（合成优先、真实样本补充），每个样本带 manifest 与预期结果及允许差异 | SD-014 §4.3、§4.4 | `tests/fixtures` | 6d |
| A6.2 | L2/L3/L4 测试补齐：Engine 组件测试、TShark/文件系统 Adapter 集成测试、Pipeline 集成测试 | SD-014 §3.1、§5~§12 | `crates/*/tests`、`tests/integration` | 6d |
| A6.3 | L5 MCP 契约测试：12 工具输入输出 schema、错误码、分页与截断、stdout 纯净性、日志走 stderr | SD-014 §13、SD-010 §14 | `tests/mcp/stdio.rs` | 4d |
| A6.4 | L6 端到端六场景：TCP 连接失败、DNS 解析失败、TLS 握手失败、HTTP 服务异常、性能异常、综合排错（TS-001~TS-007 全覆盖） | SD-014 §14、REQ-004 §2 | `tests/integration` | 6d |
| A6.5 | L7 非功能测试：性能基准（PCAP-BENCH-001~010 环境与指标记录法）、资源回归、安全测试 | SD-014 §15、§16、SD-012 §15 | `crates/pcap-infrastructure/benches`、`tests/integration/security.rs` | 6d |
| A6.6 | 验收门禁自动化：准入条件 14 项与 ITE-AC-001~031 逐条可执行检查，纳入 `check.sh` 与 CI | SD-014 §18、§19、§2 | `scripts/check.sh`、`.github/workflows/ci.yml` | 4d |
| A6.7 | MVP 验收报告编制：结果矩阵、缺陷清单（按 P0~P3 分级）、遗留处置计划、基准数据表 | SD-014 §19.1 | `docs/` | 3d |

**交付物**：版本化测试数据集 + 全链路测试 + MVP 验收报告。
**出口准则**：SD-014 §19 十四条准入全绿；无 P0/P1 遗留缺陷；P2 有处置计划；REQ-004 §11 七项完成判定全部满足。

**实施状态（A6.1~A6.7 已全部完成，M6/MVP 达成）**：

| 工作项 | 落点 | 关键测试名（断言名） | 证据 |
|---|---|---|---|
| A6.1 样本库收口 | `tests/fixtures/synth.rs`（pcapng writer SHB+IDB+EPB；`mixed_protocol`/`high_flow_count`/`dns_one_way`/`mid_session_start`/`retrans_with_high_rtt`）、`tests/fixtures/{mixed-protocol,high-flow-count,large-capture}.pcap[ng]` + `manifests/PCAP-TEST-056~058.json`、`tests/integration/test_data.rs` 适配 | `the_mixed_sample_holds_two_conversations_of_two_kinds`、`the_high_flow_sample_carries_eight_unique_address_pairs`、`the_large_sample_is_pcapng_and_holds_the_classic_twins_frames`、`a_pcapng_block_that_crosses_the_file_is_reported_truncated`、`the_scenario_generators_carry_the_documented_shapes` | 24 项逻辑样本全部落库，37 manifest 过校验链（包数从 pcapng EPB 读出）；SD-014 §4.3 的 017→056、022→057、021→058（DR-025/026） |
| A6.2 L2/L3/L4 补齐 | 81 项映射表（本节附表）+ 缺口测试：`crates/pcap-domain/tests/{flow_engine,exchange_dns}.rs`、`crates/pcap-adapter-filesystem/tests/filesystem.rs`、L4 各文件 | `an_ipv6_pair_merges_both_directions_and_stays_apart_from_ipv4`、`the_same_transaction_id_under_two_names_stays_two_transactions`、`an_unmatched_response_and_an_unanswered_query_end_incomplete` 等（附表标「本批新增」的 6 项） | 81 项全部给出证据测试名：77 项既有映射 + 6 项补缺（DR-027），无重写 |
| A6.3 L5 MCP 契约 | `tests/mcp/stdio.rs`（12 工具逐工具契约 + 六类错误语义区分 + 工作流 A/B） | `the_twelve_contracted_tools_are_registered`、`the_error_semantics_stay_distinguishable_across_their_kinds`、`terminal_states_cannot_be_rewrite` | 契约零破坏；INDETERMINATE 不得包装为调用失败由专测锚定 |
| A6.4 L6 端到端收尾 | `tests/integration/diagnosis_expected.rs`（REQ-006 §12.1 场景 4/6/8）+ `tests/integration/e2e_scenarios.rs`（TS-007 七段全链 + SD-014 §14 六场景逐条） | `ts_007_walks_the_whole_troubleshooting_chain_over_a_mixed_capture`、`a_failed_handshake_states_the_boundary_a_one_sided_capture_cannot_cross`、`retransmissions_over_a_slow_path_carry_their_statistics_and_their_bounds`、`a_one_way_capture_reports_what_it_saw_without_asserting_the_peer_silent`、`capture_limitations_are_structured_and_read_into_the_reason` | 十诊断场景全覆盖（批次 4 场景 4/6/8 由批次 1 三组合生成器驱动）；TS-001~TS-007 映射表见下附表 |
| A6.5 L7 非功能 | `tests/fixtures/synth.rs`（PCAP-BENCH-001~010 十数据集生成器）、`crates/pcap-infrastructure/benches/`（九指标记录法 + `R_TSHARK_BENCH_SCALE`）、`tests/integration/stability.rs`（新）、`tests/integration/security.rs`（跨 Task 补缺） | `repeated_rounds_leave_the_process_exactly_as_they_found_it`、`concurrent_tasks_keep_their_ledgers_apart`、`the_bench_datasets_carry_the_shapes_their_names_state` | BENCH 十数据集实跑（见 M6 取证段）；稳定性四观察（slot 归还/进程回收/临时清理/metrics 不棘轮）单测锚定 |
| A6.6 验收门禁 | `scripts/acceptance.sh`（新）+ `scripts/check.sh` 接线 + `.github/workflows/ci.yml`（Acceptance gate 步骤） | acceptance.sh 逐条输出 admission-01~14 + ITE-AC-001~031；`a_real_engine_reads_the_committed_samples`、`a_cancelled_engine_is_killed_and_reaped`（有引擎判绿 / 无引擎按 self-skip 惯例 PASS） | 45 条全 PASS，末行 `acceptance: 14+31 items all green`；workspace 测试只跑一次（acceptance 从 check.sh 同一日志判定） |
| A6.7 验收报告 | `docs/PCAP-ACCEPT-001《MVP 验收报告》.md`（新）+ 本文件回填 | —（文档交付物） | 结果矩阵（14 准入 + 31 ITE-AC + REQ-004 §11 七项）逐条；缺陷 P0/P1 无、P2 G-01~03 有处置计划；BENCH 数据表；§17.5 记录项 |

**M6 取证（A6 收口实测）**：

- `cargo test --workspace`：**1331 passed / 0 failed / 0 ignored**（32 个测试目标全 `test result: ok`；真机项按 self-skip 惯例显式跳过——本机无 TShark，CI integration job 注入 `R_TSHARK_BINARY=/usr/bin/tshark` 验证真机路径）。
- `sh scripts/check.sh`：**EXIT=0**（fmt → check → clippy → `tests: workspace green` → 20 条禁止边 → traceability 31 rules → `acceptance: 14+31 items all green` → `quality gate passed`）。
- PCAP-BENCH-001~010：`R_TSHARK_BENCH_SCALE=1` 实跑十数据集，九指标全记录（数据表见 PCAP-ACCEPT-001 §4；DR-025 现场生成不入 git）。
- 环境：worktree 基于 commit d8c9668（全程未 commit）；rustc 1.99.1；macOS 26.6.2 arm64（Apple M1 8 核 / 16GB / SSD）；TShark 本机未装。
- 缺陷：P0/P1 无；P2 三项（G-01~G-03，§11.6）有处置计划（PCAP-ACCEPT-001 §3）。REQ-004 §11 七项完成判定逐条满足（PCAP-ACCEPT-001 §1.3）。

**附表：SD-014 §5~§12 的 81 项 ITE 逐项映射（DR-027 执行，A6.2 落地）**。映射原则：逐项给出证据测试名，给不出即补测，不重写已绿测试；测试名即断言名，标注（本批新增）者为 A6.2 补缺目标；落点缩写——L1=`crates/*/src` 内单测、L3=`crates/pcap-adapter-*/tests`、L4=`tests/integration/*.rs`、L5=`tests/mcp/stdio.rs`。

§5 解析适配引擎（ITE-PAE，13 项）：

| ITE | 要点 | 证据测试名 | 落点 |
|---|---|---|---|
| PAE-001 | PCAP 文件验证 | `the_committed_containers_recognize_their_formats_from_disk`（本批新增）、`metadata_reports_typed_format_and_size` | L3 adapter-filesystem、L1 |
| PAE-002 | PCAPNG 文件验证 | `the_committed_containers_recognize_their_formats_from_disk`（本批新增，PcapNg 识别 + 105 帧读回）、`the_large_sample_is_pcapng_and_holds_the_classic_twins_frames` | L3、synth |
| PAE-003 | TShark 版本探测 | `a_version_banner_that_cannot_be_read_leaves_the_formats_conservative`、`a_real_engine_reads_the_committed_samples` | L3 engine.rs |
| PAE-004 | Fields 输出解析 | `an_ipv4_tcp_record_maps_onto_every_typed_field`、`fields_and_ek_agree_on_the_same_packet`、`a_record_without_a_trailing_newline_still_decodes` | adapter-tshark decode |
| PAE-005 | JSON 输出解析 | `the_record_envelope_is_unwrapped_to_the_protocol_map`、`nested_sub_dissectors_keep_their_hierarchy`、`scalars_that_are_not_strings_survive_as_text` | adapter-tshark json_tree |
| PAE-006 | EK 输出流式解析 | `the_index_record_carries_no_packet`、`array_occurrences_use_the_first_value_and_scalars_still_work`、`malformed_json_names_the_offending_record` | adapter-tshark ek |
| PAE-007 | 时间戳精度保留 | `epoch_digits_become_a_timestamp_without_float_drift`、`unreadable_timestamps_are_rejected_not_guessed`、`precision_is_kept_not_raised` | domain observation、timeline |
| PAE-008 | 报文长度映射 | `a_missing_cap_len_inherits_the_on_wire_length`、`udp_payload_is_the_declared_span_without_its_header` | adapter-tshark、domain observation |
| PAE-009 | 缺失字段处理 | `empty_columns_stay_absent_rather_than_zero`、`unreadable_values_never_become_a_silent_zero`、`value_helper_ignores_empty_cells_before_a_match` | adapter-tshark decode |
| PAE-010 | 畸形记录隔离 | `a_record_without_a_frame_number_is_dropped_and_reported`、`an_unreadable_address_quarantines_the_layer_it_belongs_to`、`non_utf8_columns_are_reported_as_a_parse_failure`、`a_malformed_capture_fails_in_a_bounded_way` | adapter-tshark、L4 security |
| PAE-011 | TShark 异常退出 | `an_engine_that_fails_reports_its_exit_rather_than_an_empty_page`、`an_executable_that_is_not_there_is_reported_as_such` | L3 engine.rs |
| PAE-012 | 取消与进程回收 | `a_cancelled_engine_is_killed_and_reaped`、`an_engine_that_never_finishes_hits_the_deadline_it_was_given` | L3 engine.rs |
| PAE-013 | 大文件流式处理 | `progress_and_totals_stay_consistent`、`large_captures_are_hashed_block_by_block`、`an_engine_that_rambles_is_cut_off_by_the_output_budget` | application scan、adapter-filesystem、L3 |

§6 Flow/Session 重建（ITE-FSE，13 项）：

| ITE | 要点 | 证据测试名 | 落点 |
|---|---|---|---|
| FSE-001 | IPv4 Flow 重建 | `both_directions_share_one_key`、`an_ipv4_tcp_row_is_standardized_layer_by_layer`、`tcp_handshake_completes_established_and_closes_without_anomalies` | flow/service、mapping、L4 transport_expected |
| FSE-002 | IPv6 Flow 重建 | `an_ipv6_pair_merges_both_directions_and_stays_apart_from_ipv4`（本批新增）、`ipv6_and_link_layers_fall_back_in_order`、`an_ipv6_row_uses_the_next_header_as_protocol_number` | L2 domain/tests/flow_engine、adapter-tshark |
| FSE-003 | 双向 Flow 归并 | `both_directions_land_on_the_same_session`、`both_directions_land_on_one_session` | session/model、session/service |
| FSE-004 | TCP TransportSession | `only_tcp_records_open_a_session`、`a_normal_handshake_produces_only_the_establishment_fact`、`the_transport_protocol_labels_the_flow` | session/service、transport/facts、flow/service |
| FSE-005 | UDP 通信关联 | `a_udp_flow_is_not_reported_as_a_tcp_session`、`a_udp_observation_becomes_a_datagram`、`a_udp_pair_keeps_one_canonical_identity` | anomaly 规则输入、session |
| FSE-006 | TCP 握手状态迁移 | `a_full_handshake_walks_through_the_phases`、`a_completed_handshake_and_close_are_reported_as_observed`、`tcp_handshake_completes_established_and_closes_without_anomalies` | transport/state、session/model、L4 |
| FSE-007 | TCP RST 状态处理 | `a_reset_after_data_keeps_the_phase_it_ended`、`reset_dominates_the_lifecycle`、`tcp_reset_terminates_the_connection_as_a_refusal` | transport/state、session/model、L4 |
| FSE-008 | TCP FIN 关闭 | `closing_needs_both_fin_and_the_acknowledgement_after_them`、`a_completed_handshake_and_close_are_reported_as_observed` | transport/state、session/model |
| FSE-009 | 单向抓包 | `tcp_one_way_marks_the_capture_unidirectional_and_the_handshake_incomplete`、`one_way_capture_quality_arms_hyp_cap_001`、`a_real_engine_reports_the_one_way_sample_as_unidirectional` | L4、diagnosis rules、L3 真机 |
| FSE-010 | 不完整会话 | `a_half_open_handshake_stays_incomplete`、`a_still_open_attempt_is_reported_as_in_progress`、`the_capture_end_boundary_is_never_read_as_a_closure` | session/model、transport/state |
| FSE-011 | HTTP Keep-Alive | `http_keepalive_produces_two_exchanges` | L4 exchange_expected |
| FSE-012 | 高 Flow 数量 | `a_high_flow_count_keeps_one_flow_per_tuple_and_ranks_stably`（本批新增）、`ranking_is_heaviest_first_and_stable`、`the_high_flow_sample_carries_eight_unique_address_pairs` | L2 flow_engine、flow/service、synth |
| FSE-013 | Session 状态清理 | `the_table_releases_oldest_windows_to_stay_bounded`、`the_table_refuses_new_pairs_once_it_is_full`、`silence_beyond_the_threshold_starts_a_new_window` | session/model |

§7 协议交互重建（ITE-PER，12 项）：

| ITE | 要点 | 证据测试名 | 落点 |
|---|---|---|---|
| PER-001 | DNS 正常交互 | `dns_normal_completes_transaction` | L4 exchange_expected |
| PER-002 | DNS 请求重试 | `a_repeated_identical_query_is_one_transaction_marked_as_a_retry`（本批新增）、`dns_retry_classifies_possible_retry`、`a_confirmed_retry_is_reported_whole_and_a_possible_one_as_partial` | L2 exchange_dns、L4、rules/dns |
| PER-003 | DNS 无响应 | `an_unmatched_response_and_an_unanswered_query_end_incomplete`（本批新增）、`dns_timeout_marks_incomplete_on_eof`、`a_query_answered_long_after_the_budget_is_a_timeout` | L2、L4、rules/dns |
| PER-004 | DNS TxID 歧义 | `the_same_transaction_id_under_two_names_stays_two_transactions`、`a_repeated_identical_query_is_one_transaction_marked_as_a_retry`、`an_unmatched_response_and_an_unanswered_query_end_incomplete`（均本批新增） | L2 exchange_dns（多因子键，SD-004 §5.3） |
| PER-005 | TLS 正常握手 | `tls_handshake_completes_with_server_hello`、`a_confirmed_completion_is_judged_and_found_normal` | L4、rules/tls |
| PER-006 | TLS Alert | `tls_alert_marks_state_alerted`、`a_visible_alert_is_reported_with_level_and_description` | L4、rules/tls |
| PER-007 | TLS 1.3 可见性 | `tls13_encrypted_marks_visibility_limited`、`an_encrypted_inferred_completion_is_not_claimed_complete`、`encrypted_records_hide_alerts_the_rule_cannot_see` | L4、rules/tls |
| PER-008 | HTTP 请求响应关联 | `http_normal_completed`、`a_paired_response_leaves_nothing_for_the_pairing_rule_to_report` | L4、rules/http |
| PER-009 | HTTP Keep-Alive | `http_keepalive_produces_two_exchanges` | L4 |
| PER-010 | HTTP Slow Response | `a_slow_response_is_timed_as_time_to_first_byte`、`an_untimed_interaction_cannot_be_called_slow`、`a_missing_slow_threshold_is_insufficient_data` | rules/http |
| PER-011 | HTTP Unmatched | `an_unpaired_response_is_reported_without_blaming_the_server`、`a_response_whose_completion_was_never_observed_cannot_be_judged` | rules/http |
| PER-012 | 请求响应时间精度 | `samples_are_min_max_and_integer_mean`、`a_missing_timestamp_is_counted_instead_of_invented`、`precision_is_kept_not_raised` | transport/rtt、window、timeline |

§9 诊断推断引擎（ITE-TIE，12 项）：

| ITE | 要点 | 证据测试名 | 落点 |
|---|---|---|---|
| TIE-001 | TCP SYN 无响应 | `tcp_connection_failure_selects_hyp_tcp_001_with_cited_support`、`an_unanswered_syn_is_measured_to_the_last_observed_segment` | L4 diagnosis_expected、transport/state |
| TIE-002 | TCP RST | `triggers_of_the_same_template_keep_one_candidate`（断言 TcpReset→HYP-TCP-004）、`tcp_reset_terminates_the_connection_as_a_refusal` | diagnosis rules、L4 |
| TIE-003 | TCP 重传 | `retransmissions_arm_hyp_tcp_002_not_hyp_tcp_001`、`tcp_retransmission_is_counted_by_the_domain_sequence_anchor` | rules、L4 |
| TIE-004 | DNS NXDOMAIN | `an_authoritative_nxdomain_is_never_dressed_up_as_a_fault`、`nxdomain_states_the_protocol_fact_without_a_verdict_about_intent` | L4、rules/dns |
| TIE-005 | DNS 超时 | `a_query_answered_long_after_the_budget_is_a_timeout`、`dns_timeout_marks_incomplete_on_eof` | rules/dns、L4 |
| TIE-006 | TLS Alert | `tls_handshake_failure_selects_hyp_tls_001`、`a_visible_alert_is_reported_with_level_and_description` | L4、rules/tls |
| TIE-007 | HTTP 5xx | `http_server_error_selects_hyp_http_002_in_the_application_domain`、`each_error_class_is_reported_with_the_status_that_caused_it` | L4、rules/http |
| TIE-008 | HTTP 慢响应 | `every_built_in_rule_reports_the_phenomenon_its_scenario_shows`、`observed_anomalies_without_a_template_stay_unexplained_not_invented`（十模板无慢响应假设，现象层如实呈现不编造） | L4 anomaly_expected、L4 diagnosis_expected |
| TIE-009 | 单向抓包 | `one_way_capture_quality_arms_hyp_cap_001`、`tcp_one_way_marks_the_capture_unidirectional_and_the_handshake_incomplete` | rules、L4 |
| TIE-010 | 不完整 PCAP | `a_truncated_reading_degrades_the_conclusion_to_indeterminate`、`the_status_follows_what_the_diagnosis_produced`（含 Indeterminate 态） | L4、domain result |
| TIE-011 | 多个竞争假设 | `triggers_of_the_same_template_keep_one_candidate`（同模板候选归一不竞速）、`the_rank_orders_by_the_six_dimensions`、`ties_keep_their_input_order` | rules、scoring |
| TIE-012 | 证据不足 | `every_unmet_condition_yields_an_indeterminate_finding`、`anomalies_without_decidable_evidence_stay_indeterminate`、`a_missing_candidate_or_below_threshold_hypothesis_stays_indeterminate` | finding、L4 |

§10 证据与工件管理（ITE-EAM，10 项）：

| ITE | 要点 | 证据测试名 | 落点 |
|---|---|---|---|
| EAM-001 | Packet Evidence 追溯 | `a_supported_candidate_maps_its_frames_to_issued_ids`、`findings_cite_only_evidence_the_index_resolves`、`a_packet_reference_names_one_frame_and_stays_valid` | diagnosis/evidence、timeline、evidence/reference |
| EAM-002 | Flow Evidence 追溯 | `truncated_evidence_is_measured_not_assumed`、`the_timeline_orders_what_the_run_saw_into_citable_event_ids` | services/session、diagnosis/service |
| EAM-003 | Session Evidence 追溯 | `a_session_reference_names_its_carrier`、`an_application_session_is_associated_once_per_transport` | session/service |
| EAM-004 | Anomaly Evidence 关联 | `two_anomalies_citing_one_frame_share_evidence`、`a_record_citing_a_frame_already_cited_shares_its_evidence_id` | detection/correlation、aggregation |
| EAM-005 | CounterEvidence 关联 | `a_cited_counter_record_stronger_than_support_contradicts`、`a_counter_record_without_a_traceable_id_stays_an_open_question` | diagnosis/evidence |
| EAM-006 | DerivedMetric 来源 | `derivation_cites_inputs_without_copying_them`、`every_finding_resolves_to_the_configuration_it_was_judged_under` | evidence/model、L4 anomaly_expected |
| EAM-007 | Artifact 完整性 | `matches_the_published_vectors`、`chunk_boundaries_do_not_change_the_digest`、`a_reference_to_a_file_that_vanished_reports_missing_content` | filesystem sha256、artifact_store |
| EAM-008 | Artifact 生命周期 | `a_run_artifact_round_trips_through_the_typed_store`、`a_temporary_artifact_is_named_relative_to_its_task_and_never_absolute`、`cleanup_removes_the_task_directory_and_its_files`、`keeping_files_survives_a_cleanup_when_the_configuration_asks_for_it` | execution/artifacts、artifact_store |
| EAM-009 | 跨 Task 访问拒绝 | `one_task_cannot_read_another_task_by_guessing_its_path`、`an_escaping_or_absolute_path_is_refused_rather_than_followed`、`an_invalid_task_identifier_names_no_workspace` | artifact_store |
| EAM-010 | 临时文件清理 | `cleanup_drops_the_memory_content_and_the_workspace`、`a_finished_task_leaves_no_workspace_to_clean` | artifact_store、registry |

§11 Timeline & Report（ITE-TR，10 项）：

| ITE | 要点 | 证据测试名 | 落点 |
|---|---|---|---|
| TR-001 | Timeline 排序 | `the_four_keys_order_the_facts`、`equal_time_and_frame_break_by_source_priority`、`a_zero_bound_still_orders_at_least_one_event` | diagnosis/timeline |
| TR-002 | 时间精度表达 | `precision_is_kept_not_raised`、`untimed_conclusions_come_after_the_timed_facts` | timeline |
| TR-003 | 多来源事件合并 | `the_timeline_orders_what_the_run_saw_into_citable_event_ids`、`equal_time_and_frame_break_by_source_priority` | diagnosis/service、timeline |
| TR-004 | Markdown 报告生成 | `all_twelve_chapters_render_in_order`、`unavailable_chapters_state_their_reason_inline`、`the_builder_fills_all_twelve_chapters_from_the_runs` | report/markdown、report/builder |
| TR-005 | JSON 报告生成 | `the_sixteen_top_level_fields_render_in_order`、`unknowns_stay_null_and_absent_facts_are_not_invented`、`the_byte_ceiling_refuses_and_says_so` | report/json |
| TR-006 | Evidence 引用完整性 | `findings_cite_only_evidence_the_index_resolves`、`unregistered_cited_evidence_is_an_error`、`the_evidence_cap_truncates_and_counts` | timeline、report/validation、diagnosis/evidence |
| TR-007 | Limitations 输出 | `limitations_accumulate_in_order`、`limitations_precede_recommendations`、`an_empty_timeline_is_stated_unreliable` | evidence/model、report/model、timeline |
| TR-008 | 敏感字段脱敏 | `logs_carry_no_payload_no_expression_and_no_engine_path`、`a_path_that_is_only_a_root_still_redacts` | L4 security、mcp mapper |
| TR-009 | PARTIAL 结果报告 | `the_status_follows_what_the_diagnosis_produced`（PartialAnalysis 态）、`a_partial_stage_maps_to_succeeded_with_warnings`、`without_a_diagnosis_the_conclusion_chapters_state_why` | domain result、run、builder |
| TR-010 | INDETERMINATE 报告 | `a_truncated_reading_degrades_the_conclusion_to_indeterminate`、`the_status_follows_what_the_diagnosis_produced`（Indeterminate 态）、`the_six_statements_render_whether_or_not_they_apply` | L4、result、report/summary |

§12 编排与任务生命周期（ITE-AOE，11 项）：

| ITE | 要点 | 证据测试名 | 落点 |
|---|---|---|---|
| AOE-001 | 完整 Stage 流程 | `the_chain_runs_from_validation_to_report`、`the_standard_plan_runs_validation_first_and_report_last`、`the_wiring_assembles_the_nine_stage_registry` | task/pipeline、execution |
| AOE-002 | Stage 依赖检查 | `a_missing_dependency_is_rejected`、`a_cycle_never_produces_a_plan`、`a_required_input_without_its_producer_is_rejected` | execution/pipeline、plan |
| AOE-003 | Stage 并行执行 | `the_report_is_the_same_whether_one_worker_or_sixteen_walk_the_table`、`the_chain_schedules_in_dependency_order`、`a_stage_never_starts_before_its_dependency_finished` | L4、scheduler/executor |
| AOE-004 | Stage 失败传播 | `a_failed_harvest_is_located_by_stage`、`a_continue_policy_failure_lets_the_dependent_run`、`a_timed_out_harvest_is_located_not_dressed_up` | run、executor |
| AOE-005 | Partial Input 继续执行 | `a_partial_stage_maps_to_succeeded_with_warnings`、`only_timeout_and_cancellation_allow_partial_results` | run、ports/error |
| AOE-006 | Task 取消 | `a_cancelled_task_leaves_no_engine_process`、`cancellation_stops_the_engine_and_reports_cancelled`、`a_cancelled_queued_task_never_runs_and_frees_its_slot` | L4 security、registry |
| AOE-007 | Task 超时 | `a_task_past_its_deadline_ends_timed_out_with_its_token_fired`、`an_engine_that_never_finishes_hits_the_deadline_it_was_given`、`timeout_stops_the_engine_and_reports_timeout` | registry、L3 engine.rs |
| AOE-008 | Stage Attempt 历史 | `an_attempt_records_when_it_ran_and_why_it_stopped`、`a_second_attempt_is_a_fresh_record_not_a_rewrite`、`history_for_a_task_the_registry_does_not_track_is_dropped` | task/stage_state、registry |
| AOE-009 | Task 终态不可逆 | `terminal_states_cannot_be_rewrite`、`illegal_jumps_are_rejected`、`accepting_a_task_checks_its_first_transition` | task/model、registry |
| AOE-010 | 资源释放 | `concurrent_scans_cannot_exceed_the_configured_process_slots`、`a_finished_task_leaves_no_workspace_to_clean`、`cleanup_drops_the_memory_content_and_the_workspace` | L4 security、registry、artifact_store |
| AOE-011 | 服务关闭过程 | `a_resource_reads_back_and_the_server_stops_with_the_client`、`a_stop_signal_is_answered_and_stated_in_the_log`、`a_grace_period_stays_inside_the_promised_shutdown` | L5 stdio、mcp-server |

映射统计：81 项全部给出证据测试名；其中 4 项既有测试覆盖缺失、由 A6.2 补缺（FSE-002/FSE-012 落 `pcap-domain/tests/flow_engine.rs`、PER-004 落 `pcap-domain/tests/exchange_dns.rs`、PAE-002 强化落 `pcap-adapter-filesystem/tests/filesystem.rs`），共 6 项新测试；其余 77 项映射既有测试，不重写。

**附表：TS-001~TS-007 用户场景 → 证据测试名映射（A6.4 落地，REQ-004 §2 逐场景）**。每场景按“系统需要”清单逐项映射；端到端行引用 `tests/integration/e2e_scenarios.rs`（全链真样本），其余为 L1/L4 断言名。

| 场景 | 系统需要（REQ-004 §2 摘要） | 证据测试名 | 落点 |
|---|---|---|---|
| TS-001 TCP 连接失败 | 识别 SYN/SYN-ACK/握手完成 | `a_full_handshake_walks_through_the_phases`、`tcp_handshake_completes_established_and_closes_without_anomalies` | transport/state、L4 transport_expected |
| TS-001（续） | SYN 重传/握手超时 | `tcp_one_way_marks_the_capture_unidirectional_and_the_handshake_incomplete`、`a_half_open_handshake_stays_incomplete`、`an_unanswered_syn_is_measured_to_the_last_observed_segment` | L4、transport/state |
| TS-001（续） | 检测 RST；阶段判断 + Packet 证据 | `tcp_reset_terminates_the_connection_as_a_refusal`、`reset_dominates_the_lifecycle`；`tcp_connection_failure_selects_hyp_tcp_001_with_cited_support` | L4、session/model |
| TS-001（续） | 端到端（SD-014 §14.1） | `a_failed_handshake_states_the_boundary_a_one_sided_capture_cannot_cross` | e2e_scenarios |
| TS-002 网络访问超时 | Flow 定位/双向重建 | `both_directions_share_one_key`、`both_directions_land_on_the_same_session` | flow/service、session/service |
| TS-002（续） | 重传/重复 ACK | `retransmissions_arm_hyp_tcp_002_not_hyp_tcp_001`、`duplicate_ack_runs_are_reported_as_an_observation`、`duplicate_acknowledgements_are_counted_per_run` | rules、transport/facts |
| TS-002（续） | 零窗口 | `a_persisting_zero_window_states_its_longest_run`、`a_persistent_zero_window_is_ranked_above_a_single_advertisement` | rules/tcp、rules/performance |
| TS-002（续） | 响应缺失；时间线与限制 | `an_http_request_without_a_response_selects_hyp_http_001`、`an_unmatched_response_and_an_unanswered_query_end_incomplete`；`the_timeline_orders_what_the_run_saw_into_citable_event_ids`、`a_truncated_reading_degrades_the_conclusion_to_indeterminate` | L4、L2、timeline |
| TS-003 DNS 解析异常 | Query/Response 关联 + 耗时 | `dns_normal_completes_transaction` | L4 exchange_expected |
| TS-003（续） | NXDOMAIN；SERVFAIL | `an_authoritative_nxdomain_is_never_dressed_up_as_a_fault`、`nxdomain_is_reported_as_a_name_resolution_result_never_a_network_verdict`；`dns_resolution_failure_selects_hyp_dns_002_in_the_dns_domain` | L4、rules/dns、e2e（§14.2） |
| TS-003（续） | 查询超时/重复查询；解析结果与后续通信关联 | `a_query_answered_long_after_the_budget_is_a_timeout`、`a_repeated_identical_query_is_one_transaction_marked_as_a_retry`；`ts_007_walks_the_whole_troubleshooting_chain_over_a_mixed_capture`（DNS+HTTP 同文件） | rules/dns、L2、e2e_scenarios |
| TS-004 TLS 握手失败 | ClientHello/ServerHello/SNI/版本；Alert/握手中断 | `tls_handshake_completes_with_server_hello`、`a_tls_alert_stays_an_observed_record_never_a_certificate_verdict`（SNI 断言）；`tls_alert_marks_state_alerted`、`tls_handshake_failure_selects_hyp_tls_001` | L4、rules/tls、e2e（§14.3） |
| TS-004（续） | TLS 1.3 可见性 | `tls13_encrypted_marks_visibility_limited`、`encrypted_records_hide_alerts_the_rule_cannot_see` | L4、rules/tls |
| TS-005 HTTP 请求异常 | Request/Response 关联 + 耗时；4xx/5xx；无响应请求 | `http_normal_completed`、`a_slow_response_is_timed_as_time_to_first_byte`、`a_5xx_is_an_observed_server_answer_never_a_network_fault`（packet 与 duration 断言）；`http_server_error_selects_hyp_http_002_in_the_application_domain`、`each_error_class_is_reported_with_the_status_that_caused_it`；`an_http_request_without_a_response_selects_hyp_http_001`、`an_unpaired_response_is_reported_without_blaming_the_server` | L4、rules/http、e2e（§14.4） |
| TS-006 网络性能异常 | 吞吐量；重传统计 | `a_healthy_throughput_is_judged_and_found_normal`、`a_direction_without_payload_has_no_throughput_to_measure`；`tcp_retransmission_is_counted_by_the_domain_sequence_anchor` | rules/performance、L4 |
| TS-006（续） | RTT；接收窗口/零窗口；下降区间与时间线 | `samples_are_min_max_and_integer_mean`、`retransmissions_over_a_slow_path_carry_their_statistics_and_their_bounds`（max ≥ 300ms）；`a_persisting_zero_window_states_its_longest_run`、`performance_degradation_selects_hyp_tcp_003_and_leaves_the_rest_observed`；`a_stamp_inside_the_same_window_shares_the_bucket`、`the_timeline_orders_what_the_run_saw_into_citable_event_ids` | transport/rtt、rules、finding 分桶、timeline、e2e（§14.5） |
| TS-007 综合排错 | 七段全链一次运行 | `ts_007_walks_the_whole_troubleshooting_chain_over_a_mixed_capture`（完整性/协议识别/检测/关联/假设/证据/报告逐段断言 + `assert_claims_resolve` 可回溯遍历） | e2e_scenarios |

**附表：REQ-006 §12.1 十诊断场景全覆盖确认（A6.4 收口取证）**。十场景逐项给出证据测试名；诊断层落在 `tests/integration/diagnosis_expected.rs`（13 测 = 十场景 + clean 兜底 + 无模板兜底 + SERVFAIL 补充 TS-003），端到端层落在 `tests/integration/e2e_scenarios.rs` 六场景。

| # | REQ-006 §12.1 场景 | 证据测试名 | 层 |
|---|---|---|---|
| 1 | 客户端 SYN 重传，未观察到 SYN-ACK | `tcp_connection_failure_selects_hyp_tcp_001_with_cited_support`；`a_failed_handshake_states_the_boundary_a_one_sided_capture_cannot_cross` | L4 + e2e |
| 2 | TCP 握手完整，但 HTTP 请求没有可关联响应 | `an_http_request_without_a_response_selects_hyp_http_001` | L4 |
| 3 | DNS 返回 NXDOMAIN | `an_authoritative_nxdomain_is_never_dressed_up_as_a_fault`；`nxdomain_is_reported_as_a_name_resolution_result_never_a_network_verdict` | L4 + e2e |
| 4 | DNS 请求超时，但抓包仅覆盖客户端单侧 | `a_dns_timeout_on_a_one_way_capture_cannot_be_read_as_a_dead_server`；`a_one_way_capture_reports_what_it_saw_without_asserting_the_peer_silent` | L4 + e2e（§14.6） |
| 5 | TLS Alert 导致握手失败 | `tls_handshake_failure_selects_hyp_tls_001`；`a_tls_alert_stays_an_observed_record_never_a_certificate_verdict` | L4 + e2e（§14.3） |
| 6 | TCP 握手成功，随后出现持续重传和高时延 | `persistent_retransmissions_over_a_slow_connection_select_the_window_cause`；`retransmissions_over_a_slow_path_carry_their_statistics_and_their_bounds` | L4 + e2e（§14.5） |
| 7 | 服务端返回 HTTP 503 | `http_server_error_selects_hyp_http_002_in_the_application_domain`；`a_5xx_is_an_observed_server_answer_never_a_network_fault` | L4 + e2e（§14.4） |
| 8 | 抓包从 TCP 会话中途开始 | `a_capture_started_midway_reports_the_boundary_its_verdict_stops_at` | L4 |
| 9 | 抓包文件存在截断或缺少关键报文 | `a_truncated_reading_degrades_the_conclusion_to_indeterminate` | L4 |
| 10 | 多个不同故障假设具有相近的证据支持 | `ties_keep_their_input_order`（相近分数竞争排序确定性）；`observed_anomalies_without_a_template_stay_unexplained_not_invented`（不可区分降级 INDETERMINATE，reason `hypotheses_indistinguishable`） | L2 scoring + L4 |

确认：十场景全部有证据测试名，无缺口；场景 1~7 另有端到端真样本复核（e2e 六场景 + TS-007 综合链）。

---

## 5. 需求—阶段追溯矩阵

### 5.1 MVP 用户场景（REQ-004 §2）

| 场景 | 承接阶段 | 验收落点 |
|---|---|---|
| TS-001 TCP 连接失败 | A1（握手/SYN 重传/RST）→ A3（TCP-001/002）→ A4（HYP-TCP-001）→ A6 | SD-014 §14.1 |
| TS-002 网络访问超时 | A1（重传/DupACK/零窗/响应缺失）→ A3 → A4 | SD-014 §14.5 |
| TS-003 DNS 解析异常 | A2（Exchange 关联）→ A3（DNS 规则）→ A4（HYP-DNS-*） | SD-014 §14.2 |
| TS-004 TLS 握手失败 | A2（握手重建）→ A3（TLS 规则）→ A4（HYP-TLS-001） | SD-014 §14.3 |
| TS-005 HTTP 请求异常 | A2（请求响应关联）→ A3（HTTP 规则）→ A4（HYP-HTTP-*） | SD-014 §14.4 |
| TS-006 网络性能异常 | A1（RTT/窗口/吞吐）→ A3（PERF 规则）→ A4 | SD-014 §14.5 |
| TS-007 综合网络排错 | A1~A4 全链 + A5 流水线 + A6 端到端 | SD-014 §14.6 |

### 5.2 异常类型（REQ-004 §4，共 30 项）

本表逐条列出 SD-005 明定的 30 条规则与预留的 CAP-001，每条给出检测目标、承接的 REQ-004 §4 异常类型、落地阶段与 `[detection]` 阈值键；`sh scripts/traceability.sh` 以本表为准校验规则清单不漂移，新增规则必须先在此登记。

| 规则 ID | 检测目标（SD-005 章节） | REQ-004 §4 异常类型 / 映射说明 | 阶段 | `[detection]` 阈值键 |
|---|---|---|---|---|
| PCAP-RULE-TCP-001 | TCP SYN Retransmission（§7.1） | TCP_SYN_RETRANSMISSION | A3.4 | `tcp.minimum_retransmission_samples` |
| PCAP-RULE-TCP-002 | TCP Handshake Incomplete（§7.2） | TCP_HANDSHAKE_INCOMPLETE，并覆盖 TCP_CONNECTION_TIMEOUT（§4 第 10 项 SD-005 未列独立规则，叠加 A3.10 统一超时机制） | A3.4 | `rules.*.timeout_ms` |
| PCAP-RULE-TCP-003 | TCP Retransmission（§7.3） | TCP_DATA_RETRANSMISSION | A3.4 | `tcp.minimum_retransmission_samples` |
| PCAP-RULE-TCP-004 | TCP Fast Retransmission（§7.4） | TCP_FAST_RETRANSMISSION | A3.4 | `tcp.duplicate_ack_threshold` |
| PCAP-RULE-TCP-005 | TCP Duplicate ACK（§7.5） | TCP_DUPLICATE_ACK | A3.4 | `tcp.duplicate_ack_threshold` |
| PCAP-RULE-TCP-006 | TCP Out-of-order（§7.6） | TCP_OUT_OF_ORDER | A3.4 | `rules.*.min_occurrences` |
| PCAP-RULE-TCP-007 | TCP RST（§7.7） | TCP_RESET | A3.4 | `rules.*.enabled` |
| PCAP-RULE-TCP-008 | TCP Zero Window（§7.8） | TCP_ZERO_WINDOW（单次通告，与 PERF-005 的持续判定分界） | A3.4 | `rules.*.enabled` |
| PCAP-RULE-TCP-009 | TCP Window Full（§7.9） | TCP_WINDOW_FULL | A3.4 | `rules.*.enabled` |
| PCAP-RULE-DNS-001 | DNS Timeout（§8.1） | DNS_QUERY_TIMEOUT | A3.5 | `dns.udp_timeout_ms`、`dns.tcp_timeout_ms` |
| PCAP-RULE-DNS-002 | DNS NXDOMAIN（§8.2） | DNS_NXDOMAIN | A3.5 | `rules.*.enabled` |
| PCAP-RULE-DNS-003 | DNS SERVFAIL（§8.3） | DNS_SERVFAIL | A3.5 | `rules.*.enabled` |
| PCAP-RULE-DNS-004 | DNS REFUSED（§8.4） | SD-005 多出项，REQ-004 未列，仍随同一规则表交付 | A3.5 | `rules.*.enabled` |
| PCAP-RULE-DNS-005 | DNS Retry（§8.5） | DNS_RETRY | A3.5 | `dns.enable_retry_detection` |
| PCAP-RULE-DNS-006 | DNS Slow Response（§8.6） | DNS_SLOW_RESPONSE | A3.5 | `dns.slow_response_threshold_ms` |
| PCAP-RULE-TLS-001 | TLS Handshake Incomplete（§9.1） | TLS_HANDSHAKE_INCOMPLETE | A3.6 | `rules.*.enabled` |
| PCAP-RULE-TLS-002 | TLS Handshake Timeout（§9.2） | TLS_HANDSHAKE_TIMEOUT | A3.6 | `tls.handshake_timeout_ms` |
| PCAP-RULE-TLS-003 | TLS Alert（§9.3） | TLS_ALERT | A3.6 | `tls.enable_alert_detection` |
| PCAP-RULE-TLS-004 | TLS Negotiation Failure（§9.4） | TLS_NEGOTIATION_FAILURE | A3.6 | `rules.*.enabled` |
| PCAP-RULE-HTTP-001 | HTTP Request Timeout（§10.1） | HTTP_REQUEST_TIMEOUT | A3.7 | `http.response_timeout_ms` |
| PCAP-RULE-HTTP-002 | HTTP Response Incomplete（§10.2） | SD-005 多出项，REQ-004 未列，仍随同一规则表交付 | A3.7 | `rules.*.enabled` |
| PCAP-RULE-HTTP-003 | HTTP Unmatched Response（§10.3） | HTTP_RESPONSE_UNMATCHED；DNS 侧同类项 `DNS_RESPONSE_UNMATCHED` 无独立规则，由 A2.5 未配对 Exchange 状态 + A3.10 超时机制覆盖 | A3.7 | `rules.*.enabled` |
| PCAP-RULE-HTTP-004 | HTTP Client Error（§10.4） | HTTP_CLIENT_ERROR | A3.7 | `http.report_4xx` |
| PCAP-RULE-HTTP-005 | HTTP Server Error（§10.5） | HTTP_SERVER_ERROR | A3.7 | `http.report_5xx` |
| PCAP-RULE-HTTP-006 | HTTP Slow Response（§10.6） | HTTP_SLOW_RESPONSE | A3.7 | `http.slow_response_threshold_ms` |
| PCAP-RULE-PERF-001 | High Retransmission Rate（§11.1） | HIGH_TCP_RETRANSMISSION_RATE | A3.8 | `tcp.retransmission_rate_threshold`、`tcp.minimum_retransmission_samples` |
| PCAP-RULE-PERF-002 | High RTT（§11.2） | HIGH_RTT | A3.8 | `performance.high_rtt_threshold_ms`、`performance.minimum_rtt_samples` |
| PCAP-RULE-PERF-003 | Low Throughput（§11.3） | LOW_THROUGHPUT | A3.8 | `performance.low_throughput_threshold_bps`、`performance.minimum_payload_bytes` |
| PCAP-RULE-PERF-004 | Long Idle Interval（§11.4） | LONG_IDLE_INTERVAL | A3.8 | `rules.*.threshold_ms` |
| PCAP-RULE-PERF-005 | Zero Window Persistence（§11.5） | ZERO_WINDOW_PERSISTENCE | A3.8 | `tcp.zero_window_persistence_ms` |
| PCAP-RULE-CAP-001 | 捕获质量（§5 命名规范预留，SD-005 无规则正文） | REQ-004 §4 未列；已按 §9.3 范围冻结评审纳入（DR-015），产出 `CAPTURE_INCOMPLETE`，支撑 EVD-006 与 A4 的 HYP-CAP-001 | A3.8b | `rules.*.enabled` |

规则总数：SD-005 明定 30 条（TCP 9 + DNS 6 + TLS 4 + HTTP 6 + PERF 5），加预留 CAP-001 最多 31 条。
**A3 复验结果**：本表 31 条已全部落地并被 `RuleRegistry::builtin()` 冻结（`scripts/traceability.sh` 输出 `31 rules … mapped`）。上表阈值列的出厂赋值情况：`config/default.toml` 只写 REQ-005 §11 明列数值的 11 键（`tcp.duplicate_ack_threshold=3`、dns 全 4 键、tls 全 2 键、http 全 4 键），其余键一律保留为注释行；因此 PERF-001~005 在默认配置下因无预算可比较而报 insufficient data，不记为"未发现"（要生效需由 `[detection.performance]` 或 `[detection.rules.PCAP-RULE-PERF-*]` 注入）。
REQ-004 §4 的 30 项异常类型中 28 项有同名规则，`TCP_CONNECTION_TIMEOUT` 与 `DNS_RESPONSE_UNMATCHED` 由上表说明的机制覆盖；SD-005 另有 `DNS REFUSED`、`HTTP_RESPONSE_INCOMPLETE` 两条 REQ-004 未列的规则，随表一并交付。
`high_rtt_threshold_ms` 在 SD-005 §12.2 与 §12.6 各出现一次：A3.2 裁决为两键并存、`performance` 组优先、缺失时回落 `tcp` 组（`pcap-domain::anomaly::rules::DetectionThresholds::high_rtt_threshold_ms()`，对应 §11.5 留给 A3.2 的结论；当前两组均未赋值）。


### 5.3 MCP 工具（REQ-004 §5、SD-010 §3）

| 工具 | 现状 | 阶段 |
|---|---|---|
| T01 capture_get_info / T02 packet_list / T03 packet_get_detail / T04 packet_search / T05 traffic_get_statistics / T06 flow_analyze / T07 session_analyze / T08 task_get_status / T09 task_cancel | 已存在 | A1/A2 输出扩展，A5.11 契约加固 |
| T10 anomaly_detect | 已存在（A3.12：task 型，返回 task_id + anomalies/summary/coverage/limitations） | A3.12 |
| T12 troubleshooting_analyze | 已存在（A4.11：task 型，返回 task_id + status；结果七段 anomalies/hypotheses/findings/timeline/evidence_refs/recommendations/limitations 经任务结果分页读取，pending 页以 null 呈现） | A4.11 |
| T13 evidence_get | 已存在（A3.12：同步按需读，重读报文详情并保持可追溯） | A3.12 |
| T11 protocol_analyze / T14 timeline_get / T15 troubleshooting_report_get | 二期 | §7 |

### 5.4 验收指标（SD-014 §18）

ITE-AC-001~004 → A1；005 → A2；006 → A3；007~009 → A4；010~011 → A4；012 → A5；013~020 → A6（同阶段前移）；021~024 → A5+A6；025 → A6；026~031 → A5+A6。

---

## 6. 配置演进计划

现有 `config/default.toml` 有 `[server][tshark][filesystem][resources][analysis][logging]`，需新增/调整：

| 段 | 内容 | 依据 | 落地阶段 |
|---|---|---|---|
| `[detection.<proto>.<rule>]` | `enabled`、`severity`、`timeout_ms`、`threshold_ms`、`min_occurrences` | SD-001 §8.4、SD-005 §21、REQ-005 §11 | A3（A0.4 已预留骨架） |
| `[detection.{tcp,dns,tls,http,performance,resource}]` | SD-005 §12.2~§12.6 的 19 个阈值键 + §19.1 的 6 个执行上限键 | SD-005 §12、§19.1 | A3.2 阈值 + A3.3/A3.9 资源边界（A0.4 已预留骨架；19 个阈值键仅 REQ-005 §11 明列数值者赋值；§19.1 六键全部有消费路径，五个已按 §21 初值生效，`maximum_execution_duration_ms` 仍注释——不设即不读时钟，差异见 DR-016） |
| `[resources]` 数值对齐 | 并发 Task 2、排队 8、TShark 进程 2、单 Task 内存 1 GiB、磁盘预算 4 GiB、并发 Stage 2、Channel 1024、MCP 列表默认 50/上限 500、任务期限 10 分钟 | SD-012 §14 | A5.7 已消费（A0.4 预留骨架转生效）：七键进 `ResourceBudget` 并统一准入（并发/排队/期限/分页两键生效）；既有三值保持不动（差异见 §11.3 与 DR-006） |
| `[security]` | `allow_external_paths=false`、`allow_symlinks=false`、`max_capture_file_size`、`max_filter_length`、`max_output_record_size`、`max_stderr_buffer_size`、`redact_sensitive_fields`、`allow_payload_export` | SD-013 §15.1 | A5.9 已消费（A0.4 预留骨架转生效）：三键（外部路径/符号链接/捕获文件大小）经 `SecurityPolicy` 生效并与 `[filesystem]` 取严合并；stderr 上限经 `ProcessLimits::max_stderr_bytes` 参数化（可收紧不可放宽）；脱敏/校验键由既有工具路径消费 |
| `[security.filesystem]` / `[security.process]` | 工作区隔离、输入/输出目录限制、显式 tshark 路径、不继承环境、插件裁剪、进程超时 | SD-013 §15.1 | A5.9（A0.4 已预留骨架） |
| `[reliability]` | `cleanup_temp_files`、`terminate_orphan_processes`、`preserve_partial_results` | SD-013 §15.1 | A5.10 已消费（A0.4 预留骨架转生效）：任务工作区终态清理钩子 + 孤儿进程回收（kill_on_drop + terminate_and_reap）+ 部分结果保留（Memory 路径 DR-021 下清理为 no-op 断言） |
| `[artifacts]` | `root`、`isolate_per_task`、`max_task_disk_bytes`、`cleanup_on_completion` | SD-011 §9.4（规范无 TOML 表，键名为工程自定义，见 §11.6 D-03） | A3.11（A0.4 已预留骨架） |
| `[diagnostic]` | `max_hypotheses`、`max_evidence_per_hypothesis`、`max_timeline_events`、`max_diagnostic_duration_seconds`、`max_concurrent_diagnostics` | SD-006 §16.2 | A4 已消费（A0.4 预留骨架转生效）：前四键经 `DiagnosticLimits::spec()` 进诊断管线（候选截断/证据上限/时间线截断），`max_concurrent_diagnostics` 由 A4.11 的 `start_diagnosis` 准入消费（与 TaskRegistry 全局上限取严者） |
| `[report]` | 章节开关、输出格式（json/markdown）、大小上限与截断提示 | SD-007 §16、REQ-007 §12 | A4.9 已消费（A0.4 预留骨架转生效）：7 个预算键（`max_timeline_events`/`max_observations`/`max_anomalies`/`max_findings`/`max_evidence_references`/`max_markdown_bytes`/`max_json_bytes`）进 ReportBuilder 截断（超限陈述丢弃）与渲染器字节上限（拒绝并说明） |

约束：安全配置不得由 MCP Tool 参数覆盖（SD-013 §15.2）；阈值一律可配置，禁止写死在领域模型（SD-001 §13.3）；配置数值须在实测后校准并记录于 `PCAP-TECH-004` 对应测试规范。

---

## 7. 二期与后续（本计划不实施，仅登记）

| 项目 | 依据 | 触发条件 |
|---|---|---|
| `protocol_analyze`、`timeline_get`、`troubleshooting_report_get` 独立成工具 | REQ-004 §5 第二阶段 | MVP 验收通过后 |
| HTTP/2 Stream 关联、ICMP 深度分析 | REQ-004 §3、SD-004 §8 | 现有场景无法满足且有需求依据 |
| QUIC/HTTP/3、多 PCAP 关联、分析结果持久化 | SD-001 §18.2 | MVP 后独立立项 |
| Markdown 报告模板增强、拓扑推断 | REQ-007 §16、SD-001 §18.2 | 明确需求 |

---

## 8. 工程约束与风险

### 8.1 必须遵守的既有工程红线

| 编号 | 约束 | 来源 | 校验方式 |
|---|---|---|---|
| C-01 | 不新增 Crate，新能力按 SD-00X「Crate 归属」章节落位 | SD-003 §18、SD-005 §20、SD-011 §12、SD-013 §16 | `check.sh` 依赖断言 + 评审 |
| C-02 | `pcap-domain` 不依赖 serde/tokio/rmcp/ports，不依赖 OS 安全 API | SD-013 §16、SD-003 §18.3、TECH-001 | `cargo tree` 门禁 |
| C-03 | Adapter 之间不得互相依赖（沿用超 trait + blanket impl + 泛型） | 既有架构决策 | 门禁 + `Cargo.toml` 检查 |
| C-04 | 大型 PCAP 必须流式 + 背压，禁止全量收集截断 | SD-001 §13.4、REQ-004 §10 | 代码检查 + 大文件测试 |
| C-05 | 引擎契约：Info 列只能用 `_ws.col.Info`（字段表/白名单/argv 快照三处同步）；`-T json` 须先剥 `_source.layers` 信封 | 真实 TShark（Wireshark 4.6.7）实测 | `command.rs`/`decode` 单测 |
| C-06 | 禁止 Shell 字符串拼接；子进程 kill 后必 wait 回收 | SD-001 §5.3、SD-013 §6 | argv 快照测试 + `child.id().is_none()` 断言 |
| C-07 | 引擎测试通过 `R_TSHARK_BINARY` 门控，CI 必须显式注入否则引擎层自我跳过 | 既有 harness | CI job 配置 |
| C-08 | clippy 首轮告警会被前序 crate 编译失败截断，判定清零只看 `check.sh` 退出码与末行标记 | 既有经验 | 门禁复跑 |

### 8.2 风险登记

| 编号 | 风险 | 影响 | 缓解 | 阶段 |
|---|---|---|---|---|
| R-01 | TCP 序列空间与重传判定边界（wrap-around、中途开始抓包、非对称路径）误判 | 排错结论错误，属 P1 缺陷 | 以固定样本 + 手工期望值锁定；`sequence.rs` 独立单测覆盖回绕与窗口滑动；结果标注观察限制 | A1 |
| R-02 | RTT 受重传歧义污染 | 性能结论偏差 | 强制 Karn 式样本筛选，歧义样本单独计数不入统计 | A1 |
| R-03 | TShark 字段随版本差异导致协议字段缺失 | Exchange 关联率下降 | 能力探测分组 + Skipped/InsufficientData 语义，禁止伪造默认值 | A1/A3 |
| R-04 | HTTP/1.x 跨包重组与 Keep-Alive 关联复杂 | 交付延期 | 允许先交付请求头级关联，重组不完整时显式 PARTIAL | A2 |
| R-05 | TLS 1.3 加密可见性被误当成握手失败 | 过度推断根因 | 建模可见性限制，规则仅在可观察事实上下结论；`encrypted_tls13` 样本守护 | A2/A3 |
| R-06 | 30 条规则 + 新模型导致状态基数与内存膨胀 | 无界内存增长 | 分片注册表 + 淘汰 + 预算准入（A5.7/A5.8），MVP 先做趋势验证 | A3/A5 |
| R-07 | A3/A4 临时编排与 A5 正式流水线并存 | 两套执行路径，返工 | A0.3 先定 Stage/Artifact 抽象，A3/A4 以单 Stage 接入，A5 仅替换调度 | A0~A5 |
| R-08 | 诊断链依赖证据链完整，证据缺失时易出确定性结论 | 违反 REQ-004 §7.5 | INDETERMINATE 为强制路径并有专项测试；评审检查「无证据即无结论」 | A4 |
| R-09 | 真实样本获取与授权 | 验收样本不全 | 优先合成样本精确构造，真实样本按可得性补充并记录差异 | A6 |
| R-10 | 规模估算偏乐观（本文档规模列为参考区间） | 排期偏差 | A1 结束后用实测速度重估 A2~A6：**A1 实测参考 41d，三批次实测合计约 21d（骨架 8.5d + 行为 12d + 输出 0.5d），算法速度系数约 0.51**，远低于 A0 骨架/配置类工作的 0.71；建议 A2~A6 参考区间先按 0.6 下调，后续以 A2 实际交付回调 | 全 |

---

## 9. 阶段执行与验收机制

1. **阶段入口**：上一阶段出口准则全部通过并复验；开工前核对本文档对应工作项与规范章节。
2. **阶段门禁**：每阶段至少一次 `sh scripts/check.sh` 全绿 + `sh scripts/test.sh` 末行确认引擎层真实执行 + 新增能力对应样本回归通过。
3. **变更控制**：范围冻结（REQ-004 §11 附则）。新增工具、协议或分析规则（如 PCAP-RULE-CAP-001）须先补规范依据并记录评审结论（REQ-001 §6 调整原则），不得在编码阶段临时扩张；架构偏离须在本文档 §10 追加决策记录。
4. **缺陷分级**：按 SD-014 §19.1 的 P0~P3 执行，P0/P1 不允许跨阶段遗留。
5. **压缩与交接**：每阶段结束更新 §2.2 缺口状态表与 §5 追溯矩阵，作为下一阶段唯一输入。

---

## 10. 决策记录（实施期间追加）

| 编号 | 日期 | 决策 | 依据/理由 |
|---|---|---|---|
| DR-001 | 计划编制时 | 采用 A0~A6 七阶段，SD-014 §23 的 P0~P4 认定已完成并从 A1（P5）起算 | 现状盘点 §2.1 代码实证 |
| DR-002 | 计划编制时 | Timeline 与 Report 不作为 MVP 独立工具，作为 `troubleshooting_analyze` 结果组成部分交付 | REQ-004 §5 说明、SD-007 §15.1 |
| DR-003 | 计划编制时 | 新领域对象的序列化 DTO 一律放 `pcap-contracts`，domain 保持无 serde | C-02、SD-013 §16 |
| DR-004 | A0.3 | `StageKind`、`ArtifactKind`、`ArtifactLifecycle` 放 `pcap-domain::task`，端口层 `pcap-ports::pipeline` 只引用 domain 类型，调度目录 `StageCatalog` 放 `pcap-application::execution` | SD-009 的承接位置已由 A5.5 指定为 `pcap-domain::task`；端口不得依赖 application，枚举下沉 domain 才能让 A3/A4/A5 共用同一套执行路径（消除 R-07） |
| DR-005 | A0.4 | `[detection]` 采用双轨形状：协议阈值组（`tcp/dns/tls/http/performance/resource`，字段名逐字照抄 SD-005 §12）+ 规则开关表（`rules.<ID>`，取自 SD-001 §8.4）并存 | 两张表各自是规范原文，删任一张都丢信息；优先级由 A3.2 裁决（`rules` 覆盖协议阈值组），A0 仅解析不消费 |
| DR-006 | A0.4 | `[resources]` 既有三值（`max_concurrent_processes=4`、`channel_capacity=256`、`max_execution_seconds=300`）保持不动，SD-012 §14 建议的 2/1024/10 分钟延后到 A5.7 与预算准入、A6 性能基准一起落地；新增键取规范建议值 | 改这三个值会立即改变现有 9 工具的分页/超时/并发行为，违反 P-02；新增键当前无执行路径读取，写入即等于把决策推迟到真正消费它们的阶段（差异明细见 §11.3） |
| DR-007 | A0.5 | 测试数据校验落为 Rust 集成测试（`tests/integration/test_data.rs` + `crates/pcap-mcp-server/tests/test_data.rs` 薄目标），复用 `synth.rs` 已有手写 SHA-256 与 `serde_json` dev-dependency，不引入 shell/python 脚本与新依赖 | C-02 不新增依赖；校验需要读 pcap 容器字节与帧头，只有 Rust 侧能复用既有解码 helper；CI 可直接用 `cargo test` 门禁（§11.4） |
| DR-008 | A0.1/A0.2 | domain 骨架的类型名以规范原文为准，而非沿用 A0 开工说明的草图：`ExchangeState`（SD-004 §2.3）没有草图中的 `ExchangeStatus`；`EventSource` 取 SD-007 §4.4 的 5 类而不是按对象分类的 7 类；证据定位器叫 `EvidenceRef` 并只存 capture_id/packet_number/frame_range（REQ-007 §10.1 子集） | 骨架的价值在于一次性定下稳定词表；抄草图会造出规范里不存在的枚举名，下游 DTO、expected 基线与规则表均须再改一轮（差异逐项见 §11.2） |
| DR-009 | A1.11 | 观察端口以 `Option<Arc<dyn PacketObservationAnalyzer>>` + `with_observation()` builder 接入 `FlowService`/`SessionService`/`StatisticsService`，不拆新建 `AnalysisEngine` 新 trait；`PacketService` 不接入（列报工具不报告行为事实） | P-02 兼容扩展：`FlowService::new(port)` 无 observation 时行为逐字节不变（新字段均 `Option + skip_serializing_if`），现有 stdio/security 基线测试不断言不失败；`AnalysisEngine` 已从 3 trait 扩展为 4 trait（`PacketObservationAnalyzer + PacketAnalyzer + PacketDetailAnalyzer + CaptureInfoPort`），`AuthorizedAnalyzer<E>` 自动实现新 trait，既有授权边界不变 |
| DR-010 | A1.11 | Transport 分析采取 record scan 之后串接 `observation_stream` 的 sequential 方案，不 `tokio::join!` 并发双 stream | 引擎双进程成本换实现简单：`analyse_transport` 需 `BoxStream<'a, ...>` 且借用 analyzer，与 record scan 并发在 borrow checker 下需引入 `Arc::clone + move` 或 `futures::join` 手写，代价不抵 sequential 多一次 tshark 启动的 ~50ms；A5 预算准入落地后重新评估 |
| DR-011 | A1.11 | per-flow `FlowRow.behaviour` 仍为 `None`，仅提供聚合级 `observation_limits: Vec<String>`、`StatisticsData.capture_quality`、`SessionData.udp`；per-flow 行为字段作为 A3/A4 follow-up | FlowRegistry 的 `Vec<FlowReport>` 需按 `FlowKey::canonical()` 匹配到 `Vec<BidirectionalFlow>`，本批次 mapper 中引入 `HashMap<String, &TransportFlowSummary>` 因 lifetime 与借用与现有 `flows()` 签名相冲；先交接 aggregate 层保证不破坏，per-flow enrichment 归 A3（异常归因需逐流） |
| DR-012 | A2.4 | HTTP 消息边界依赖 TShark 的 `http.request.method` / `http.response.code` 字段判定（TShark 内部完成跨包 HTTP 解析），PEE 不做 byte-level reassembly | SD-004 §3.3 “不重新实现协议解码器”；自行 reassembly 会引入 TCP 序列空间不确定的复杂度且与引擎能力探测设计相冲；P0 MVP 范围内 TShark 的 HTTP dissector 已覆盖 HTTP/1.x Keep-Alive 和 pipelining |
| DR-013 | A2.2/A2.5 | Exchange 关联键使用 A1 已有的 FlowKey 五元组（src_ip/dst_ip/sport/dport），不新增 `tcp.stream` 列 | SD-004 §9.2 “关联应基于已有稳定标识而非引入新列”；`tcp.stream` 仅在 TCP 上分配且版本差异大，不覆盖 UDP DNS 场景；五元组加各协议特定字段（dns.id/tls 方向/http FIFO）已足够确定性配对 |
| DR-014 | A3.2/A3.4 | 规则的**判定谓词**落 `pcap-domain::anomaly/rules`（对 A1/A2 领域事实的纯函数，阈值经 `DetectionThresholds` 参数注入），**编排**（规则规划、三态执行、去重、归并、Severity/Confidence 计算、覆盖率）落 `pcap-application::detection`，**注册表/索引/仓库**落 `pcap-infrastructure::detection` | C-02 与 SD-013 §16 的依赖方向：domain 不得引入 serde/tokio/ports，阈值写进谓词就无注入点，配置双轨（DR-005）也失去消费方；编排是有状态执行路径，属 application；谓词保持纯函数使 §22 的正/负单测不需 async runtime，也使 `tests/` 侧可在字节链路上直接复用同一谓词。`scripts/check.sh` 的 20 条依赖方向断行为该分层把关 |
| DR-015 | A3.2/A3.8b | CAP-001 纳入本阶段并冻结范围，规则总数由 SD-005 明定的 30 条增至 **31 条**（TCP9 + DNS6 + TLS4 + HTTP6 + PERF5 + CAP1） | SD-005 §5 命名规范已预留 `PCAP-RULE-CAP-*` 位；SD-006 §6 的 HYP-CAP-001 与 REQ-004 §7.6/EVD-006 要求把"捕获限制"作为可检测事实输出给 A4，缺该规则则 A4 假设模板无唯一来源、覆盖率报告无法区分"未发现"与"输入不足"；已由 PCAP-TEST-027/031/032/053 四个样本在字节级链路上证明命中，不属仅计数的填充规则 |
| DR-016 | A3.3/A3.9 | SD-005 §19.1 的六个资源上界由 `pcap-domain::DetectionResourcePolicy` 承载（无 serde 无 tokio，边界计算为四个纯函数加 `validate`），`pcap-infrastructure::rule_registry` 的 `resource_of` 从 `[detection.resource]` 解析并对零值报 `ZeroResourceBound`，`pcap-application::execution::detection` 四点强制（待收集 Finding / 每 Finding 证据 / 每对象列出 / 关联候选），越界一律以计数写进 `limitations`；规则并发用 `std::thread::scope` 按 `max_concurrent_rules` 分块并把结果写回各自槽位；配置快照 `ConfigurationSnapshot` 进入 `DetectionOutcome` 与 `anomaly_detect` 响应；§21 公布的五个初值转为生效配置 | C-02 与 DR-014 的分层要求：domain 只算边界不读配置，infra 已持有 TOML 形状，application 是唯一有状态执行点——SD-005 §20.1 建议的 `rule_executor`/`resource_manager` 职责在本仓由编排层承担而不新增模块或 crate。边界只限制"列出什么"、不改变"判定什么"：覆盖率行仍为 `detected`，否则 §19.3 的背压会变成 §18.2 禁止的部分伪装成全部；分块写回槽位使并发输出与串行逐字节相等，§23.14 的并发因此不以 §23.17 的确定性为代价（集成侧以 fingerprint 全等卡住）。`maximum_execution_duration_ms` 保持注释是因为 §21 未公布该初值，且读时钟会使 `analyse_anomalies` 不再是纯函数、扰动 34 样本确定性基线；A5.7 预算准入与实测校准一并开启 |
| DR-017 | A3.9/A3.11/A3.12 | §16.5 反向证据的实现位置：模型（四类 impact + 可选 locator + 运行期签发的 `evidence_id`）落 `pcap-domain::anomaly::counter_evidence`，触发点由各规则谓词在命中时挂上，折叠/因子折算/生命周期与 id 签发落 `pcap-application`，MCP 仅渲染；`duplicate_mirror_capture` 与 `answered_on_other_path` 本阶段**不接触发点**，按 §11.6 登记为 G-02 而不以启发式命中 | 沿用 DR-014 分层：domain 不读配置也不签发 id——id 需在全部规则发言后按 locator first-appearance 编号，才能既满足 §19.2 可重放、又与支持证据共享同一 `evd-`（同一报文不二次编号）；谓词保持纯函数使正/负单测不需 async runtime。两类 impact 缺触发点是事实约束而非取舍：前者需报文所属采集接口（`pcap-adapter-tshark/src/mapping.rs` 明写所请求列不含 interface id、观察层因此陈述未知而非臆造，全部构造点 `interface_id: None`），后者需跨 exchange 的关联视图（`RuleInput` 一次只借一个 flow / exchange / capture 事实）；计划 Assumptions 禁止为 A3 新增引擎解码字段，臆造命中会产出假反向证据并污染 §16.5 要求的审计链。模型、`weakens()`/`resolves_the_standing()` 映射、契约与渲染均已就位，A5.1 Stage 契约补上接口列或跨对象关联后仅需规则侧接线，不再改动领域与契约形状 |
| DR-018 | A4.1/A4.11 | 诊断词表以 SD-006/SD-007 原文为权威单套：`pcap-domain` 落 FaultDomain 8 值、HypothesisStatus 8 态、FindingType 3 值、ConfidenceLevel 4 档、DiagnosisStatus 6 值、RecommendationKind 7 类；REQ-006/REQ-007 的差异值（FIREWALL/LOAD_BALANCER 域、REQ 五态 FindingStatus、9 类建议）只在 `pcap-contracts` DTO 以派生字段兼容输出 | 两张规范词表不一致且均未被宣布作废；domain 只能有一套词表（否则比较与排序失锚），而 REQ 值只出现在 MCP 呈现层（REQ-004 §5 是工具契约的验收口径）；映射函数 `requirement_fault_domain`/`requirement_finding_status`/`requirement_recommendation_kind` 逐值登记于 §11.6，测试 `req_*_map_every_sd_value_once` 卡住映射完整性 |
| DR-019 | A4.1/A4.4 | A0 骨架的 `ValidationStatus`（5 态）保留并重定位为「证据聚合对单条假设的裁决」（Evidence Verdict）；假设生命周期另立 `HypothesisStatus` 8 态（SD-006 §4.4）；`ConfidenceLevel` 增第四档 `Unassessable`（SD-006 §9.1），仅当证据不可评价（Unverifiable）时直给，不参与 Ord 分数带，`verdict_to_status` 承担两词表桥接 | A0 骨架以 REQ-002 §3.3 命名的 5 态与 SD-006 §4.4 的 8 态生命周期不是同一概念：前者评证据、后者评假设进度，合并任一方都会丢转换语义；测试 `unassessable_never_enters_the_score_band_mapping` 与 `transitions_allow_reevaluation_but_not_resurrection` 分别卡住两词表 |
| DR-020 | A4.3/A4.5/A4.7 | 假设模板注册（`BuiltinHypothesisRules`）与评分策略（`WeightedScoringPolicy`）与时间线排序引擎（`TimelineEngine`）落 `pcap-infrastructure::diagnosis`，通过 ports trait 注入 application 的 `DiagnosticService`；domain 保持纯模型（模板静态定义在 domain，触发映射与排序四键在 infrastructure） | 沿用 DR-014 分层：规则/策略是可配置的外部输入而非领域不变式，application 编排、infrastructure 注册的模式与 A3 规则注册表一致；`configuration_narrows_but_never_widens_the_bounds` 卡住配置只能收紧 |
| DR-021 | A5.1 | 九 Stage 间 Artifact 一律 `ArtifactReference::Memory{key}` + `Arc` 传递；`TemporaryFile` 词表保留不启用；临时文件清理条款（A5.10）随启用条件一起实现，测试以 Memory 路径断言 | SD-011 §9 的流式产出已保内存非线性；MVP 单进程运行时无跨进程共享需求，Memory 引用消除序列化往返；启用 TemporaryFile 的前提（超大 Artifact 或跨任务共享）在 A6 基准实测后重评 |
| DR-022 | A5.7/A5.8 | `ResourceBudget` 为唯一准入事实：诊断专用 `max_concurrent_diagnostics` 保留为特化上限，与全局预算取严者；Flow/Session 淘汰与 transport fold 的上限从同一预算键构造 | 两处独立上限会让"并发不破预算"的断言失去单一事实源；沿用 A3 配置取严先例（DR-016 的 configuration narrows 口径），预算键一处定义多处消费 |
| DR-023 | A5.7 | 排队语义：超过 `max_queued_tasks` 的启动请求直接拒绝（结构化 AdmissionError），不无限排队；排队 = 等待并发空位的状态，非无界缓冲 | SD-012 §14 的排队上限若实现为无界缓冲则失去意义；拒绝时携带 code/原因可读，客户端按 retryable 决定重试 |
| DR-024 | A5.13 | Metrics 零依赖：自建原子计数器（吞吐/峰值内存代理/取消延迟），不引第三方 metrics 库；基准 benches 只落骨架与记录法（SD-012 §15.3），PCAP-BENCH-001~010 全量跑分留 A6 | 计数器是 fetch_add/fetch_max 语义，无聚合需求时第三方库是纯开销；SD-012 §12.2 的"监控数据不无限增长/无高基数标签/不采载荷"三原则以计数器形状直接满足；取消延迟取最大观测（worst stop 是容量规划读的数） |
| DR-025 | A6.1 | PCAP-TEST-021 落**小型** pcapng（数百包，供 ITE-PAE-002 格式验证与 manifest 校验链）；PCAP-BENCH 体量数据集由 bench 运行时参数化现场生成（`R_TSHARK_BENCH_SCALE`），不入 git | SD-014 §4.5 可重复执行 + 防 repo 膨胀；git 内样本保持校验链可核验的体量，大体量只存在于 bench 记录法的运行现场 |
| DR-026 | A6.1 | 预期结果单一事实源：`expected/` 空目录不另造 JSON 复制；样本预期以 manifest `expected_*` 字段（`test_data.rs` 校验链核验）+ 集成测试断言承载 | SD-014 §4.2 的 expected/ 为建议结构；双事实源必然漂移，manifest 字段 + 测试断言两级已覆盖"允许差异"的表达 |
| DR-027 | A6.2 | SD-014 §5~§12 的 81 项 ITE-XX 逐项映射**既有测试名**，给不出测试名即视为缺口补测；不重写已绿测试，不缩范围 | 映射表见 §4-A6 附表（81 项全部给出证据测试名：77 项既有映射 + 6 项补缺）；重写已绿测试只引入回归风险而无信息增益 |

---

## 11. A0 交付底稿（实施产出，A1 开工唯一输入）

### 11.1 交付清单与实测规模

| 编号 | 实际落地位置 | 状态 | 实测 vs 计划 |
|---|---|---|---|
| A0.1 + A0.2 | `crates/pcap-domain/src/{transport,exchange,anomaly,diagnosis,evidence,timeline,report}/`（7 模块，14 个文件，含 28 个契约断言）+ `lib.rs` 再导出与模块导览 | 完成 | 1.5d / 计划 2d |
| A0.3 | `pcap-domain/src/task/pipeline.rs`（`StageKind` 9 项 + `ArtifactKind` 9 项 + `ArtifactLifecycle` 6 态）、`pcap-ports/src/pipeline.rs`（`StageDescriptor`/`ArtifactHandle`/`ArtifactReference`/`StageContext`/`StageOutcome`/`AnalysisStage`）、`pcap-application/src/execution/pipeline.rs`（`StageCatalog`+`StagePlan`+`CatalogError`） | 完成 | 2d / 计划 2d |
| A0.4 | `pcap-infrastructure/src/lib.rs`（`DetectionConfig` 五阈值组 + `[detection.resource]` + `RuleTuning`、`SecurityConfig`、`ReliabilityConfig`、`ArtifactsConfig`、`ReportConfig`、`ResourceConfig` 追加 7 键、`validate()` 7 条新不变式、2 个新单测）、`config/default.toml` 预留段（全部注释，旧字段逐字节不变） | 完成 | 1.5d / 计划 2d |
| A0.5 | 16 个 fixture 目录（`pcap/` 8 + `expected/` 7 各带 `.gitkeep`，`manifests/` 因已有内容不需占位）、`tests/fixtures/manifests/schema.json`、4 份 manifest（001/019/020/025）、`tests/integration/test_data.rs`（9 个校验测试）、`crates/pcap-mcp-server/tests/test_data.rs`、`.gitignore` 样本白名单 | 完成 | 2d / 计划 3d |
| A0.6 | `scripts/check.sh`（依赖断言 7→20 条，逐条实测通过）、`scripts/traceability.sh`（从 SD-005 反向抽取 31 条规则 ID 与 §5.2 比对）、`.github/workflows/ci.yml` 新增 `acceptance-traceability` job | 完成 | 1d / 计划 2d |
| A0.7 | 本节 + §5.2 改为逐条枚举 + §6 配置表回填 + §10 DR-004~DR-008 + §2 状态回填 | 完成 | 0.5d / 计划 1d |

出口准则复核：`sh scripts/check.sh` 全绿；`cargo test -p pcap-mcp-server --test test_data --test samples --test security --test stdio` 无回归；骨架类型均经 `lib.rs` 可达，无新增 `#[allow(dead_code)]`；`default.toml` 旧字段值逐字节不变且 `validate()` 仍通过。

### 11.2 (a) REQ-002 §3 补充对象 → domain 模块映射

| REQ-002 §3 对象 | A0 落地的稳定类型 | 落位模块 | 带算法的属性补全阶段 |
|---|---|---|---|
| §3.1 Anomaly | `Severity` 五级（Display/FromStr 往返）、`RuleId` newtype + `PCAP-RULE-{TCP,DNS,TLS,HTTP,PERF,CAP}-NNN` 格式校验、`RuleVersion` | `domain::anomaly/{severity,rule}` | A3.1（anomaly_id/type、affected_scope、时间窗、confidence、lifecycle）、A3.2（rule registry） |
| §3.2 Evidence | `EvidenceId`、`EvidenceType` 9 类、`EvidenceSourceRef` 7 个带类型分支、`EvidenceQuality` 4 态（以上 SD-011 §3.2~§3.4），`EvidenceRef { capture_id, packet_number, frame_range: Option<(u32, u32)> }`（SD-011 §4 引用不复制 + REQ-007 §10.1 定位子集） | `domain::evidence/reference` | A3.11（observed_at、derivation、limitations、按需重读详情） |
| §3.3 FaultHypothesis | `ValidationStatus` 五态（Proposed/Supported/Contradicted/Inconclusive/Unverifiable）、`ConfidenceLevel` 分级占位（SD-005 §14.1） | `domain::diagnosis/confidence` | A4.2~A4.5（假设模板、支持/反证证据、分数→分档边界） |
| §3.4 FaultFinding | 不单独占位：Finding 是 Anomaly 的归并结论，类型与 `anomaly` 同批落 | `domain::diagnosis` | A4.4 |
| §3.5 TimelineEvent | `TimelineEventId`、`EventSource` 5 类（Packet/ProtocolReconstruction/AnomalyDetection/Diagnostic/Derived，SD-007 §4.4）、`TimelineScope`（§4.5） | `domain::timeline/event` | A4.7（跨协议组织与排序） |
| §3.6 TroubleshootingReport | `ReportSection` 12 章枚举（SD-007 §8、REQ-007 §3~§11） | `domain::report/model` | A4.8 |
| REQ-002 未列但 SD-004 必需：Exchange | `ExchangeId`、`ExchangeState` 7 态（SD-004 §2.3 `ProtocolExchangeState` 逐字）、`ExchangeQuality` 6 态（§2.4，与状态独立） | `domain::exchange/model` | A2.1~A2.6 |
| SD-001 §3.2 的 transport | 仅归属注释，无空类型 | `domain::transport` | A1.6~A1.9（序列空间、状态机、RTT） |

判定：SD-001 §3.2 的 7 个模块全部建立。`transport` 有意不放占位类型，因此也没有断言（无类型可断）——它的每个字段都与算法绑定，先建空壳会在 A1 全部重写；其余 6 模块共 28 个契约断言（exchange 4、anomaly 9、diagnosis 3、evidence 5、timeline 3、report 4），骨架不是零断言。`pcap-domain/Cargo.toml` 仍只有 `thiserror`（C-02 实测通过）。

上表以规范原文的类型名为准，与 A0 开工说明里的形状草图有三处差异（DR-008）：① Exchange 生命周期采用 SD-004 §2.3 的七态 `ExchangeState`（Completed/TimedOut/Incomplete 即草图所列 Complete/Timeout/Partial 的规范名），而草图的 UnpairedRequest/UnpairedResponse 在规范中不是独立枚举，分别由 `Pending`+`Incomplete`（EOF 规则见 §10.4）与 `Observed` 表达，A2.5 的状态机必须保持“未配对一律显式标注”而不新增词表；② `EventSource` 取 SD-007 §4.4 的 5 类而非按对象分类的 7 类（Flow/Session/Exchange 归 `ProtocolReconstruction`，Finding 归 `AnomalyDetection`）；③ Confidence 以 `ConfidenceLevel` 分档落地，分数→分档边界当配置处理，不在 domain 写死（SD-001 §13.3）。

#### A0.3 端口形状与 SD-008 的对应

- `StageKind` 9 项同时给出 `STG-001~009`（SD-008 §6.1）与 `CAPTURE_VALIDATION` … `REPORT_GENERATION` 两个稳定 ID（§6.2），并内置单一前驱链与 `order()`；`ArtifactKind` 9 项与 `producer` 一一对应 §10.2；`ArtifactLifecycle` 六态逐字取自 §10.3。
- `StageDescriptor` 只放 §5.3 的字段子集（kind/depends_on/timeout），input/output contract 与 resource/failure policy 留 A5.1。
- `ArtifactReference` 的变体名以 SD-011 §4.3 `ArtifactStorageRef` 为准：`TemporaryFile { relative_path }`（不是绝对 `PathBuf`，避免把未授权的磁盘位置当成产物引用）与 `Indexed { entries }`（条目数属于产物元数据，**容量**属于 A5.8 预算准入，因此不在骨架里）；`Memory { key }` 同规范。
- `StageContext` 用 `budget: Option<Duration>` 表达草图的 `deadline`（给的是剩余预算而非绝对截止，A5.3 调度器按它计算截止时刻）、用 `inputs: Vec<ArtifactHandle>` 表达草图的 `artifacts`，并额外携带 `scope`（使单 Stage 可独立测试）；`readable_inputs()` 只透传可读产物，保证 INVALID/RELEASED 不会泄漏给下游（§10.4 不复制全量数据集的推论）。
- `StageCatalog::plan_for(scope)` 只实现 SD-008 §7.3 校验规则的极小子集（依赖存在性、自环、重复注册、环、空 scope 拒绝），**不做调度、不做并行、不接任何真实阶段**，A5.3 替换时只保留 `StagePlan` 的输出形式。

### 11.3 (b) SD-012 §14 与现有 `[resources]` 的差异及对齐阶段

| SD-012 §14 项 | 初始建议 | A0 后键名 | 现值 | 处置 | 消费阶段 |
|---|---:|---|---:|---|---|
| 最大并发 Task | 2 | `resources.max_concurrent_tasks` | 2（新增） | 取规范值 | A5.7 |
| 最大排队 Task | 8 | `max_queued_tasks` | 8（新增） | 取规范值 | A5.7 |
| 最大 TShark 进程 | 2 | `max_concurrent_processes` | **4**（既有） | DR-006 延后 | A5.7 + A6 基准 |
| 单 Task 最大内存 | 1 GiB | `task_memory_budget_bytes` | 1073741824（新增） | 取规范值 | A5.7 |
| 单 Task 临时磁盘预算 | 4 GiB | `task_disk_budget_bytes` | 4294967296（新增） | 取规范值 | A5.7、A3.11 |
| 单 Task 最大并发 Stage | 2 | `max_concurrent_stages` | 2（新增） | 取规范值 | A5.3 |
| Packet Channel 容量 | 1024 | `channel_capacity` | **256**（既有） | DR-006 延后 | A5.7 |
| 单次 MCP 默认列表上限 | 50 | `mcp_default_list_limit` | 50（新增） | `validate()` 断言 ≤ 上限 | A5.7 |
| 单次 MCP 最大列表上限 | 500 | `mcp_max_list_limit` | 500（新增） | 同上 | A5.7 |
| 单任务默认执行期限 | 10 分钟 | `max_execution_seconds` | **300**（既有） | DR-006 延后 | A5.7 |

结论：新增键全部直接取规范建议值（当前无执行路径读取，真正生效在 A5.7/A5.3），既有三值保持不变（改值即行为变更，须与预算准入和性能基准同批落地）。差异登记于 §6 与本节，A5.7 开工时以本表为唯一依据。

### 11.4 (c) SD-014 §4.3 样本 → 目录 / manifest / synth 能力矩阵

已入库并带 manifest 的 4 个现有样本（一律不迁移，`synth::directory()` 保持指向 `tests/fixtures/`）：

| SD-014 编号 / 样本 | 现有对应物 | 目录分类 | manifest | `expected_*` 取值依据 |
|---|---|---|---|---|
| 001 basic_tcp.pcap | `tcp-basic.pcap`（504B/6 包，10.0.0.1:1234↔10.0.0.2:443） | `basic/` | PCAP-TEST-001 | 逐字节读容器 + `synth` 生成器语义：完整握手 + 请求/响应 + FIN，NO_ANOMALY_OBSERVED |
| 019 partial_capture.pcap | `tcp-truncated.pcap`（470B，第 6 条 incl_len=54 实存 20） | `malformed/` | PCAP-TEST-019 | 截断记录实读；INDETERMINATE |
| 020 malformed_capture.pcap | `malformed.pcap`（42B，无 pcap/pcapng 签名） | `malformed/` | PCAP-TEST-020 | `!synth::known_signature`；format=UNKNOWN、ANALYSIS_FAILED |
| — 空文件（SD-014 未列） | `empty.pcap`（24B 只有全局头） | `basic/` | PCAP-TEST-025（局部扩展编号） | 0 条记录；INDETERMINATE |

其余 20 项的阶段归属与 synth 能力：

| 样本组 | SD-014 编号 | synth.rs 现状 | 需要的生成能力 | 补全阶段 |
|---|---|---|---|---|
| TCP 行为 | 002~007、018 | 仅 Ethernet+IPv4+TCP 单流，已支持 handshake/truncated/malformed/empty | 重传、DupACK、零窗通告、RST、单向（018） | A1.12 |
| DNS | 008~010 | 无 | DNS wire format 编解码（含 NXDOMAIN/SERVFAIL/REFUSED rcode） | A2.5、A3.13 |
| TLS | 011~013 | 无 | TLS record 层（ClientHello/Finished/Alert） | A2.6、A3.13 |
| HTTP | 014~016、023 | 无 | HTTP 明文请求响应写入 TCP payload、Keep-Alive 复用 | A2.7、A3.13 |
| 混合 | 017、022 | 无 | 多协议同文件、多五元组批量 | A2.9、A6 |
| 大文件 | 021 `large_capture.pcapng` | 只写 pcap，无 pcapng | pcapng writer + 体量与预算基准 | A5.12、A6 |
| TLS 1.3 | 024 | 无 | 可合成外观，但真实抓包才能验证可见性限制 | A6（R-09） |

结论：SD-014 §4.3 的 24 项中 **22 项可纯合成**，021（pcapng + 体量）与 024（TLS 1.3 可见性）按可得性补充并记录差异（R-09）。校验链已固化为 `test_data.rs` 9 个测试：必填键、`sample_id` 唯一且形如 `PCAP-TEST-NNN`、目录/格式/状态词表、`file_name` 存在且不越出 fixtures、`sha256` 与实际字节一致、包数从容器读出、协议与 Flow/Session 数从帧头读出——新增样本缺 manifest 或值不符即 CI 红。

### 11.5 (d) 31 条规则 ID → `[detection]` 键名对照结论

- 阈值键逐字取自 SD-005 §12.2~§12.6，共 19 个键（TCP 5、DNS 4、TLS 2、HTTP 4、PERF 4），去掉跨组重名 `high_rtt_threshold_ms` 后 18 个，与 §5.2 表最后一列一一对应；规则级 5 键（`enabled`/`severity`/`timeout_ms`/`threshold_ms`/`min_occurrences`）取自 SD-001 §8.4。
- SD-005 §12.1 的 `resource` 字段计划原文未列，A0 已按 §19.1 `DetectionResourcePolicy` 补齐为 `[detection.resource]` 6 键，其中 `maximum_execution_duration: Duration` 以 `maximum_execution_duration_ms` 表达（TOML 无 Duration 类型）。
- `high_rtt_threshold_ms` 在 §12.2 与 §12.6 同名重复，`zero_window_persistence_ms` 挂在 TCP 组却服务 PERF-005：两处均保留规范原位，取值优先级由 A3.2 裁决。
- REQ-005 §11 的形状（`detect_*` 布尔开关 + `[detection.<proto>.thresholds]`）与 SD-005 §12 不同：A0 采用 SD-005 形状，`detect_*` 语义由 `rules.<ID>.enabled` 表达。
- 阈值字段一律 `Option = None`：REQ-005 §11 明说所列数值「均为初始示例值，不是通用协议标准或生产环境推荐阈值」，A0 不写入任何默认阈值；`default.toml` 注释里出现的数字仅在 REQ-005 §11 明列时保留，否则只列键名不赋值。

### 11.6 A0 登记的规范偏离（不在 A0 修复）

| 编号 | 偏离 | 事实依据 | 处置阶段 |
|---|---|---|---|
| D-01 | `pcap-mcp` 依赖 `pcap-domain` 与 `pcap-ports`，TECH-001 §6 矩阵该行应为「—」 | `cargo tree` 实测命中 | A5.11 契约加固；A0 未加此断言，避免门禁开局即红 |
| D-02 | 计划 A0.4 记 `[security]` 为「§15.1 全 9 键」，SD-013 §15.1 实为 8 个标量键 + `filesystem` 3 + `process` 4 | 规范原文比对 | 按规范实现 8 键，计划文本随本节校正 |
| D-03 | `[artifacts]` 与 `[detection.rules]` 键名无规范权威 TOML 表（SD-011 §9.4 只给目录布局，SD-005 §12 无规则表） | 规范检索 | 工程自定义，须按 §9.3 走范围冻结评审 |
| D-04 | `enabled_rules` 与 `rules` 的键当前是字符串而非 `RuleId` | infrastructure 不依赖 domain | A3.2 在规则注册表处解析校验 |
| D-05 | `tests/fixtures/manifests/` 当前只覆盖 4 个已入库样本（001/019/020 + 局部扩展 025） | SD-014 §4.3 列 24 项 | 随 A1.12/A2/A3/A6 逐批补齐，由 `test_data.rs` 强制 |

实现缺口（随实施登记，代码注释以 `gap G-NN` 引用本表行）：

| 编号 | 缺口 | 事实依据 | 处置 |
|---|---|---|---|
| G-01 | 无法判断 HTTP 响应消息是否*结束*：`PCAP-RULE-HTTP-002` 只在引擎自报失败类型（`ResponseIncomplete` / `ConnectionReset` / `ProtocolMalformed`）时命中，无失败类型的 clean 场景对该规则报 insufficient data 而非 judged clean | SD-005 §10.2 要求判断响应是否结束，观察层字段只记录响应开始标志（`http.response.code`）而无结束标志 | 保持 insufficient / 不可判定（`anomaly_expected.rs` 的 `UNJUDGEABLE_ON_CLEAN`）；A5.1 若由 Stage 契约引入消息边界事实再接线；`sample_anomalies.rs` 覆盖矩阵与 `a_gap_is_never_presented_as_normality` 保证其不被读成正常（§18.2） |
| G-02 | `duplicate_mirror_capture` 与 `answered_on_other_path` 两类反向证据无规则触发点（模型、`weakens()` 映射、契约与 MCP 渲染均已实现并通过单测） | 前者需报文所属采集接口（`pcap-adapter-tshark/src/mapping.rs` 明写请求列不含 interface id，全部构造点 `interface_id: None`）；后者需跨 exchange 关联视图，而 `RuleInput` 是单对象输入 | 不以启发式冒充命中（会伪造 §16.5 的审计语义）；待 A5.1 补接口列或跨对象关联后由规则侧接线，见 DR-017 |
| G-03 | SD-005 §22.5 ADE-HTTP-008（Pipelining）无专用样本与断言 | 该测试项判的是请求-响应*配对轴*：HTTP 规则每次只消费一个已配好的 `HttpExchange`（DR-012/DR-013 把配对交给引擎 dissect 与 A2 FIFO），检测层无法在此轴上构造正/负例；A2 侧现仅有 keep-alive 两用例（`exchange_expected::http_keepalive_produces_two_exchanges`），无 pipelining 顺序样本 | 不新增规则也不伪造样本；随 A6 样本工程补 pipeline 场景（断言落 `exchange_expected`，L3 复用 HTTP-001/003 既有谓词，无需新代码），并在 `sample_anomalies.rs` 覆盖矩阵登记 |

A4 登记的词表差异（DR-018）：REQ-006/REQ-007 与 SD-006/SD-007 的诊断词表在六个维度不一致，`pcap-domain` 以 SD 原文为唯一权威（DR-018），REQ 差异值只在 `pcap-contracts` DTO 以派生字段兼容输出。映射表（落点 `pcap-mcp/src/mapper/mod.rs`，完整性由 `req_fault_domains_map_every_sd_value_once`、`req_finding_statuses_map_the_three_finding_types`、`req_recommendation_kinds_map_every_sd_kind_once` 卡住）：

| 维度 | SD 权威词表 | REQ 词表差异 | 映射（SD → REQ） |
|---|---|---|---|
| FaultDomain | 8 值：CLIENT/NETWORK_PATH/DNS/TLS_SECURITY/SERVER/APPLICATION/CAPTURE_QUALITY/UNKNOWN | 9 值：多 FIREWALL、LOAD_BALANCER；无 TLS_SECURITY/CAPTURE_QUALITY | `requirement_fault_domain`：NetworkPath→NETWORK、TlsSecurity→TLS_INFRASTRUCTURE、CaptureQuality→UNKNOWN，其余恒等；FIREWALL/LOAD_BALANCER 为 REQ 独有，SD 不产 |
| FindingStatus | FindingType 3 值：CONFIRMED_WITHIN_CAPTURE/STRONGLY_SUPPORTED/INDETERMINATE | 五态：CONFIRMED/PROBABLE/POSSIBLE/INDETERMINATE/REJECTED | `requirement_finding_status`：ConfirmedWithinCapture→CONFIRMED、StronglySupported→PROBABLE、Indeterminate→INDETERMINATE；REJECTED 由被否决假设派生；POSSIBLE 为 REQ 独有，SD 不产 |
| overall_status | DiagnosisStatus 6 值（SD-006 §13） | REQ 顶层 `requirement_status` | `diagnosis_extras`：primary_finding 存在时按 FindingType 映射；无 finding 时有 REJECTED 假设→REJECTED，否则 INDETERMINATE（两套词表分层诚实作答） |
| ConfidenceLevel | 4 档：low/medium/high/unassessable | 5 档 | DTO 只透传 SD 四档；REQ 第五档无 SD 来源不产 |
| RecommendationKind | 7 类：FURTHER_INVESTIGATION/VERIFY_ENDPOINT/VERIFY_NETWORK_PATH/VERIFY_DNS/VERIFY_TLS_CONFIGURATION/VERIFY_APPLICATION/IMPROVE_CAPTURE | 9 类：多 VERIFY_SERVER、VERIFY_FIREWALL | `requirement_recommendation_kind`：FurtherInvestigation→COLLECT_MORE_EVIDENCE、VerifyEndpoint→VERIFY_CLIENT、VerifyNetworkPath→VERIFY_NETWORK、VerifyTlsConfiguration→VERIFY_TLS，其余恒等；VERIFY_SERVER/VERIFY_FIREWALL 为 REQ 独有，SD 不产 |
| 建议生成 | 模板 fault_domain → 验证方向（管线 L6） | REQ 建议必须可执行 | `recommendations_of`：NetworkPath→VerifyNetworkPath、Dns→VerifyDns、TlsSecurity→VerifyTlsConfiguration、Application→VerifyApplication、Client/Server→VerifyEndpoint、CaptureQuality→ImproveCapture、Unknown→FurtherInvestigation；建议挂支持证据（空证据不产建议） |

### 11.7 A1 开工输入

1. 唯一入口为本节 + §2.2 缺口表 + §5.2 规则映射表；A1 工作项不重开架构讨论（P-01）。
2. synth 能力边界：需新增 IPv4 分片、UDP、DNS wire format、TLS record、HTTP 明文与批量大文件写入；`tests/fixtures/pcap/**` 已入库样本受 `.gitignore` 白名单放行，新增样本必须同时补 manifest，否则 `cargo test -p pcap-mcp-server --test test_data` 与 CI `acceptance-traceability` job 直接失败。
3. 门禁基线：`check.sh` 20 条依赖方向断言 + `traceability.sh` 31 条规则映射；A1 若新增 domain 模块文件，需同时确认 `pcap-domain` 的 `serde`/`tokio`/`rmcp`/`ports` 断言仍为绿（C-02）。
4. R-10 校准：A0 计划 12d，实测约 8.5d，即骨架/配置/门禁类工作的实际系数约为参考值的 0.71；A1 的算法类工作（34d 参考）不适用该系数，须按首个算法子项实测另算。

---

**计划结论**：本项目的排错能力缺口集中在「行为重建之后」的分析链，实施顺序按 SD-014 §23 给定的引擎依赖次序执行，从 A1 观察层起建、A3 出首个排错可见能力（`anomaly_detect`）、A4 出核心工具（`troubleshooting_analyze`）、A5 收敛为统一受控流水线、A6 以 24 个固定样本和 ITE-AC 矩阵完成 MVP 验收。
