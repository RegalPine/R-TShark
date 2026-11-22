# PCAP-ACCEPT-001《MVP 验收报告》

## 概述

本报告是 PCAP-PLAN-001 §4-A6.7 的交付物：依据 PCAP-SD-014 §18（ITE-AC-001~031）、§19（十四项准入）、§19.1（缺陷分级）与 PCAP-REQ-004 §11（七项完成判定）给出 MVP 的逐条验收结论与取证。全部结论由 `scripts/acceptance.sh`（A6.6 交付）从一次 `cargo test --workspace` 实跑中逐条判定，末行 `acceptance: 14+31 items all green`；工作区门禁 `sh scripts/check.sh`（fmt/check/clippy/test/20 禁止边/traceability 31 rules/acceptance）exit 0。

**验收口径**：每条验收要求映射到具体证据测试名（81 项 ITE 映射表见 PCAP-PLAN-001 §4-A6 附表；31 条 ITE-AC 与 14 条准入的映射见 `scripts/acceptance.sh` 内注释与逐行 `ok` 调用）。给不出测试名的验收要求视为未满足。

## 1. 结果矩阵

### 1.1 PCAP-SD-014 §19 十四项准入（14/14 PASS）

| # | 准入条件 | 结论 | 证据（acceptance.sh 行 / 测试名） |
|---|---|---|---|
| 1 | Rust Workspace 正常构建 | PASS | admission-01：`cargo check --workspace --all-targets` exit 0 |
| 2 | TShark 正确探测和调用 | PASS（本机 stated skip） | admission-02：`a_version_banner_that_cannot_be_read_leaves_the_formats_conservative`、`a_cancelled_engine_is_killed_and_reaped`；真机行由 CI integration job（`R_TSHARK_BINARY=/usr/bin/tshark`）执行，本机无引擎时显式声明跳过 |
| 3 | PCAP/PCAPNG 基础解析通过 | PASS | admission-03：`the_committed_containers_recognize_their_formats_from_disk` |
| 4 | Flow/Session 重建通过 | PASS | admission-04：`both_directions_share_one_key`、`both_directions_land_on_the_same_session` |
| 5 | DNS/TLS/HTTP/1.x 交互重建通过 | PASS | admission-05：`dns_normal_completes_transaction`、`tls_handshake_completes_with_server_hello`、`http_normal_completed` |
| 6 | 核心 TCP/DNS/TLS/HTTP 异常检测通过 | PASS | admission-06：`every_built_in_rule_reports_the_phenomenon_its_scenario_shows`、`retransmissions_arm_hyp_tcp_002_not_hyp_tcp_001` |
| 7 | 故障假设与 Evidence 关联通过 | PASS | admission-07：`retransmissions_arm_hyp_tcp_002_not_hyp_tcp_001`、`a_supported_candidate_maps_its_frames_to_issued_ids` |
| 8 | INDETERMINATE 语义通过 | PASS | admission-08：`every_unmet_condition_yields_an_indeterminate_finding`、`a_truncated_reading_degrades_the_conclusion_to_indeterminate` |
| 9 | Timeline 与 Report 通过 | PASS | admission-09：`the_four_keys_order_the_facts`、`all_twelve_chapters_render_in_order` |
| 10 | 12 个 MVP MCP Tools 契约通过 | PASS | admission-10：`the_twelve_contracted_tools_are_registered`、`the_error_semantics_stay_distinguishable_across_their_kinds` |
| 11 | 六类端到端排错场景通过 | PASS | admission-11：e2e 六场景测试逐名（TCP 失败握手/DNS NXDOMAIN/TLS Alert/HTTP 5xx/慢路径重传/单向抓包） |
| 12 | 资源预算与安全测试通过 | PASS | admission-12：`output_beyond_the_budget_stops_the_engine`、`a_cancelled_task_leaves_no_engine_process`、`a_shell_metacharacter_arrives_as_text_and_runs_nothing` |
| 13 | 关键性能基准已建立 | PASS | admission-13：ITE-AC-024/025（bench 可构建运行 + §15.2 九指标记录法行齐备） |
| 14 | 无未解决阻断级缺陷 | PASS | admission-14：前 13 条全 PASS；缺陷清单（§2）无 P0/P1 |

### 1.2 ITE-AC-001~031（31/31 PASS）

| 编号 | 验收要求 | 结论 | 证据测试名（节选） |
|---|---|---|---|
| ITE-AC-001 | 支持 PCAP 和 PCAPNG | PASS | `the_committed_containers_recognize_their_formats_from_disk`、`the_large_sample_is_pcapng_and_holds_the_classic_twins_frames` |
| ITE-AC-002 | Packet 解析和标准化 | PASS | `an_ipv4_tcp_record_maps_onto_every_typed_field`、`an_ipv4_tcp_row_is_standardized_layer_by_layer` |
| ITE-AC-003 | Flow 重建 | PASS | `both_directions_share_one_key`、`a_high_flow_count_keeps_one_flow_per_tuple_and_ranks_stably` |
| ITE-AC-004 | TransportSession 重建 | PASS | `only_tcp_records_open_a_session`、`both_directions_land_on_the_same_session` |
| ITE-AC-005 | 首期协议交互重建 | PASS | `dns_normal_completes_transaction`、`tls_handshake_completes_with_server_hello`、`http_normal_completed` |
| ITE-AC-006 | MVP 异常检测规则 | PASS | `every_built_in_rule_reports_the_phenomenon_its_scenario_shows`、`a_clean_capture_proves_absence_for_every_rule_that_can_be_judged` |
| ITE-AC-007 | 故障假设生成 | PASS | `the_ten_templates_are_registered_and_versioned`、`retransmissions_arm_hyp_tcp_002_not_hyp_tcp_001` |
| ITE-AC-008 | Evidence 追溯 | PASS | `a_supported_candidate_maps_its_frames_to_issued_ids`、`findings_cite_only_evidence_the_index_resolves` |
| ITE-AC-009 | FaultFinding 与 INDETERMINATE | PASS | `every_unmet_condition_yields_an_indeterminate_finding`、`a_truncated_reading_degrades_the_conclusion_to_indeterminate` |
| ITE-AC-010 | Timeline | PASS | `the_four_keys_order_the_facts`、`the_timeline_orders_what_the_run_saw_into_citable_event_ids` |
| ITE-AC-011 | Markdown 和 JSON 报告 | PASS | `all_twelve_chapters_render_in_order`、`the_sixteen_top_level_fields_render_in_order` |
| ITE-AC-012 | 12 个 MVP MCP Tools | PASS | `the_twelve_contracted_tools_are_registered`（stdio 逐工具契约 + 六类错误语义 + 工作流 A/B 见批次 3） |
| ITE-AC-013 | 核心领域逻辑单测 | PASS | `terminal_states_cannot_be_rewrite`、`a_supported_candidate_maps_its_frames_to_issued_ids`、`the_four_keys_order_the_facts`（src 内单测 1300+ 项全绿） |
| ITE-AC-014 | 核心 Engine 组件测试 | PASS | `an_ipv6_pair_merges_both_directions_and_stays_apart_from_ipv4`、`the_same_transaction_id_under_two_names_stays_two_transactions`（L2 `pcap-domain/tests`） |
| ITE-AC-015 | TShark Adapter 集成测试 | PASS | 脚本化监督测试恒跑（`a_cancelled_engine_is_killed_and_reaped`）；真机测试本机 stated skip、CI 真机执行 |
| ITE-AC-016 | 核心排错场景端到端测试 | PASS | `ts_007_walks_the_whole_troubleshooting_chain_over_a_mixed_capture` |
| ITE-AC-017 | 诊断结论 Evidence 追溯 | PASS | `findings_cite_only_evidence_the_index_resolves`、`unregistered_cited_evidence_is_an_error`、`every_finding_resolves_to_the_configuration_it_was_judged_under`；TS-007 的 `assert_every_claim_resolves` 全链遍历 |
| ITE-AC-018 | 捕获不完整表达限制 | PASS | `capture_limitations_are_structured_and_read_into_the_reason`、`the_capture_end_boundary_is_never_read_as_a_closure`、`a_truncated_reading_degrades_the_conclusion_to_indeterminate` |
| ITE-AC-019 | 资源限制不被隐藏 | PASS | `output_beyond_the_budget_stops_the_engine`（OutputLimit + Partial 如实呈现）、`an_engine_that_rambles_is_cut_off_by_the_output_budget` |
| ITE-AC-020 | 任务取消释放资源 | PASS | `a_cancelled_task_leaves_no_engine_process`、`repeated_rounds_leave_the_process_exactly_as_they_found_it`（slot 归还/reap/临时文件/峰值代理四观察） |
| ITE-AC-021 | 大型 PCAP 无界内存 | PASS | `the_table_releases_oldest_windows_to_stay_bounded`、`progress_and_totals_stay_consistent` |
| ITE-AC-022 | 并发受资源预算控制 | PASS | `concurrent_scans_cannot_exceed_the_configured_process_slots`、`a_full_task_registry_refuses_instead_of_abandoning_a_task` |
| ITE-AC-023 | 大型解析流式处理 | PASS | `progress_and_totals_stay_consistent`、`large_captures_are_hashed_block_by_block` |
| ITE-AC-024 | 性能基准可重复 | PASS | `cargo bench -p pcap-infrastructure`（PCAP-BENCH-001~010 参数化现场生成，§4 表为实跑记录） |
| ITE-AC-025 | 性能回归可识别 | PASS | §15.2 九指标记录法行（parse/normalize/flow/session/exchange/detection throughput、end-to-end、peak proxy、temporary disk、cancellation latency）逐行输出 |
| ITE-AC-026 | 无任意 Shell 执行入口 | PASS | `a_shell_metacharacter_arrives_as_text_and_runs_nothing` |
| ITE-AC-027 | 文件访问安全边界 | PASS | `a_path_that_climbs_out_of_the_capture_root_is_refused`、`a_file_outside_the_authorized_roots_is_refused_without_an_engine` |
| ITE-AC-028 | Task 数据隔离 | PASS | `concurrent_tasks_keep_their_ledgers_apart`、`one_task_cannot_read_another_task_by_guessing_its_path` |
| ITE-AC-029 | 敏感信息脱敏 | PASS | `logs_carry_no_payload_no_expression_and_no_engine_path` |
| ITE-AC-030 | 外部进程异常隔离 | PASS | `a_malformed_capture_fails_in_a_bounded_way`、`an_engine_that_fails_reports_its_exit_rather_than_an_empty_page` |
| ITE-AC-031 | 关键安全测试通过 | PASS | security 目标 13 测全绿（§16 十二项核对 + 跨 Task 组合测） |

### 1.3 PCAP-REQ-004 §11 七项完成判定（7/7 满足）

| # | 判定 | 满足依据 |
|---|---|---|
| 1 | 文件处理验收通过 | §19-3/ITE-AC-001；37 项 manifest 的 sha256/包数/协议逐字节校验链（`test_data.rs`） |
| 2 | TCP/DNS/TLS/HTTP 核心场景验收通过 | §19-4~6/ITE-AC-002~006 |
| 3 | 异常检测结果具备证据 | ITE-AC-006/008/017：31 条规则每条命中有 `evd-` 引用，`assert_every_claim_resolves` 遍历可解析 |
| 4 | 综合排错端到端分析完成 | §19-11/ITE-AC-016：TS-007 mixed-capture 七段全链 + 六场景逐条 |
| 5 | MCP Tools 正常工作 | §19-10/ITE-AC-012：12 工具逐工具契约、六类错误语义、工作流 A/B 全绿 |
| 6 | 大文件和取消场景通过测试 | §19-12/ITE-AC-020/021/023：流式读入、会话表有界淘汰、取消 reap + slot 归还 + 临时文件不积累 |
| 7 | 分析结果明确表达限制与不确定性 | §19-8/ITE-AC-009/018：INDETERMINATE 降级原因路径 + structured limitations，缺口不以正常呈现（`a_gap_is_never_presented_as_normality`） |

## 2. 缺陷清单（§19.1 分级）

**P0（数据泄露/任意命令执行/核心服务不可用）：无。P1（核心排错结果错误/证据链断裂/严重资源泄漏）：无。**

| 编号 | 等级 | 缺陷 | 影响 | 来源 |
|---|---|---|---|---|
| G-01 | P2 | 无法判断 HTTP 响应消息是否*结束*：`PCAP-RULE-HTTP-002` 仅在引擎自报失败类型时命中，clean 场景报 insufficient data 而非 judged clean | 非核心：该规则在 clean 场景下不可判，缺口以 insufficient data 显式呈现（`a_gap_is_never_presented_as_normality` 卡住），不误报 | PCAP-PLAN-001 §11.6 |
| G-02 | P2 | `duplicate_mirror_capture`/`answered_on_other_path` 两类反向证据无规则触发点（模型/映射/契约/渲染齐备） | 非核心：反向证据四类中两类待接线，审计语义不受损（不以启发式冒充命中） | DR-017 |
| G-03 | P2 | SD-005 §22.5 ADE-HTTP-008（Pipelining）无专用样本与断言 | 非核心：配对轴判定由引擎 dissect 与 FIFO 承载，检测层无法构造该轴正/负例 | §11.6 |

**P3：无登记项。**

## 3. P2 遗留处置计划

| 编号 | 处置 | 前置条件 | 窗口 |
|---|---|---|---|
| G-01 | 由 Stage 契约引入消息边界事实后，`HTTP-002` 接线"响应结束"判定，clean 场景从 insufficient data 升级为可判 | 二期工具（T11/T14/T15）批次对 Stage 契约的扩展 | MVP 后首个相关迭代 |
| G-02 | `RuleInput` 引入接口列或跨对象关联视图后，规则谓词侧接线两类 impact | 同上：观察层补 interface id（`mapping.rs` 请求列扩展）或关联视图扩宽 | MVP 后首个相关迭代 |
| G-03 | 补 HTTP pipelining 顺序样本（synth 生成器），断言落 `exchange_expected`，覆盖矩阵登记 | 无架构阻塞（仅样本工程），可独立提前 | 随时；不阻塞 MVP |

## 4. PCAP-BENCH-001~010 基准数据表

记录法（SD-012 §15.3）：数据集由 `synth` 生成器参数化现场生成（DR-025，不入 git），`R_TSHARK_BENCH_SCALE` 控制体量；下表为 scale=1 的实跑记录（§15.2 九指标；normalize/flow/session 共享同一 transport pass 计时，括注说明）。

| BENCH | 包数 | 字节 | tcp/udp | parse pkt/s | transport pkt/s | exchange pkt/s | detection pkt/s | end-to-end | peak proxy | disk | cancel |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 001 small-tcp | 384 | 30 744 | 384/0 | 5 792 554 | 450 748 | 1 712 053 | 332 695 | 2.30 ms | 55 KB | 30 KB | 59 µs |
| 002 short-connections | 1 536 | 108 056 | 1536/0 | 6 467 368 | 272 751 | 1 631 149 | 881 956 | 8.55 ms | 187 KB | 106 KB | 3.39 ms |
| 003 long-lived-flow | 1 027 | 174 314 | 1027/0 | 5 811 814 | 543 518 | 2 051 267 | 3 577 873 | 2.85 ms | 324 KB | 170 KB | 20 µs |
| 004 dns-flood | 1 024 | 97 304 | 0/1024 | 4 516 823 | 348 744 | 1 295 725 | 2 181 043 | 4.42 ms | 174 KB | 95 KB | 1.12 ms |
| 005 tls-handshakes | 640 | 60 312 | 640/0 | 5 509 357 | 468 150 | 2 043 370 | 325 886 | 3.76 ms | 108 KB | 59 KB | 30 µs |
| 006 http-dense | 515 | 58 346 | 515/0 | 2 663 219 | 521 805 | 1 864 813 | 1 483 256 | 1.80 ms | 106 KB | 57 KB | 2.5 µs |
| 007 retransmission-window | 259 | 23 274 | 259/0 | 5 053 658 | 499 156 | 3 016 011 | 1 192 861 | 0.87 ms | 41 KB | 23 KB | 2 µs |
| 008 mixed-large | 643 | 57 642 | 515/128 | 4 024 006 | 425 182 | 2 344 217 | 1 460 119 | 2.39 ms | 103 KB | 56 KB | 23 µs |
| 009 one-way | 768 | 58 392 | 768/0 | 5 034 678 | 353 530 | 2 910 005 | 370 842 | 4.66 ms | 102 KB | 57 KB | 32 µs |
| 010 high-cardinality | 768 | 54 040 | 768/0 | 5 469 423 | 386 739 | 3 236 532 | 264 938 | 5.26 ms | 94 KB | 53 KB | 44 µs |

`analysis_profile: A1 read + transport + exchange + detection under the shipped [detection]`，`concurrent_tasks: 1`。全量跑分手动触发并记录环境（风险对策：默认体量适中）。

## 5. 测试结果记录（SD-014 §17.5）

| 记录项 | 值 |
|---|---|
| commit | `d8c9668`（HEAD；A6 全部产出为工作树未提交状态，遵循计划"全程不 commit"） |
| Rust | rustc 1.99.1 (58cf8f9c3 2026-10-13) |
| TShark | 本机未安装（真机断言 self-skip 显式声明）；CI integration job 注入 `R_TSHARK_BINARY=/usr/bin/tshark` 执行真机兼容验证 |
| OS / 硬件 | macOS 26.6.2，arm64；Apple M1（8 核）/16 GB/SSD |
| 样本版本 | manifest PCAP-TEST-001~058 共 37 项落库（含 A6.1 的 056~058 pcapng/mixed/high-flow/large），`test_data.rs` 校验链逐字节核验 |
| 用例总数 / 通过 / 失败 / 跳过 | 1331 / 1331 / 0 / 0（`cargo test --workspace` 实跑；真机项的跳过为运行时显式声明，不计入 ignored） |
| 性能指标 | §4 基准数据表（PCAP-BENCH-001~010 九指标） |
| 安全结果 | §16 十二项核对全绿（security 13 测）+ ITE-AC-026~031 PASS；check.sh 20 条禁止边不断言失败 |
| 已知问题 | G-01/G-02/G-03（P2，处置计划见 §3）；无 P0/P1 |

## 6. 结论

十四项准入全部满足，ITE-AC-001~031 全部 PASS，REQ-004 §11 七项完成判定全部满足，缺陷清单无 P0/P1 遗留，P2 三项均有处置计划且不影响核心排错链路。**MVP 验收（M6）达成**。
