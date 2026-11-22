//! The resource budget one deployment runs under (PCAP-SD-012 section 4).
//!
//! The budget is the single source of admission and capacity facts (A5.7,
//! DR-022): how many tasks may run, how many may wait for a slot, how wide a
//! task's own stage scheduling may be, and what one task may spend on memory,
//! disk and time. Every consumer reads the budget instead of holding its own
//! constant, so a deployment that tightens a key tightens them all at once.
//!
//! The numbers are PCAP-SD-012 section 14's engineering initial values; the
//! keys that were already active before A5.7 keep the values they had, which
//! the section allows ("the values already active stay as they are until that
//! phase lands"). Nothing here invents a number a specification did not state.
use crate::ResourceConfig;
use std::time::Duration;

/// Flows one aggregation tracks before it starts counting overflow (A5.8);
/// the value the aggregations already ran with, carried by the budget so the
/// admission facts and the state bounds read one source.
pub const DEFAULT_TRACKED_FLOWS: usize = 5_000;
/// Sessions one aggregation tracks before the same overflow counting (A5.8).
pub const DEFAULT_TRACKED_SESSIONS: usize = 5_000;

/// Every resource fact a wired deployment enforces (PCAP-SD-012 section 4.2
/// and section 14; per-task rows of section 4.1 the MVP consumes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceBudget {
    /// Tasks admitted to run at once (section 14: 最大并发 Task 2).
    pub max_concurrent_tasks: usize,
    /// Tasks allowed to wait for a running slot (section 14: 最大排队 Task 8).
    /// A start request that would wait past this is refused (DR-023).
    pub max_queued_tasks: usize,
    /// Stages one task may schedule in parallel (section 14: 单 Task 并发 Stage 2).
    pub max_concurrent_stages: usize,
    /// TShark processes the deployment may spawn at once (section 6.4).
    pub max_tshark_processes: usize,
    /// Memory one task may spend (section 14: 单 Task 最大内存 1 GiB).
    pub task_memory_budget_bytes: u64,
    /// Temporary disk one task may spend (section 14: 磁盘预算 4 GiB).
    pub task_disk_budget_bytes: u64,
    /// The outer execution bound of one task (section 5.3: 排队时间也受它限制).
    pub task_deadline: Duration,
    /// Capacity of the bounded engine channel (section 7.3: 不转无界缓存).
    pub channel_capacity: usize,
    /// Largest stdout one reading may produce.
    pub max_output_bytes: usize,
    /// Largest stderr kept for diagnostics.
    pub max_stderr_bytes: usize,
    /// Largest single record the bounded reader accepts.
    pub max_record_bytes: usize,
    /// List size a tool returns when the client names none (section 14).
    pub mcp_default_list_limit: u64,
    /// Largest list size a client may ask for (section 14).
    pub mcp_max_list_limit: u64,
    /// Flows one aggregation tracks before it counts the overflow (section 8.4).
    pub max_tracked_flows: usize,
    /// Sessions one aggregation tracks (section 8.4).
    pub max_sessions: usize,
}

impl ResourceBudget {
    /// The budget the shipped `[resources]` section produces.
    pub fn from_config(config: &ResourceConfig) -> Self {
        Self {
            max_concurrent_tasks: config.max_concurrent_tasks.max(1),
            max_queued_tasks: config.max_queued_tasks,
            max_concurrent_stages: config.max_concurrent_stages.max(1),
            max_tshark_processes: config.max_concurrent_processes.max(1),
            task_memory_budget_bytes: config.task_memory_budget_bytes,
            task_disk_budget_bytes: config.task_disk_budget_bytes,
            task_deadline: Duration::from_secs(config.max_execution_seconds.max(1)),
            channel_capacity: config.channel_capacity.max(1),
            max_output_bytes: config.max_output_bytes,
            max_stderr_bytes: config.max_stderr_bytes,
            max_record_bytes: config.max_record_bytes,
            mcp_default_list_limit: config.mcp_default_list_limit.max(1),
            mcp_max_list_limit: config.mcp_max_list_limit.max(1),
            max_tracked_flows: DEFAULT_TRACKED_FLOWS,
            max_sessions: DEFAULT_TRACKED_SESSIONS,
        }
    }

    /// The budget of a deployment that configured nothing: section 14's own
    /// initial values, with the previously active keys unchanged.
    pub fn standard() -> Self {
        Self::from_config(&ResourceConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // PCAP-SD-012 section 14: the engineering initial values a deployment
    // that said nothing runs under, and the keys A5.7 activates.
    #[test]
    fn the_standard_budget_carries_the_specification_initial_values() {
        let budget = ResourceBudget::standard();
        assert_eq!(budget.max_concurrent_tasks, 2);
        assert_eq!(budget.max_queued_tasks, 8);
        assert_eq!(budget.max_concurrent_stages, 2);
        assert_eq!(budget.task_memory_budget_bytes, 1_073_741_824);
        assert_eq!(budget.task_disk_budget_bytes, 4_294_967_296);
        assert_eq!(budget.mcp_default_list_limit, 50);
        assert_eq!(budget.mcp_max_list_limit, 500);
        assert_eq!(budget.max_tracked_flows, DEFAULT_TRACKED_FLOWS);
        assert_eq!(budget.max_sessions, DEFAULT_TRACKED_SESSIONS);
    }

    // The keys that were already active keep the values they had; a zero
    // cannot widen into an unbounded run.
    #[test]
    fn the_previously_active_keys_keep_their_values_and_zeroes_collapse_to_one() {
        let budget = ResourceBudget::standard();
        assert_eq!(budget.task_deadline, Duration::from_secs(300));
        assert_eq!(budget.max_tshark_processes, 4);
        assert_eq!(budget.channel_capacity, 256);
        let tight = ResourceBudget::from_config(&ResourceConfig {
            max_execution_seconds: 0,
            max_concurrent_processes: 0,
            channel_capacity: 0,
            max_concurrent_tasks: 0,
            max_concurrent_stages: 0,
            mcp_default_list_limit: 0,
            mcp_max_list_limit: 0,
            ..ResourceConfig::default()
        });
        assert_eq!(tight.task_deadline, Duration::from_secs(1));
        assert_eq!(tight.max_tshark_processes, 1);
        assert_eq!(tight.channel_capacity, 1);
        assert_eq!(tight.max_concurrent_tasks, 1);
        assert_eq!(tight.max_concurrent_stages, 1);
        assert_eq!(tight.mcp_default_list_limit, 1);
        assert_eq!(tight.mcp_max_list_limit, 1);
    }
}
