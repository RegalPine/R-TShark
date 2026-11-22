//! The weighted scoring policy (PCAP-SD-006 §7.5 and §8.3, PCAP-PLAN-001
//! DR-020): STRONG=3 / MODERATE=2 / WEAK=1 (§7.5's weight table) times
//! relevance HIGH=1.0 / MEDIUM=0.6 / LOW=0.3 (§7.5's relevance table), the
//! net score `support − counter`, and the six-dimension ranking that never
//! forces a tie into a single answer (§8.4).
//!
//! The arithmetic stays integer-exact: relevance factors travel as permilles
//! and each product rounds to the nearest whole weight. A score is a
//! comparator between hypotheses in one diagnostic scope, never a
//! probability (§7.5 constraint 5), and the contribution detail the caller
//! passed in stays with the caller (§7.5 constraint 6).
use pcap_domain::EvidenceCompleteness;
use pcap_ports::{
    DiagnosticLimits, EvidenceContribution, EvidenceDirection, EvidenceRelevance, EvidenceStrength,
    HypothesisCandidateScore, ScoreTally,
};
use std::collections::BTreeMap;

/// The specification's own bound on hypotheses (§16.2).
const SPEC_MAX_HYPOTHESES: usize = 100;
/// The specification's own bound on evidence per hypothesis (§16.2).
const SPEC_MAX_EVIDENCE_PER_HYPOTHESIS: usize = 100;

/// The relevance factor table (§7.5), in permilles.
const fn relevance_factor(relevance: EvidenceRelevance) -> i64 {
    match relevance {
        EvidenceRelevance::High => 1_000,
        EvidenceRelevance::Medium => 600,
        EvidenceRelevance::Low => 300,
    }
}

/// One contribution's rounded weight: weight × relevance, nearest integer.
const fn weighted(strength: EvidenceStrength, relevance: EvidenceRelevance) -> i64 {
    let weight = match strength {
        EvidenceStrength::Strong => 3,
        EvidenceStrength::Moderate => 2,
        EvidenceStrength::Weak => 1,
    };
    (weight * relevance_factor(relevance) + 500) / 1_000
}

/// The completeness ladder of §8.3 dimension four, as an orderable rank.
const fn completeness_rank(completeness: EvidenceCompleteness) -> u8 {
    match completeness {
        EvidenceCompleteness::Complete => 3,
        EvidenceCompleteness::Partial => 2,
        EvidenceCompleteness::Insufficient => 1,
        EvidenceCompleteness::Unknown => 0,
    }
}

/// The relevance ladder as an orderable rank: the enum carries its own
/// `Ord`, the policy reads it through `rank` when it needs the scalar.
const fn relevance_rank(relevance: EvidenceRelevance) -> u8 {
    relevance.rank()
}

const fn relevance_of_rank(rank: u8) -> EvidenceRelevance {
    match rank {
        2 => EvidenceRelevance::High,
        1 => EvidenceRelevance::Medium,
        _ => EvidenceRelevance::Low,
    }
}

/// The weighted scoring policy. The limits are the ones §16.2 names unless
/// the configuration narrows them.
pub struct WeightedScoringPolicy {
    limits: DiagnosticLimits,
}

impl WeightedScoringPolicy {
    /// The policy under the specification's own bounds (§16.2).
    pub fn with_spec_limits() -> Self {
        Self {
            limits: DiagnosticLimits::spec(),
        }
    }

    /// The policy under configuration bounds; it never widens the
    /// specification's own.
    pub fn with_limits(limits: DiagnosticLimits) -> Self {
        Self {
            limits: DiagnosticLimits {
                max_hypotheses: limits.max_hypotheses.min(SPEC_MAX_HYPOTHESES),
                max_evidence_per_hypothesis: limits
                    .max_evidence_per_hypothesis
                    .min(SPEC_MAX_EVIDENCE_PER_HYPOTHESIS),
                ..limits
            },
        }
    }
}

impl Default for WeightedScoringPolicy {
    fn default() -> Self {
        Self::with_spec_limits()
    }
}

impl pcap_ports::DiagnosticPolicyProvider for WeightedScoringPolicy {
    fn policy_version(&self) -> &str {
        "weighted-scoring/1.0.0"
    }

    fn limits(&self) -> DiagnosticLimits {
        self.limits
    }

    fn tally(&self, contributions: &[EvidenceContribution]) -> ScoreTally {
        // 同独立性组只计一次、取组内最强（§7.5 约束 2~3：重复证据不重复
        // 累加，同一报文的派生指标与原始报文合并成一次观察）。组内方向保
        // 守：只要存在反证方向的贡献，组就按反证计权——矛盾至少要被暴露
        // 一次；纯中性组不计权（§7.5 约束 6 只要求保留明细）。
        let mut groups: BTreeMap<&str, Vec<&EvidenceContribution>> = BTreeMap::new();
        let mut ungrouped: Vec<&EvidenceContribution> = Vec::new();
        for contribution in contributions {
            match contribution.independence_group.as_deref() {
                Some(group) => {
                    groups.entry(group).or_default().push(contribution);
                }
                None => ungrouped.push(contribution),
            }
        }

        let mut tally = ScoreTally {
            support: 0,
            counter: 0,
        };
        for contribution in ungrouped {
            match contribution.direction {
                EvidenceDirection::Support => {
                    tally.support += weighted(contribution.strength, contribution.relevance);
                }
                EvidenceDirection::Counter => {
                    tally.counter += weighted(contribution.strength, contribution.relevance);
                }
                EvidenceDirection::Neutral => {}
            }
        }
        for members in groups.into_values() {
            let has_counter = members
                .iter()
                .any(|member| member.direction == EvidenceDirection::Counter);
            let direction = if has_counter {
                EvidenceDirection::Counter
            } else {
                EvidenceDirection::Support
            };
            let speaking: Vec<&EvidenceContribution> = members
                .iter()
                .filter(|member| member.direction == direction)
                .copied()
                .collect();
            let Some(strongest) = speaking
                .iter()
                .max_by_key(|member| member.strength)
                .copied()
            else {
                continue;
            };
            // The group speaks at its strongest member's weight and its most
            // relevant member's proximity — one observation, once.
            let relevance = speaking
                .iter()
                .map(|member| relevance_rank(member.relevance))
                .max()
                .unwrap_or(0);
            let weight = weighted(strongest.strength, relevance_of_rank(relevance));
            if direction == EvidenceDirection::Counter {
                tally.counter += weight;
            } else {
                tally.support += weight;
            }
        }
        tally
    }

    fn rank(&self, mut candidates: Vec<HypothesisCandidateScore>) -> Vec<HypothesisCandidateScore> {
        // §8.3 的六维，全部朝更有解释力的方向；稳定排序保留并列项的输入
        // 顺序（§8.4：并列全部保留，禁止只按 net_score 强行决出唯一答案）。
        // 1 证据直接性 → 2 支持证据强度 → 3 反证强度（弱反证优先）→
        // 4 证据完整性 → 5 解释覆盖程度 → 6 与观察行为一致程度（未决问题
        // 越少越一致；这是该维度在 MVP 里可计算的解释）。
        candidates.sort_by(|a, b| {
            b.direct_evidence_count
                .cmp(&a.direct_evidence_count)
                .then_with(|| b.support_score.cmp(&a.support_score))
                .then_with(|| a.counter_score.cmp(&b.counter_score))
                .then_with(|| {
                    completeness_rank(b.evidence_completeness)
                        .cmp(&completeness_rank(a.evidence_completeness))
                })
                .then_with(|| b.covered_anomalies.cmp(&a.covered_anomalies))
                .then_with(|| a.unresolved_questions.cmp(&b.unresolved_questions))
        });
        candidates
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{EvidenceId, HypothesisId};
    use pcap_ports::DiagnosticPolicyProvider;

    fn contribution(
        id: &str,
        direction: EvidenceDirection,
        strength: EvidenceStrength,
        relevance: EvidenceRelevance,
        group: Option<&str>,
    ) -> EvidenceContribution {
        EvidenceContribution {
            evidence_id: EvidenceId::new(id).expect("valid id"),
            direction,
            strength,
            relevance,
            independence_group: group.map(str::to_owned),
        }
    }

    #[test]
    fn the_weight_table_is_the_specification_table() {
        // §7.5: STRONG=3/MODERATE=2/WEAK=1 × relevance 1.0/0.6/0.3, rounded.
        assert_eq!(
            weighted(EvidenceStrength::Strong, EvidenceRelevance::High),
            3
        );
        assert_eq!(
            weighted(EvidenceStrength::Moderate, EvidenceRelevance::Medium),
            1
        );
        assert_eq!(
            weighted(EvidenceStrength::Weak, EvidenceRelevance::Low),
            0,
            "弱证据且弱相关时权重圆整为零"
        );
    }

    #[test]
    fn one_independence_group_is_weighed_once_at_its_strongest() {
        let policy = WeightedScoringPolicy::with_spec_limits();
        let contributions = [
            contribution(
                "evd-00001",
                EvidenceDirection::Support,
                EvidenceStrength::Strong,
                EvidenceRelevance::High,
                Some("a.pcap#7"),
            ),
            contribution(
                "evd-00002",
                EvidenceDirection::Support,
                EvidenceStrength::Strong,
                EvidenceRelevance::High,
                Some("a.pcap#7"),
            ),
        ];
        let tally = policy.tally(&contributions);
        // 派生指标与原始报文同组：一次观察，一次计权（§7.5 约束 2~3）。
        assert_eq!(tally.support, 3);
        assert_eq!(tally.counter, 0);
    }

    #[test]
    fn a_group_with_a_counter_speaks_as_a_counter() {
        let policy = WeightedScoringPolicy::with_spec_limits();
        let contributions = [
            contribution(
                "evd-00001",
                EvidenceDirection::Support,
                EvidenceStrength::Strong,
                EvidenceRelevance::High,
                Some("a.pcap#7"),
            ),
            contribution(
                "evd-00002",
                EvidenceDirection::Counter,
                EvidenceStrength::Moderate,
                EvidenceRelevance::High,
                Some("a.pcap#7"),
            ),
        ];
        let tally = policy.tally(&contributions);
        // 矛盾至少被暴露一次：组按反证计权（保守原则）。
        assert_eq!(tally.support, 0);
        assert_eq!(tally.counter, 2);
    }

    #[test]
    fn neutral_evidence_is_kept_but_weighs_nothing() {
        let policy = WeightedScoringPolicy::with_spec_limits();
        let contributions = [contribution(
            "evd-00001",
            EvidenceDirection::Neutral,
            EvidenceStrength::Strong,
            EvidenceRelevance::High,
            None,
        )];
        let tally = policy.tally(&contributions);
        assert_eq!(tally.support, 0);
        assert_eq!(tally.counter, 0);
    }

    #[test]
    fn the_net_score_is_support_minus_counter() {
        let policy = WeightedScoringPolicy::with_spec_limits();
        let contributions = [
            contribution(
                "evd-00001",
                EvidenceDirection::Support,
                EvidenceStrength::Strong,
                EvidenceRelevance::High,
                None,
            ),
            contribution(
                "evd-00002",
                EvidenceDirection::Counter,
                EvidenceStrength::Moderate,
                EvidenceRelevance::High,
                None,
            ),
        ];
        assert_eq!(policy.net_score(&contributions), 1);
    }

    fn score(
        id: &str,
        direct: usize,
        support: i64,
        counter: i64,
        completeness: EvidenceCompleteness,
        covered: usize,
        unresolved: usize,
    ) -> HypothesisCandidateScore {
        HypothesisCandidateScore {
            hypothesis_id: HypothesisId::new(id).expect("valid id"),
            support_score: support,
            counter_score: counter,
            net_score: support - counter,
            direct_evidence_count: direct,
            counter_evidence_count: usize::try_from(counter).unwrap_or(0),
            evidence_completeness: completeness,
            unresolved_questions: unresolved,
            covered_anomalies: covered,
            observed_anomalies: covered.max(1),
        }
    }

    #[test]
    fn the_rank_orders_by_the_six_dimensions() {
        let policy = WeightedScoringPolicy::with_spec_limits();
        // net_score 都相同（support−counter=2），但直接性分层决定顺序。
        let ranked = policy.rank(vec![
            score("hyp-003", 1, 3, 1, EvidenceCompleteness::Complete, 1, 0),
            score("hyp-001", 2, 3, 1, EvidenceCompleteness::Partial, 1, 0),
            score("hyp-002", 2, 3, 1, EvidenceCompleteness::Complete, 1, 0),
        ]);
        let ids: Vec<&str> = ranked
            .iter()
            .map(|entry| entry.hypothesis_id.as_str())
            .collect();
        // 维度一（直接性）并列时，维度四（完整性）决定顺序：hyp-002 的
        // Complete 严格优于 hyp-001 的 Partial，hyp-003 的直接性垫底。
        assert_eq!(ids, vec!["hyp-002", "hyp-001", "hyp-003"]);
    }

    #[test]
    fn ties_keep_their_input_order() {
        let policy = WeightedScoringPolicy::with_spec_limits();
        let ranked = policy.rank(vec![
            score("hyp-002", 1, 3, 1, EvidenceCompleteness::Complete, 1, 0),
            score("hyp-001", 1, 3, 1, EvidenceCompleteness::Complete, 1, 0),
        ]);
        let ids: Vec<&str> = ranked
            .iter()
            .map(|entry| entry.hypothesis_id.as_str())
            .collect();
        // §8.4：并列全部保留，稳定排序不强行决出唯一胜者。
        assert_eq!(ids, vec!["hyp-002", "hyp-001"]);
    }

    #[test]
    fn configuration_narrows_but_never_widens_the_bounds() {
        let narrowed = WeightedScoringPolicy::with_limits(DiagnosticLimits {
            max_hypotheses: 5,
            max_evidence_per_hypothesis: 10,
            ..DiagnosticLimits::spec()
        });
        assert_eq!(narrowed.limits().max_hypotheses, 5);
        let widened = WeightedScoringPolicy::with_limits(DiagnosticLimits {
            max_hypotheses: 1_000,
            max_evidence_per_hypothesis: 1_000,
            ..DiagnosticLimits::spec()
        });
        assert_eq!(widened.limits().max_hypotheses, SPEC_MAX_HYPOTHESES);
        assert_eq!(
            widened.limits().max_evidence_per_hypothesis,
            SPEC_MAX_EVIDENCE_PER_HYPOTHESIS
        );
    }
}
