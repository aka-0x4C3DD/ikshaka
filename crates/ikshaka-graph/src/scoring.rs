use std::collections::{BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Utc};
use ikshaka_core::{EntityGraphSnapshot, EntityKind, EntityRef, Severity};
use petgraph::Direction;
use petgraph::stable_graph::{EdgeIndex, NodeIndex, StableDiGraph};
use petgraph::visit::EdgeRef;
use serde::{Deserialize, Serialize};

use crate::config::GraphWindowConfig;

const MAX_BEACON_SAMPLES_PER_EDGE: usize = 64;
const MIN_BEACON_MEAN_INTERVAL_MS: f64 = 500.0;
const MAX_LATERAL_DFS_DEPTH: usize = 12;

/// Multi-dimensional structural and temporal anomaly scores derived from `petgraph` state.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AnomalyVector {
    pub fanout_score: f64,
    pub lateral_movement_score: f64,
    pub beaconing_score: f64,
    pub process_lineage_score: f64,
    pub severity_rule_score: f64,
    pub max_lateral_hops: usize,
    pub beaconing_targets: Vec<String>,
}

/// Complete Stage 1 graph neighborhood report combining snapshot, anomaly vector,
/// and deterministic non-benign floor enforcement (`ST1-T1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphAnomalyReport {
    pub snapshot: EntityGraphSnapshot,
    pub vector: AnomalyVector,
    pub composite_score: f64,
    pub non_benign_floor: bool,
    pub floor_reasons: Vec<String>,
    pub stage2_priority_score: f64,
}

#[derive(Debug, Clone)]
pub(crate) struct NodeRecord {
    pub entity: EntityRef,
    pub last_seen: DateTime<Utc>,
    pub max_severity: Severity,
    pub mitre_tactics: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct EdgeRecord {
    pub relation: String,
    pub weight: f64,
    pub event_count: u64,
    pub last_seen: DateTime<Utc>,
    pub max_severity: Severity,
    pub source_timestamps: Vec<DateTime<Utc>>,
}

impl EdgeRecord {
    pub(crate) fn record_observation(
        &mut self,
        ingest_ts: DateTime<Utc>,
        source_ts: DateTime<Utc>,
        severity: Severity,
        weight_increment: f64,
    ) {
        self.last_seen = self.last_seen.max(ingest_ts);
        self.max_severity = self.max_severity.max(severity);
        self.event_count = self.event_count.saturating_add(1);
        self.weight += weight_increment;
        self.source_timestamps.push(source_ts);
        if self.source_timestamps.len() > MAX_BEACON_SAMPLES_PER_EDGE {
            let drop_count = self.source_timestamps.len() - MAX_BEACON_SAMPLES_PER_EDGE;
            self.source_timestamps.drain(0..drop_count);
        }
    }
}

pub(crate) fn severity_weight(severity: Severity) -> f64 {
    match severity {
        Severity::Info => 0.05,
        Severity::Low => 0.25,
        Severity::Medium => 0.55,
        Severity::High => 0.85,
        Severity::Critical => 1.0,
    }
}

pub(crate) fn compute_anomaly_vector(
    graph: &StableDiGraph<NodeRecord, EdgeRecord>,
    selected_nodes: &[NodeIndex],
    selected_edges: &[EdgeIndex],
    config: &GraphWindowConfig,
) -> AnomalyVector {
    if selected_nodes.is_empty() {
        return AnomalyVector::default();
    }
    let selected_set: HashSet<NodeIndex> = selected_nodes.iter().copied().collect();

    // 1. Fan-out degree spike across selected subgraph.
    let mut max_out_degree = 0usize;
    for &idx in selected_nodes {
        let unique_targets: HashSet<NodeIndex> = graph
            .edges_directed(idx, Direction::Outgoing)
            .filter(|e| selected_set.contains(&e.target()))
            .map(|e| e.target())
            .collect();
        max_out_degree = max_out_degree.max(unique_targets.len());
    }
    let fanout_score = if max_out_degree <= 1 {
        0.0
    } else if max_out_degree >= config.fanout_spike_degree_threshold {
        let excess = (max_out_degree - config.fanout_spike_degree_threshold) as f64;
        (0.8 + (excess / config.fanout_spike_degree_threshold as f64) * 0.2).clamp(0.0, 1.0)
    } else {
        (max_out_degree as f64 / config.fanout_spike_degree_threshold as f64 * 0.75)
            .clamp(0.0, 0.75)
    };

    // 2. Lateral movement path depth across Host / Ip / User vertices.
    let max_lateral_hops = compute_max_lateral_hops(graph, selected_nodes, &selected_set);
    let lateral_movement_score = if max_lateral_hops == 0 {
        0.0
    } else if max_lateral_hops >= config.lateral_hop_threshold {
        let ratio = (max_lateral_hops - config.lateral_hop_threshold) as f64
            / config.lateral_hop_threshold.max(1) as f64;
        (0.75 + ratio * 0.25).clamp(0.0, 1.0)
    } else {
        (max_lateral_hops as f64 / config.lateral_hop_threshold as f64 * 0.6).clamp(0.0, 0.6)
    };

    // 3. Periodic C2 beaconing cadence (inter-arrival CV on source_ts).
    let mut beaconing_score: f64 = 0.0;
    let mut beacon_targets_set = BTreeSet::new();
    for &eidx in selected_edges {
        if let Some((src, dst)) = graph.edge_endpoints(eidx)
            && let Some(edge) = graph.edge_weight(eidx)
            && let Some(score) = evaluate_edge_beaconing(edge, config)
        {
            beaconing_score = beaconing_score.max(score);
            if let Some(target_node) = graph.node_weight(dst) {
                let target_desc = if target_node.entity.label.is_empty() {
                    target_node.entity.id.clone()
                } else {
                    target_node.entity.label.clone()
                };
                beacon_targets_set.insert(target_desc);
            } else if let Some(src_node) = graph.node_weight(src) {
                beacon_targets_set.insert(src_node.entity.id.clone());
            }
        }
    }
    let beaconing_targets: Vec<String> = beacon_targets_set.into_iter().collect();

    // 4. Process lineage & suspicious parent-child chains.
    let process_lineage_score = compute_process_lineage_score(graph, selected_nodes, &selected_set);

    // 5. Severity, Rule triggers, and MITRE tactic coverage.
    let mut max_sev = Severity::Info;
    let mut rule_count = 0usize;
    let mut tactics = BTreeSet::new();
    for &nidx in selected_nodes {
        if let Some(node) = graph.node_weight(nidx) {
            max_sev = max_sev.max(node.max_severity);
            if node.entity.kind == EntityKind::Rule {
                rule_count += 1;
            }
            for tactic in &node.mitre_tactics {
                tactics.insert(tactic.as_str());
            }
        }
    }
    let base_sev = severity_weight(max_sev);
    let rule_boost = if rule_count > 0 { 0.1 } else { 0.0 };
    let tactic_boost = ((tactics.len() as f64) * 0.05).min(0.15);
    let severity_rule_score = (base_sev + rule_boost + tactic_boost).clamp(0.0, 1.0);

    AnomalyVector {
        fanout_score,
        lateral_movement_score,
        beaconing_score,
        process_lineage_score,
        severity_rule_score,
        max_lateral_hops,
        beaconing_targets,
    }
}

pub(crate) fn evaluate_non_benign_floor(
    graph: &StableDiGraph<NodeRecord, EdgeRecord>,
    selected_nodes: &[NodeIndex],
    vector: &AnomalyVector,
    config: &GraphWindowConfig,
) -> (bool, Vec<String>) {
    let mut reasons = Vec::new();
    let has_high_or_crit = selected_nodes.iter().any(|idx| {
        graph
            .node_weight(*idx)
            .is_some_and(|n| n.max_severity >= Severity::High)
    });
    if has_high_or_crit {
        reasons.push("high_or_critical_severity".to_owned());
    }
    if vector.max_lateral_hops >= config.lateral_hop_threshold {
        reasons.push(format!(
            "lateral_movement_hops>={}",
            config.lateral_hop_threshold
        ));
    }
    if !vector.beaconing_targets.is_empty() || vector.beaconing_score >= 0.7 {
        reasons.push("periodic_c2_beaconing".to_owned());
    }
    if vector.fanout_score >= 0.8 {
        reasons.push("fanout_degree_spike".to_owned());
    }
    if vector.process_lineage_score >= 0.75 {
        reasons.push("suspicious_process_lineage".to_owned());
    }
    (!reasons.is_empty(), reasons)
}

pub(crate) fn compute_composite_and_priority(
    vector: &AnomalyVector,
    non_benign_floor: bool,
) -> (f64, f64) {
    let weighted = 0.20 * vector.fanout_score
        + 0.25 * vector.lateral_movement_score
        + 0.25 * vector.beaconing_score
        + 0.15 * vector.process_lineage_score
        + 0.15 * vector.severity_rule_score;
    let peak = vector
        .fanout_score
        .max(vector.lateral_movement_score)
        .max(vector.beaconing_score)
        .max(vector.process_lineage_score)
        .max(vector.severity_rule_score);
    let mut composite = (0.55 * peak + 0.45 * weighted).clamp(0.0, 1.0);
    if non_benign_floor {
        composite = composite.max(0.65);
    }
    let stage2_priority = (0.5 * composite
        + 0.25 * vector.severity_rule_score
        + 0.25 * vector.lateral_movement_score)
        .clamp(0.0, 1.0);
    (composite, stage2_priority)
}

fn evaluate_edge_beaconing(edge: &EdgeRecord, config: &GraphWindowConfig) -> Option<f64> {
    if edge.source_timestamps.len() < config.beaconing_min_samples {
        return None;
    }
    let mut sorted = edge.source_timestamps.clone();
    sorted.sort();

    let mut intervals_ms = Vec::with_capacity(sorted.len() - 1);
    for pair in sorted.windows(2) {
        let dt_ms = (pair[1] - pair[0]).num_milliseconds();
        if dt_ms > 0 {
            intervals_ms.push(dt_ms as f64);
        }
    }
    if intervals_ms.len() + 1 < config.beaconing_min_samples {
        return None;
    }

    let n = intervals_ms.len() as f64;
    let mean = intervals_ms.iter().sum::<f64>() / n;
    if mean < MIN_BEACON_MEAN_INTERVAL_MS {
        return None;
    }

    let variance = intervals_ms
        .iter()
        .map(|dt| {
            let d = dt - mean;
            d * d
        })
        .sum::<f64>()
        / n;
    let std_dev = variance.sqrt();
    let cv = std_dev / mean;

    if cv <= config.beaconing_max_jitter_cv {
        let ratio = if config.beaconing_max_jitter_cv <= f64::EPSILON {
            0.0
        } else {
            (cv / config.beaconing_max_jitter_cv).clamp(0.0, 1.0)
        };
        Some((1.0 - 0.3 * ratio).clamp(0.7, 1.0))
    } else {
        None
    }
}

fn is_lateral_vertex(kind: EntityKind) -> bool {
    matches!(kind, EntityKind::Host | EntityKind::Ip | EntityKind::User)
}

fn compute_max_lateral_hops(
    graph: &StableDiGraph<NodeRecord, EdgeRecord>,
    selected_nodes: &[NodeIndex],
    selected_set: &HashSet<NodeIndex>,
) -> usize {
    let mut best = 0usize;
    let mut memo_visited = HashSet::new();
    for &start in selected_nodes {
        let Some(node) = graph.node_weight(start) else {
            continue;
        };
        if !matches!(node.entity.kind, EntityKind::Host | EntityKind::Ip) {
            continue;
        }
        memo_visited.clear();
        memo_visited.insert(start);
        let depth = dfs_lateral_hops(graph, start, selected_set, &mut memo_visited, 0);
        best = best.max(depth);
    }
    best
}

fn dfs_lateral_hops(
    graph: &StableDiGraph<NodeRecord, EdgeRecord>,
    current: NodeIndex,
    selected_set: &HashSet<NodeIndex>,
    visited: &mut HashSet<NodeIndex>,
    depth: usize,
) -> usize {
    if depth >= MAX_LATERAL_DFS_DEPTH {
        return depth;
    }
    let mut best = depth;
    for edge in graph.edges_directed(current, Direction::Outgoing) {
        let next = edge.target();
        if !selected_set.contains(&next) || visited.contains(&next) {
            continue;
        }
        let Some(next_node) = graph.node_weight(next) else {
            continue;
        };
        if !is_lateral_vertex(next_node.entity.kind) {
            continue;
        }
        if edge.weight().relation == "runs_on" {
            visited.insert(next);
            let sub = dfs_lateral_hops(graph, next, selected_set, visited, depth);
            best = best.max(sub);
            visited.remove(&next);
        } else if edge.weight().relation.starts_with("network:")
            || edge.weight().relation == "communicates_with"
            || edge.weight().relation == "lateral_hop"
            || edge.weight().relation == "authenticated_on"
        {
            visited.insert(next);
            let sub = dfs_lateral_hops(graph, next, selected_set, visited, depth + 1);
            best = best.max(sub);
            visited.remove(&next);
        }
    }
    best
}

const SUSPICIOUS_PARENTS: &[&str] = &[
    "winword", "excel", "powerpnt", "outlook", "httpd", "nginx", "apache2", "sshd", "java", "node",
    "php", "w3wp", "sqlservr",
];

const SUSPICIOUS_CHILDREN: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
    "curl",
    "wget",
    "nc",
    "ncat",
    "python",
    "python3",
    "perl",
    "certutil",
];

fn exe_basename(raw: &str) -> String {
    raw.rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .to_ascii_lowercase()
}

fn compute_process_lineage_score(
    graph: &StableDiGraph<NodeRecord, EdgeRecord>,
    selected_nodes: &[NodeIndex],
    selected_set: &HashSet<NodeIndex>,
) -> f64 {
    let mut best: f64 = 0.0;
    let mut by_pid_and_host: HashMap<String, Vec<(NodeIndex, String)>> = HashMap::new();

    for &nidx in selected_nodes {
        let Some(node) = graph.node_weight(nidx) else {
            continue;
        };
        if node.entity.kind == EntityKind::Process {
            let base = exe_basename(&node.entity.label);
            if let Some(pid) = node.entity.attributes.get("pid") {
                by_pid_and_host
                    .entry(pid.clone())
                    .or_default()
                    .push((nidx, base.clone()));
            }
            if let Some(parent_name) = node.entity.attributes.get("parent_exe") {
                let p_base = exe_basename(parent_name);
                if SUSPICIOUS_PARENTS.iter().any(|p| p_base.contains(p))
                    && SUSPICIOUS_CHILDREN.iter().any(|c| base == *c)
                {
                    best = best.max(0.85);
                }
            }
            for edge in graph.edges_directed(nidx, Direction::Outgoing) {
                if !selected_set.contains(&edge.target()) {
                    continue;
                }
                if edge.weight().relation == "parent_of"
                    && let Some(child) = graph.node_weight(edge.target())
                {
                    let c_base = exe_basename(&child.entity.label);
                    if SUSPICIOUS_PARENTS.iter().any(|p| base.contains(p))
                        && SUSPICIOUS_CHILDREN.iter().any(|c| c_base == *c)
                    {
                        best = best.max(0.85);
                    } else {
                        best = best.max(0.45);
                    }
                }
            }
            if node.max_severity >= Severity::High {
                best = best.max(0.75);
            }
        }
    }

    // Check linked ppid -> pid across processes in the neighborhood.
    for &nidx in selected_nodes {
        if let Some(node) = graph.node_weight(nidx)
            && node.entity.kind == EntityKind::Process
            && let Some(ppid) = node.entity.attributes.get("ppid")
            && let Some(parents) = by_pid_and_host.get(ppid)
        {
            let c_base = exe_basename(&node.entity.label);
            for (_, p_base) in parents {
                if SUSPICIOUS_PARENTS.iter().any(|p| p_base.contains(p))
                    && SUSPICIOUS_CHILDREN.iter().any(|c| c_base == *c)
                {
                    best = best.max(0.90);
                } else {
                    best = best.max(0.40);
                }
            }
        }
    }

    best.clamp(0.0, 1.0)
}
