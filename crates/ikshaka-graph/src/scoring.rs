use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use ikshaka_core::{EntityGraphSnapshot, EntityKind, EntityRef, Severity};
use petgraph::Direction;
use petgraph::stable_graph::{EdgeIndex, NodeIndex, StableDiGraph};
use petgraph::visit::EdgeRef;
use serde::{Deserialize, Serialize};

use crate::config::GraphWindowConfig;

const MAX_BEACON_SAMPLES_PER_EDGE: usize = 64;
const MIN_BURST_COALESCE_MS: i64 = 250;
const MIN_BEACON_MEAN_INTERVAL_MS: f64 = 500.0;
const MAX_LATERAL_DFS_DEPTH: usize = 12;
const MAX_DFS_STEPS_PER_START: usize = 4_096;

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
    pub host_id: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub max_severity: Severity,
    pub mitre_tactics: BTreeSet<String>,
    pub rule_involved: bool,
    pub lateral_involved: bool,
}

impl NodeRecord {
    /// Returns the eviction priority tier (`0` = benign Info evicted first; `5` = Critical preserved).
    pub(crate) fn eviction_tier(&self) -> u8 {
        if self.max_severity >= Severity::Critical {
            5
        } else if self.max_severity >= Severity::High {
            4
        } else if self.entity.kind == EntityKind::Rule
            || self.rule_involved
            || self.lateral_involved
        {
            3
        } else if self.max_severity == Severity::Medium {
            2
        } else if self.max_severity == Severity::Low {
            1
        } else {
            0
        }
    }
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
        let insert_pos = self
            .source_timestamps
            .binary_search(&source_ts)
            .unwrap_or_else(|pos| pos);
        self.source_timestamps.insert(insert_pos, source_ts);
        if self.source_timestamps.len() > MAX_BEACON_SAMPLES_PER_EDGE {
            let drop_count = self.source_timestamps.len() - MAX_BEACON_SAMPLES_PER_EDGE;
            self.source_timestamps.drain(0..drop_count);
        }
    }

    pub(crate) fn is_outbound_comm_relation(relation: &str) -> bool {
        relation.starts_with("network:")
            || matches!(
                relation,
                "connects_to" | "resolves_or_connects" | "communicates_with" | "lateral_hop"
            )
    }

    pub(crate) fn is_lateral_hop_relation(relation: &str) -> bool {
        relation.starts_with("network:") || matches!(relation, "communicates_with" | "lateral_hop")
    }

    pub(crate) fn is_process_spawn_relation(relation: &str) -> bool {
        matches!(relation, "spawns" | "parent_of")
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

/// Returns `true` when `ip` falls inside RFC 1918 IPv4 or RFC 4193 IPv6 ULA ranges.
pub(crate) fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || (v6.segments()[0] & 0xfe00) == 0xfc00,
            |v4| v4.is_private(),
        ),
    }
}

/// Returns `true` when a graph node is an internal lateral-movement vertex (`Host`, RFC 1918, or ULA).
pub(crate) fn is_internal_lateral_node(node: &NodeRecord) -> bool {
    match node.entity.kind {
        EntityKind::Host => true,
        EntityKind::Ip => node.entity.id.parse::<IpAddr>().is_ok_and(is_internal_ip),
        _ => false,
    }
}

pub(crate) fn collect_spawn_pair_counts(
    graph: &StableDiGraph<NodeRecord, EdgeRecord>,
) -> HashMap<(String, String), u64> {
    let mut counts: HashMap<(String, String), u64> = HashMap::new();
    let mut nodes_with_spawn_edge: HashSet<NodeIndex> = HashSet::new();

    for eidx in graph.edge_indices() {
        let Some((src, dst)) = graph.edge_endpoints(eidx) else {
            continue;
        };
        let Some(edge) = graph.edge_weight(eidx) else {
            continue;
        };
        if !EdgeRecord::is_process_spawn_relation(&edge.relation) {
            continue;
        }
        let (Some(src_n), Some(dst_n)) = (graph.node_weight(src), graph.node_weight(dst)) else {
            continue;
        };
        if src_n.entity.kind == EntityKind::Process && dst_n.entity.kind == EntityKind::Process {
            nodes_with_spawn_edge.insert(dst);
            let key = (
                exe_basename(&src_n.entity.label),
                exe_basename(&dst_n.entity.label),
            );
            *counts.entry(key).or_default() += edge.event_count.max(1);
        }
    }

    for nidx in graph.node_indices() {
        if nodes_with_spawn_edge.contains(&nidx) {
            continue;
        }
        if let Some(node) = graph.node_weight(nidx)
            && node.entity.kind == EntityKind::Process
            && let Some(parent_exe) = parent_exe_attribute(&node.entity)
        {
            let key = (exe_basename(parent_exe), exe_basename(&node.entity.label));
            *counts.entry(key).or_default() += 1;
        }
    }
    counts
}

pub(crate) fn compute_anomaly_vector(
    graph: &StableDiGraph<NodeRecord, EdgeRecord>,
    selected_nodes: &[NodeIndex],
    selected_edges: &[EdgeIndex],
    spawn_pair_counts: &HashMap<(String, String), u64>,
    config: &GraphWindowConfig,
) -> AnomalyVector {
    if selected_nodes.is_empty() {
        return AnomalyVector::default();
    }
    let selected_set: HashSet<NodeIndex> = selected_nodes.iter().copied().collect();

    // 1. Out-degree destination/port burst spike on Host / Ip vertices.
    let mut max_out_degree = 0usize;
    for &idx in selected_nodes {
        let Some(node) = graph.node_weight(idx) else {
            continue;
        };
        if !matches!(node.entity.kind, EntityKind::Host | EntityKind::Ip) {
            continue;
        }
        let unique_endpoints: HashSet<(NodeIndex, &str)> = graph
            .edges_directed(idx, Direction::Outgoing)
            .filter(|e| {
                selected_set.contains(&e.target())
                    && EdgeRecord::is_outbound_comm_relation(&e.weight().relation)
            })
            .map(|e| {
                let rel = e.weight().relation.as_str();
                let key = if rel.starts_with("network:") { rel } else { "" };
                (e.target(), key)
            })
            .collect();
        max_out_degree = max_out_degree.max(unique_endpoints.len());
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

    // 2. Internal-to-internal (RFC1918 / ULA / Host) multi-hop lateral movement traversal.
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

    // 3. Periodic C2 beaconing cadence (inter-arrival CV on source_ts across comm edges).
    let mut beaconing_score: f64 = 0.0;
    let mut beacon_targets_set = BTreeSet::new();
    for &eidx in selected_edges {
        if let Some((src, dst)) = graph.edge_endpoints(eidx)
            && let Some(edge) = graph.edge_weight(eidx)
            && EdgeRecord::is_outbound_comm_relation(&edge.relation)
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

    // 4. Process lineage rarity (parent_exe -> child_exe) + rule/severity weight.
    let process_lineage_score =
        compute_process_lineage_score(graph, selected_nodes, &selected_set, spawn_pair_counts);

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
    let rule_boost = if rule_count > 0 {
        0.10 + ((rule_count.saturating_sub(1)).min(2) as f64) * 0.025
    } else {
        0.0
    };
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
    let has_high_or_crit_rule = selected_nodes.iter().any(|idx| {
        graph
            .node_weight(*idx)
            .is_some_and(|n| n.entity.kind == EntityKind::Rule && n.max_severity >= Severity::High)
    });
    let has_high_or_crit = selected_nodes.iter().any(|idx| {
        graph
            .node_weight(*idx)
            .is_some_and(|n| n.max_severity >= Severity::High)
    });
    let has_any_rule_hit = selected_nodes.iter().any(|idx| {
        graph
            .node_weight(*idx)
            .is_some_and(|n| n.entity.kind == EntityKind::Rule || n.rule_involved)
    });

    if has_high_or_crit_rule {
        reasons.push("high_or_critical_rule_match".to_owned());
    } else if has_high_or_crit {
        reasons.push("high_or_critical_severity".to_owned());
    }
    if vector.max_lateral_hops >= config.lateral_hop_threshold {
        reasons.push(format!(
            "lateral_movement_hops>={}",
            config.lateral_hop_threshold
        ));
    }
    if (!vector.beaconing_targets.is_empty() || vector.beaconing_score >= 0.7) && has_any_rule_hit {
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

/// Computes `petgraph` structural centrality and cluster window wait-age in `0.0..=1.0`
/// for Threat Model §6.3 `stage2_priority_score`.
pub(crate) fn compute_centrality_and_age(
    graph: &StableDiGraph<NodeRecord, EdgeRecord>,
    selected_nodes: &[NodeIndex],
    selected_edges: &[EdgeIndex],
    reference_ts: DateTime<Utc>,
    window_secs: u64,
) -> (f64, f64) {
    let n = selected_nodes.len();
    if n == 0 {
        return (0.0, 0.0);
    }

    let mut max_sev = Severity::Info;
    for &idx in selected_nodes {
        if let Some(node) = graph.node_weight(idx) {
            max_sev = max_sev.max(node.max_severity);
        }
    }
    let earliest_cluster_ts = selected_nodes
        .iter()
        .filter_map(|&idx| graph.node_weight(idx))
        .filter(|node| node.max_severity == max_sev)
        .map(|node| node.first_seen)
        .min()
        .unwrap_or(reference_ts);
    let age_secs = reference_ts
        .signed_duration_since(earliest_cluster_ts)
        .num_seconds()
        .max(0) as f64;
    let window_age_score = (age_secs / window_secs.max(1) as f64).clamp(0.0, 1.0);

    if n < 2 {
        return (0.0, window_age_score);
    }

    let mut adj: HashMap<NodeIndex, HashSet<NodeIndex>> = HashMap::with_capacity(n);
    for &idx in selected_nodes {
        adj.insert(idx, HashSet::new());
    }
    for &eidx in selected_edges {
        if let Some((src, dst)) = graph.edge_endpoints(eidx)
            && src != dst
            && adj.contains_key(&src)
            && adj.contains_key(&dst)
        {
            adj.entry(src).or_default().insert(dst);
            adj.entry(dst).or_default().insert(src);
        }
    }

    let (hub_idx, max_deg) = adj
        .iter()
        .map(|(&idx, nbrs)| (idx, nbrs.len()))
        .max_by_key(|&(_, deg)| deg)
        .unwrap_or((selected_nodes[0], 0));
    let deg_centrality = (max_deg as f64 / (n - 1) as f64).clamp(0.0, 1.0);

    let mut visited = HashSet::with_capacity(n);
    let mut queue = VecDeque::new();
    visited.insert(hub_idx);
    queue.push_back(hub_idx);
    while let Some(curr) = queue.pop_front() {
        if let Some(nbrs) = adj.get(&curr) {
            for &next in nbrs {
                if visited.insert(next) {
                    queue.push_back(next);
                }
            }
        }
    }
    let reachability = (visited.len().saturating_sub(1) as f64 / (n - 1) as f64).clamp(0.0, 1.0);
    let centrality = (0.65 * deg_centrality + 0.35 * reachability).clamp(0.0, 1.0);

    (centrality, window_age_score)
}

pub(crate) fn compute_composite_and_priority(
    vector: &AnomalyVector,
    non_benign_floor: bool,
    centrality_score: f64,
    window_age_score: f64,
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
    let stage2_priority = (0.45 * composite
        + 0.20 * vector.severity_rule_score
        + 0.15 * vector.lateral_movement_score
        + 0.12 * centrality_score.clamp(0.0, 1.0)
        + 0.08 * window_age_score.clamp(0.0, 1.0))
    .clamp(0.0, 1.0);
    (composite, stage2_priority)
}

fn evaluate_edge_beaconing(edge: &EdgeRecord, config: &GraphWindowConfig) -> Option<f64> {
    if edge.source_timestamps.len() < config.beaconing_min_samples {
        return None;
    }
    let mut sorted = edge.source_timestamps.clone();
    sorted.sort();

    // Evaluate timestamps within the recent `window_secs` span relative to the edge's latest
    // source timestamp, coalescing sub-250ms intra-flow packet bursts into session arrivals.
    let latest = *sorted.last()?;
    let window_delta =
        chrono::TimeDelta::seconds(i64::try_from(config.window_secs).unwrap_or(i64::MAX / 2));
    let cutoff = latest
        .checked_sub_signed(window_delta)
        .unwrap_or(DateTime::<Utc>::MIN_UTC);

    let mut sessions: Vec<DateTime<Utc>> = Vec::with_capacity(sorted.len());
    for ts in sorted.into_iter().filter(|&ts| ts >= cutoff) {
        if let Some(&prev) = sessions.last()
            && (ts - prev).num_milliseconds() < MIN_BURST_COALESCE_MS
        {
            continue;
        }
        sessions.push(ts);
    }
    if sessions.len() < config.beaconing_min_samples {
        return None;
    }

    let intervals_ms: Vec<f64> = sessions
        .windows(2)
        .filter_map(|pair| {
            let dt_ms = (pair[1] - pair[0]).num_milliseconds();
            (dt_ms > 0).then_some(dt_ms as f64)
        })
        .collect();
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
        if !is_internal_lateral_node(node) {
            continue;
        }
        memo_visited.clear();
        memo_visited.insert(start);
        let mut steps_left = MAX_DFS_STEPS_PER_START;
        let depth = dfs_lateral_hops(
            graph,
            start,
            selected_set,
            &mut memo_visited,
            0,
            &mut steps_left,
        );
        best = best.max(depth);
        if best >= MAX_LATERAL_DFS_DEPTH {
            return MAX_LATERAL_DFS_DEPTH;
        }
    }
    best
}

fn dfs_lateral_hops(
    graph: &StableDiGraph<NodeRecord, EdgeRecord>,
    current: NodeIndex,
    selected_set: &HashSet<NodeIndex>,
    visited: &mut HashSet<NodeIndex>,
    depth: usize,
    steps_left: &mut usize,
) -> usize {
    if depth >= MAX_LATERAL_DFS_DEPTH || *steps_left == 0 {
        return depth;
    }
    *steps_left -= 1;
    let mut best = depth;
    for edge in graph.edges_directed(current, Direction::Outgoing) {
        if *steps_left == 0 || best >= MAX_LATERAL_DFS_DEPTH {
            break;
        }
        let next = edge.target();
        if !selected_set.contains(&next) || visited.contains(&next) {
            continue;
        }
        let Some(next_node) = graph.node_weight(next) else {
            continue;
        };
        if !is_internal_lateral_node(next_node) {
            continue;
        }
        let rel = edge.weight().relation.as_str();
        let next_depth = if rel == "runs_on" {
            depth
        } else if EdgeRecord::is_lateral_hop_relation(rel) {
            depth + 1
        } else {
            continue;
        };
        visited.insert(next);
        let sub = dfs_lateral_hops(graph, next, selected_set, visited, next_depth, steps_left);
        best = best.max(sub);
        visited.remove(&next);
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
    "ash",
    "ksh",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "python",
    "python3",
    "perl",
    "ruby",
    "certutil",
    "certutil.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "bitsadmin.exe",
];

fn exe_basename(raw: &str) -> String {
    raw.rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .to_ascii_lowercase()
}

fn parent_exe_attribute(entity: &EntityRef) -> Option<&str> {
    entity
        .attributes
        .get("parent_exe")
        .or_else(|| entity.attributes.get("parent_image"))
        .map(String::as_str)
}

fn is_suspicious_spawn(parent_base: &str, child_base: &str) -> bool {
    SUSPICIOUS_PARENTS.iter().any(|p| parent_base.contains(p))
        && SUSPICIOUS_CHILDREN.contains(&child_base)
}

fn score_spawn_pair(
    parent_base: &str,
    child_base: &str,
    pair_count: u64,
    max_sev: Severity,
    has_rule: bool,
) -> f64 {
    let rarity = (1.0 / (pair_count.max(1) as f64).sqrt()).clamp(0.0, 1.0);
    let sev_w = severity_weight(max_sev);
    if is_suspicious_spawn(parent_base, child_base) {
        let rule_bonus = if has_rule { 0.05 } else { 0.0 };
        (0.85 + 0.05 * rarity + 0.05 * sev_w + rule_bonus).clamp(0.0, 1.0)
    } else {
        let rule_bonus = if has_rule { 0.25 } else { 0.0 };
        (0.45 * rarity + 0.25 * sev_w + rule_bonus).clamp(0.0, 1.0)
    }
}

fn node_has_direct_rule(
    graph: &StableDiGraph<NodeRecord, EdgeRecord>,
    nidx: NodeIndex,
    selected_set: &HashSet<NodeIndex>,
) -> bool {
    graph.edges_directed(nidx, Direction::Incoming).any(|e| {
        selected_set.contains(&e.source())
            && e.weight().relation == "triggered_rule"
            && graph
                .node_weight(e.source())
                .is_some_and(|src| src.entity.kind == EntityKind::Rule)
    })
}

struct PidCandidate {
    idx: NodeIndex,
    base: String,
    max_severity: Severity,
    has_rule: bool,
}

fn compute_process_lineage_score(
    graph: &StableDiGraph<NodeRecord, EdgeRecord>,
    selected_nodes: &[NodeIndex],
    selected_set: &HashSet<NodeIndex>,
    spawn_pair_counts: &HashMap<(String, String), u64>,
) -> f64 {
    let mut best: f64 = 0.0;
    let mut by_host_and_pid: HashMap<(Option<String>, String), Vec<PidCandidate>> = HashMap::new();

    for &nidx in selected_nodes {
        let Some(node) = graph.node_weight(nidx) else {
            continue;
        };
        if node.entity.kind != EntityKind::Process {
            continue;
        }
        let base = exe_basename(&node.entity.label);
        let direct_rule = node.rule_involved || node_has_direct_rule(graph, nidx, selected_set);

        if let Some(pid) = node.entity.attributes.get("pid") {
            by_host_and_pid
                .entry((node.host_id.clone(), pid.clone()))
                .or_default()
                .push(PidCandidate {
                    idx: nidx,
                    base: base.clone(),
                    max_severity: node.max_severity,
                    has_rule: direct_rule,
                });
        }

        if let Some(parent_name) = parent_exe_attribute(&node.entity) {
            let p_base = exe_basename(parent_name);
            let freq = spawn_pair_counts
                .get(&(p_base.clone(), base.clone()))
                .copied()
                .unwrap_or(1);
            best = best.max(score_spawn_pair(
                &p_base,
                &base,
                freq,
                node.max_severity,
                direct_rule,
            ));
        }

        for edge in graph.edges_directed(nidx, Direction::Outgoing) {
            if !selected_set.contains(&edge.target())
                || !EdgeRecord::is_process_spawn_relation(&edge.weight().relation)
            {
                continue;
            }
            if let Some(child) = graph.node_weight(edge.target())
                && child.entity.kind == EntityKind::Process
            {
                let c_base = exe_basename(&child.entity.label);
                let child_rule = direct_rule
                    || child.rule_involved
                    || node_has_direct_rule(graph, edge.target(), selected_set);
                let freq = spawn_pair_counts
                    .get(&(base.clone(), c_base.clone()))
                    .copied()
                    .unwrap_or(edge.weight().event_count);
                best = best.max(score_spawn_pair(
                    &base,
                    &c_base,
                    freq,
                    node.max_severity.max(child.max_severity),
                    child_rule,
                ));
            }
        }

        if node.max_severity >= Severity::High {
            best = best.max(0.75);
        } else if direct_rule {
            best = best.max(0.70 + 0.15 * severity_weight(node.max_severity));
        }
    }

    // Fallback: match same-host ppid -> pid across processes in the neighborhood.
    for &nidx in selected_nodes {
        let Some(node) = graph.node_weight(nidx) else {
            continue;
        };
        if node.entity.kind != EntityKind::Process {
            continue;
        }
        let Some(ppid) = node.entity.attributes.get("ppid") else {
            continue;
        };
        let Some(parents) = by_host_and_pid.get(&(node.host_id.clone(), ppid.clone())) else {
            continue;
        };
        let c_base = exe_basename(&node.entity.label);
        let child_rule = node.rule_involved || node_has_direct_rule(graph, nidx, selected_set);
        for cand in parents {
            if cand.idx == nidx {
                continue;
            }
            let freq = spawn_pair_counts
                .get(&(cand.base.clone(), c_base.clone()))
                .copied()
                .unwrap_or(1);
            best = best.max(score_spawn_pair(
                &cand.base,
                &c_base,
                freq,
                node.max_severity.max(cand.max_severity),
                child_rule || cand.has_rule,
            ));
        }
    }

    best.clamp(0.0, 1.0)
}
