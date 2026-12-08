use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::RwLock;

use chrono::{DateTime, TimeDelta, Utc};
use ikshaka_core::{
    BoxFuture, CoreError, EntityGraphEngine, EntityGraphSnapshot, EntityKind, EntityRef,
    EventEnvelope, GraphEdge, Severity,
};
use petgraph::Direction;
use petgraph::stable_graph::{EdgeIndex, NodeIndex, StableDiGraph};
use petgraph::visit::EdgeRef;
use uuid::Uuid;

use crate::config::GraphWindowConfig;
use crate::scoring::{
    EdgeRecord, GraphAnomalyReport, NodeRecord, compute_anomaly_vector,
    compute_composite_and_priority, evaluate_non_benign_floor, severity_weight,
};

#[derive(Debug, Default)]
struct GraphState {
    graph: StableDiGraph<NodeRecord, EdgeRecord>,
    node_index: HashMap<(EntityKind, String), NodeIndex>,
    edge_index: HashMap<(NodeIndex, NodeIndex, String), EdgeIndex>,
    latest_ingest_ts: Option<DateTime<Utc>>,
}

/// Thread-safe bounded sliding-window `EntityGraphEngine` backed by `petgraph`.
pub struct SlidingEntityGraph {
    config: GraphWindowConfig,
    state: RwLock<GraphState>,
}

impl Default for SlidingEntityGraph {
    fn default() -> Self {
        Self {
            config: GraphWindowConfig::default(),
            state: RwLock::new(GraphState::default()),
        }
    }
}

impl SlidingEntityGraph {
    /// Creates a bounded sliding-window graph validated against `config`.
    pub fn new(config: GraphWindowConfig) -> Result<Self, CoreError> {
        config.validate()?;
        Ok(Self {
            config,
            state: RwLock::new(GraphState::default()),
        })
    }

    /// Returns the graph configuration.
    pub fn config(&self) -> &GraphWindowConfig {
        &self.config
    }

    /// Returns the current number of active vertices in the sliding window.
    pub fn node_count(&self) -> usize {
        self.state.read().map(|s| s.graph.node_count()).unwrap_or(0)
    }

    /// Returns the current number of active directed edges in the sliding window.
    pub fn edge_count(&self) -> usize {
        self.state.read().map(|s| s.graph.edge_count()).unwrap_or(0)
    }

    /// Prunes vertices and edges older than `window_secs` relative to `reference_ts`.
    pub fn prune_expired_at(&self, reference_ts: DateTime<Utc>) -> usize {
        let Ok(mut state) = self.state.write() else {
            return 0;
        };
        prune_expired_in_state(&mut state, reference_ts, self.config.window_secs)
    }

    /// Validates and ingests a canonical `EventEnvelope` into the sliding-window graph.
    pub fn ingest_event_sync(&self, event: &EventEnvelope) -> Result<(), CoreError> {
        event.verify_integrity()?;

        let mut state = self
            .state
            .write()
            .map_err(|_| CoreError::Internal("entity graph lock poisoned".to_owned()))?;

        let window_delta =
            TimeDelta::seconds(i64::try_from(self.config.window_secs).unwrap_or(i64::MAX / 2));
        if let Some(latest) = state.latest_ingest_ts {
            if event.ingest_ts + window_delta < latest {
                return Ok(());
            }
            if event.ingest_ts > latest {
                state.latest_ingest_ts = Some(event.ingest_ts);
                prune_expired_in_state(&mut state, event.ingest_ts, self.config.window_secs);
            }
        } else {
            state.latest_ingest_ts = Some(event.ingest_ts);
        }

        let collected = collect_event_entities_and_edges(event);
        if collected.entities.is_empty() {
            return Ok(());
        }

        let mut touched_nodes = HashSet::new();
        let mut local_map: HashMap<(EntityKind, String), NodeIndex> = HashMap::new();
        for ent in &collected.entities {
            let key = (ent.kind, ent.id.clone());
            if let Some(&idx) = state.node_index.get(&key) {
                touched_nodes.insert(idx);
                local_map.insert(key, idx);
            }
        }

        let new_nodes_needed = collected
            .entities
            .iter()
            .filter(|e| !state.node_index.contains_key(&(e.kind, e.id.clone())))
            .count();
        ensure_node_capacity(
            &mut state,
            self.config.max_nodes,
            new_nodes_needed,
            &touched_nodes,
        );

        for ent in collected.entities {
            let idx = upsert_node(
                &mut state,
                ent,
                event.ingest_ts,
                event.severity,
                &event.mitre_tactics,
            );
            touched_nodes.insert(idx);
            local_map.insert(
                (
                    state
                        .graph
                        .node_weight(idx)
                        .expect("just inserted")
                        .entity
                        .kind,
                    state
                        .graph
                        .node_weight(idx)
                        .expect("just inserted")
                        .entity
                        .id
                        .clone(),
                ),
                idx,
            );
        }

        // Link parent/child process edges when matching ppid is already present in graph.
        if let Some(pctx) = &event.process_ctx
            && let Some(ppid) = pctx.ppid
        {
            let child_key = (
                EntityKind::Process,
                format!("{}:{}", pctx.pid, pctx.exe.trim()),
            );
            if let Some(&child_idx) = local_map.get(&child_key) {
                let ppid_str = ppid.to_string();
                let parent_idx = state.graph.node_indices().find(|&idx| {
                    state.graph.node_weight(idx).is_some_and(|n| {
                        n.entity.kind == EntityKind::Process
                            && n.entity.attributes.get("pid") == Some(&ppid_str)
                    })
                });
                if let Some(pidx) = parent_idx
                    && pidx != child_idx
                {
                    ensure_edge_capacity(&mut state, self.config.max_edges, 1);
                    upsert_edge(
                        &mut state,
                        pidx,
                        child_idx,
                        "parent_of".to_owned(),
                        event.ingest_ts,
                        event.source_ts,
                        event.severity,
                    );
                }
            }
        }

        let new_edges_needed = collected
            .edges
            .iter()
            .filter(|(from_key, to_key, rel)| {
                let Some(&fidx) = local_map.get(from_key) else {
                    return false;
                };
                let Some(&tidx) = local_map.get(to_key) else {
                    return false;
                };
                !state.edge_index.contains_key(&(fidx, tidx, rel.clone()))
            })
            .count();
        ensure_edge_capacity(&mut state, self.config.max_edges, new_edges_needed);

        for (from_key, to_key, relation) in collected.edges {
            if let (Some(&fidx), Some(&tidx)) = (local_map.get(&from_key), local_map.get(&to_key))
                && fidx != tidx
            {
                upsert_edge(
                    &mut state,
                    fidx,
                    tidx,
                    relation,
                    event.ingest_ts,
                    event.source_ts,
                    event.severity,
                );
            }
        }

        Ok(())
    }

    /// Extracts a bounded neighborhood snapshot and evaluates multi-dimensional structural
    /// and temporal anomalies (`fanout`, `lateral_movement`, `beaconing`, `process_lineage`,
    /// `severity/rules`, and `non_benign_floor`).
    pub fn analyze_neighborhood(
        &self,
        root_entity: Option<&EntityRef>,
        max_nodes: usize,
    ) -> Result<GraphAnomalyReport, CoreError> {
        if max_nodes == 0 {
            return Err(CoreError::Validation {
                field: "max_nodes".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }

        let state = self
            .state
            .read()
            .map_err(|_| CoreError::Internal("entity graph lock poisoned".to_owned()))?;

        let effective_limit = max_nodes.min(self.config.max_nodes).max(1);
        let (selected_nodes, truncated) = select_neighborhood(&state, root_entity, effective_limit);
        let selected_set: HashSet<NodeIndex> = selected_nodes.iter().copied().collect();

        let mut selected_edges = Vec::new();
        for &nidx in &selected_nodes {
            for edge in state.graph.edges_directed(nidx, Direction::Outgoing) {
                if selected_set.contains(&edge.target()) {
                    selected_edges.push(edge.id());
                }
            }
        }

        let vector =
            compute_anomaly_vector(&state.graph, &selected_nodes, &selected_edges, &self.config);
        let (non_benign_floor, floor_reasons) =
            evaluate_non_benign_floor(&state.graph, &selected_nodes, &vector, &self.config);
        let (composite_score, stage2_priority_score) =
            compute_composite_and_priority(&vector, non_benign_floor);

        let nodes: Vec<EntityRef> = selected_nodes
            .iter()
            .filter_map(|&idx| state.graph.node_weight(idx).map(|n| n.entity.clone()))
            .collect();
        let edges: Vec<GraphEdge> = selected_edges
            .iter()
            .filter_map(|&eidx| {
                let (src, dst) = state.graph.edge_endpoints(eidx)?;
                let from_id = state.graph.node_weight(src)?.entity.id.clone();
                let to_id = state.graph.node_weight(dst)?.entity.id.clone();
                let rec = state.graph.edge_weight(eidx)?;
                Some(GraphEdge {
                    from_id,
                    to_id,
                    relation: rec.relation.clone(),
                    weight: rec.weight,
                    event_count: rec.event_count,
                })
            })
            .collect();

        let captured_at = state.latest_ingest_ts.unwrap_or_else(Utc::now);
        let snapshot = EntityGraphSnapshot {
            snapshot_id: Uuid::now_v7(),
            captured_at,
            window_secs: self.config.window_secs,
            root_entity: root_entity.cloned(),
            nodes,
            edges,
            anomaly_score: composite_score,
            truncated,
        };

        Ok(GraphAnomalyReport {
            snapshot,
            vector,
            composite_score,
            non_benign_floor,
            floor_reasons,
            stage2_priority_score,
        })
    }
}

impl EntityGraphEngine for SlidingEntityGraph {
    fn ingest_event(&self, event: &EventEnvelope) -> BoxFuture<'_, Result<(), CoreError>> {
        let cloned = event.clone();
        Box::pin(async move { self.ingest_event_sync(&cloned) })
    }

    fn snapshot(
        &self,
        root_entity: Option<&EntityRef>,
        max_nodes: usize,
    ) -> BoxFuture<'_, Result<EntityGraphSnapshot, CoreError>> {
        let root_owned = root_entity.cloned();
        Box::pin(async move {
            let report = self.analyze_neighborhood(root_owned.as_ref(), max_nodes)?;
            Ok(report.snapshot)
        })
    }
}

type EntityKey = (EntityKind, String);

struct CollectedEventGraph {
    entities: Vec<EntityRef>,
    edges: Vec<(EntityKey, EntityKey, String)>,
}

fn collect_event_entities_and_edges(event: &EventEnvelope) -> CollectedEventGraph {
    let mut entities = Vec::new();
    let mut seen: HashSet<(EntityKind, String)> = HashSet::new();

    let mut push_ent = |ent: EntityRef| {
        let key = (ent.kind, ent.id.clone());
        if seen.insert(key) {
            entities.push(ent);
        }
    };

    for ent in &event.entities {
        push_ent(ent.clone());
    }

    let host_key = event.host_id.as_deref().and_then(|h| {
        let trimmed = h.trim();
        (!trimmed.is_empty()).then(|| {
            let ent = EntityRef {
                kind: EntityKind::Host,
                id: trimmed.to_owned(),
                label: trimmed.to_owned(),
                attributes: Default::default(),
            };
            push_ent(ent);
            (EntityKind::Host, trimmed.to_owned())
        })
    });

    if let Some(tuple) = &event.network_tuple {
        let src_str = tuple.src_ip.to_string();
        let dst_str = tuple.dst_ip.to_string();
        if !tuple.src_ip.is_unspecified() {
            push_ent(EntityRef {
                kind: EntityKind::Ip,
                id: src_str.clone(),
                label: src_str,
                attributes: Default::default(),
            });
        }
        if !tuple.dst_ip.is_unspecified() {
            push_ent(EntityRef {
                kind: EntityKind::Ip,
                id: dst_str.clone(),
                label: dst_str,
                attributes: Default::default(),
            });
        }
    }

    let proc_key = event.process_ctx.as_ref().and_then(|p| {
        let exe = p.exe.trim();
        (!exe.is_empty()).then(|| {
            let pid_id = format!("{}:{}", p.pid, exe);
            let mut attrs = std::collections::BTreeMap::new();
            attrs.insert("pid".to_owned(), p.pid.to_string());
            if let Some(ppid) = p.ppid {
                attrs.insert("ppid".to_owned(), ppid.to_string());
            }
            push_ent(EntityRef {
                kind: EntityKind::Process,
                id: pid_id.clone(),
                label: exe.to_owned(),
                attributes: attrs,
            });
            (EntityKind::Process, pid_id)
        })
    });

    let mut edges = Vec::new();
    let mut edge_seen = HashSet::new();
    let mut push_edge = |from: (EntityKind, String), to: (EntityKind, String), rel: String| {
        if from != to && edge_seen.insert((from.clone(), to.clone(), rel.clone())) {
            edges.push((from, to, rel));
        }
    };

    if let Some(tuple) = &event.network_tuple
        && !tuple.src_ip.is_unspecified()
        && !tuple.dst_ip.is_unspecified()
    {
        let src_key = (EntityKind::Ip, tuple.src_ip.to_string());
        let dst_key = (EntityKind::Ip, tuple.dst_ip.to_string());
        push_edge(
            src_key.clone(),
            dst_key.clone(),
            format!(
                "network:{}:{}",
                tuple.proto.to_ascii_lowercase(),
                tuple.dst_port
            ),
        );
        if let Some(ref hkey) = host_key {
            push_edge(hkey.clone(), src_key, "runs_on".to_owned());
        }
        if let Some(ref pkey) = proc_key {
            push_edge(pkey.clone(), dst_key, "connects_to".to_owned());
        }
    }

    if let (Some(hkey), Some(pkey)) = (&host_key, &proc_key) {
        push_edge(hkey.clone(), pkey.clone(), "spawns".to_owned());
    }

    let anchor_key = host_key
        .clone()
        .or_else(|| proc_key.clone())
        .or_else(|| {
            entities
                .iter()
                .find(|e| matches!(e.kind, EntityKind::Host | EntityKind::Ip | EntityKind::User))
                .map(|e| (e.kind, e.id.clone()))
        })
        .or_else(|| entities.first().map(|e| (e.kind, e.id.clone())));

    let tuple_ips: Option<(String, String)> = event
        .network_tuple
        .as_ref()
        .map(|t| (t.src_ip.to_string(), t.dst_ip.to_string()));

    if let Some(anchor) = anchor_key {
        for ent in &entities {
            let key = (ent.kind, ent.id.clone());
            if key == anchor {
                continue;
            }
            if ent.kind == EntityKind::Ip
                && tuple_ips
                    .as_ref()
                    .is_some_and(|(s, d)| ent.id == *s || ent.id == *d)
            {
                continue;
            }
            let rel = match ent.kind {
                EntityKind::Domain => "resolves_or_connects",
                EntityKind::FileHash => "executes_hash",
                EntityKind::Rule => "triggered_rule",
                EntityKind::User => "authenticated_on",
                EntityKind::Host | EntityKind::Ip => "communicates_with",
                EntityKind::Process => "spawns",
            };
            if matches!(ent.kind, EntityKind::User | EntityKind::Rule) {
                push_edge(key, anchor.clone(), rel.to_owned());
            } else {
                push_edge(anchor.clone(), key, rel.to_owned());
            }
        }
    }

    CollectedEventGraph { entities, edges }
}

fn upsert_node(
    state: &mut GraphState,
    ent: EntityRef,
    ingest_ts: DateTime<Utc>,
    severity: Severity,
    tactics: &[String],
) -> NodeIndex {
    let key = (ent.kind, ent.id.clone());
    if let Some(&idx) = state.node_index.get(&key) {
        if let Some(rec) = state.graph.node_weight_mut(idx) {
            rec.last_seen = rec.last_seen.max(ingest_ts);
            rec.max_severity = rec.max_severity.max(severity);
            for (k, v) in ent.attributes {
                rec.entity.attributes.insert(k, v);
            }
            for tactic in tactics {
                rec.mitre_tactics.insert(tactic.clone());
            }
        }
        return idx;
    }

    let mut mitre_tactics = BTreeSet::new();
    for tactic in tactics {
        mitre_tactics.insert(tactic.clone());
    }
    let idx = state.graph.add_node(NodeRecord {
        entity: ent,
        last_seen: ingest_ts,
        max_severity: severity,
        mitre_tactics,
    });
    state.node_index.insert(key, idx);
    idx
}

fn upsert_edge(
    state: &mut GraphState,
    from: NodeIndex,
    to: NodeIndex,
    relation: String,
    ingest_ts: DateTime<Utc>,
    source_ts: DateTime<Utc>,
    severity: Severity,
) -> EdgeIndex {
    let key = (from, to, relation.clone());
    let weight_inc = severity_weight(severity);
    if let Some(&eidx) = state.edge_index.get(&key) {
        if let Some(rec) = state.graph.edge_weight_mut(eidx) {
            rec.record_observation(ingest_ts, source_ts, severity, weight_inc);
        }
        return eidx;
    }

    let eidx = state.graph.add_edge(
        from,
        to,
        EdgeRecord {
            relation,
            weight: weight_inc,
            event_count: 1,
            last_seen: ingest_ts,
            max_severity: severity,
            source_timestamps: vec![source_ts],
        },
    );
    state.edge_index.insert(key, eidx);
    eidx
}

fn remove_node_from_state(state: &mut GraphState, idx: NodeIndex) {
    let connected_edges: Vec<EdgeIndex> = state
        .graph
        .edges_directed(idx, Direction::Outgoing)
        .chain(state.graph.edges_directed(idx, Direction::Incoming))
        .map(|e| e.id())
        .collect();
    for eidx in connected_edges {
        remove_edge_from_state(state, eidx);
    }
    if let Some(rec) = state.graph.remove_node(idx) {
        state.node_index.remove(&(rec.entity.kind, rec.entity.id));
    }
}

fn remove_edge_from_state(state: &mut GraphState, eidx: EdgeIndex) {
    let endpoints = state.graph.edge_endpoints(eidx);
    if let Some(rec) = state.graph.remove_edge(eidx)
        && let Some((from, to)) = endpoints
    {
        state.edge_index.remove(&(from, to, rec.relation));
    }
}

fn prune_expired_in_state(
    state: &mut GraphState,
    reference_ts: DateTime<Utc>,
    window_secs: u64,
) -> usize {
    let cutoff =
        reference_ts - TimeDelta::seconds(i64::try_from(window_secs).unwrap_or(i64::MAX / 2));

    let expired_edges: Vec<EdgeIndex> = state
        .graph
        .edge_indices()
        .filter(|&eidx| {
            state
                .graph
                .edge_weight(eidx)
                .is_some_and(|e| e.last_seen < cutoff)
        })
        .collect();
    for eidx in expired_edges {
        remove_edge_from_state(state, eidx);
    }

    let expired_nodes: Vec<NodeIndex> = state
        .graph
        .node_indices()
        .filter(|&nidx| {
            state
                .graph
                .node_weight(nidx)
                .is_some_and(|n| n.last_seen < cutoff)
        })
        .collect();
    let count = expired_nodes.len();
    for nidx in expired_nodes {
        remove_node_from_state(state, nidx);
    }
    count
}

fn ensure_node_capacity(
    state: &mut GraphState,
    max_nodes: usize,
    needed_new: usize,
    protected_touched: &HashSet<NodeIndex>,
) {
    if state.graph.node_count() + needed_new <= max_nodes {
        return;
    }
    let to_evict = (state.graph.node_count() + needed_new).saturating_sub(max_nodes);
    let mut candidates: Vec<(bool, usize, DateTime<Utc>, NodeIndex)> = state
        .graph
        .node_indices()
        .filter(|idx| !protected_touched.contains(idx))
        .filter_map(|idx| {
            let rec = state.graph.node_weight(idx)?;
            let degree = state.graph.edges_directed(idx, Direction::Outgoing).count()
                + state.graph.edges_directed(idx, Direction::Incoming).count();
            let high_sev = rec.max_severity >= Severity::High;
            Some((high_sev, degree, rec.last_seen, idx))
        })
        .collect();
    candidates.sort_by_key(|c| (c.0, c.1, c.2));
    for (_, _, _, idx) in candidates.into_iter().take(to_evict) {
        remove_node_from_state(state, idx);
    }
}

fn ensure_edge_capacity(state: &mut GraphState, max_edges: usize, needed_new: usize) {
    if state.graph.edge_count() + needed_new <= max_edges {
        return;
    }
    let to_evict = (state.graph.edge_count() + needed_new).saturating_sub(max_edges);
    let mut candidates: Vec<(bool, u64, DateTime<Utc>, EdgeIndex)> = state
        .graph
        .edge_indices()
        .filter_map(|eidx| {
            let rec = state.graph.edge_weight(eidx)?;
            let high_sev = rec.max_severity >= Severity::High;
            Some((high_sev, rec.event_count, rec.last_seen, eidx))
        })
        .collect();
    candidates.sort_by_key(|c| (c.0, c.1, c.2));
    for (_, _, _, eidx) in candidates.into_iter().take(to_evict) {
        remove_edge_from_state(state, eidx);
    }
}

fn select_neighborhood(
    state: &GraphState,
    root_entity: Option<&EntityRef>,
    max_nodes: usize,
) -> (Vec<NodeIndex>, bool) {
    if state.graph.node_count() == 0 {
        return (Vec::new(), false);
    }

    if let Some(root) = root_entity {
        let Some(&start_idx) = state.node_index.get(&(root.kind, root.id.clone())) else {
            return (Vec::new(), false);
        };
        let mut selected = Vec::new();
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        visited.insert(start_idx);
        queue.push_back(start_idx);

        let mut truncated = false;
        while let Some(curr) = queue.pop_front() {
            if selected.len() >= max_nodes {
                truncated = true;
                break;
            }
            selected.push(curr);
            let mut neighbors: Vec<NodeIndex> = state.graph.neighbors_undirected(curr).collect();
            neighbors.sort_by_key(|idx| {
                let rec = state.graph.node_weight(*idx);
                std::cmp::Reverse(rec.map(|r| (r.max_severity, r.last_seen)))
            });
            for next in neighbors {
                if visited.insert(next) {
                    queue.push_back(next);
                }
            }
        }
        if !queue.is_empty() {
            truncated = true;
        }
        return (selected, truncated);
    }

    // No root entity specified: rank vertices by severity, degree, and recency,
    // expanding connected neighborhoods up to `max_nodes`.
    let mut ranked: Vec<(Severity, usize, DateTime<Utc>, NodeIndex)> = state
        .graph
        .node_indices()
        .filter_map(|idx| {
            let rec = state.graph.node_weight(idx)?;
            let deg = state.graph.neighbors_undirected(idx).count();
            Some((rec.max_severity, deg, rec.last_seen, idx))
        })
        .collect();
    ranked.sort_by(|a, b| b.cmp(a));

    let mut selected = Vec::new();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();

    for (_, _, _, seed) in ranked {
        if selected.len() >= max_nodes {
            break;
        }
        if visited.insert(seed) {
            queue.push_back(seed);
            while let Some(curr) = queue.pop_front() {
                if selected.len() >= max_nodes {
                    break;
                }
                selected.push(curr);
                for next in state.graph.neighbors_undirected(curr) {
                    if visited.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
        }
    }

    let truncated = state.graph.node_count() > selected.len();
    (selected, truncated)
}
