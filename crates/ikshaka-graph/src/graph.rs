use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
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
    EdgeRecord, GraphAnomalyReport, NodeRecord, collect_spawn_pair_counts, compute_anomaly_vector,
    compute_centrality_and_age, compute_composite_and_priority, evaluate_non_benign_floor,
    is_internal_lateral_node, severity_weight,
};

type NodeEvictionKey = (u8, usize, DateTime<Utc>);
type EdgeEvictionKey = (u8, u64, DateTime<Utc>);

#[derive(Debug, Default)]
struct GraphState {
    graph: StableDiGraph<NodeRecord, EdgeRecord>,
    node_index: HashMap<(EntityKind, String), NodeIndex>,
    edge_index: HashMap<(NodeIndex, NodeIndex, String), EdgeIndex>,
    node_heap: BinaryHeap<(Reverse<NodeEvictionKey>, NodeIndex)>,
    edge_heap: BinaryHeap<(Reverse<EdgeEvictionKey>, EdgeIndex)>,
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
        state.latest_ingest_ts = Some(
            state
                .latest_ingest_ts
                .map_or(reference_ts, |latest| latest.max(reference_ts)),
        );
        prune_expired_in_state(&mut state, reference_ts, self.config.window_secs)
    }

    /// Validates and ingests a canonical `EventEnvelope` into the sliding-window graph.
    pub fn ingest_event_sync(&self, event: &EventEnvelope) -> Result<(), CoreError> {
        event.verify_integrity()?;

        let mut state = self
            .state
            .write()
            .map_err(|_| CoreError::Internal("entity graph lock poisoned".to_owned()))?;

        if let Some(latest) = state.latest_ingest_ts {
            let oldest_allowed = window_cutoff(latest, self.config.window_secs);
            if event.ingest_ts < oldest_allowed {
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

        let incoming_has_rule = collected
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Rule);
        let incoming_tier = incoming_event_tier(event.severity, incoming_has_rule);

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
            incoming_tier,
            &touched_nodes,
        );

        for ent in collected.entities {
            let key = (ent.kind, ent.id.clone());
            if !state.node_index.contains_key(&key)
                && state.graph.node_count() >= self.config.max_nodes
            {
                continue;
            }
            let proc_host = (ent.kind == EntityKind::Process)
                .then(|| event.host_id.clone())
                .flatten();
            let prev_tier = state
                .node_index
                .get(&key)
                .and_then(|&i| state.graph.node_weight(i))
                .map_or(0, NodeRecord::eviction_tier);
            let idx = upsert_node(
                &mut state,
                ent,
                proc_host,
                event.ingest_ts,
                event.severity,
                &event.mitre_tactics,
                incoming_has_rule,
            );
            let new_tier = state
                .graph
                .node_weight(idx)
                .map_or(0, NodeRecord::eviction_tier);
            if new_tier > prev_tier {
                let mut incident_edges = Vec::new();
                let mut structural_neighbors = Vec::new();
                for edge in state
                    .graph
                    .edges_directed(idx, Direction::Outgoing)
                    .chain(state.graph.edges_directed(idx, Direction::Incoming))
                {
                    incident_edges.push(edge.id());
                    if is_identity_structural_relation(&edge.weight().relation) {
                        let other = if edge.source() == idx {
                            edge.target()
                        } else {
                            edge.source()
                        };
                        structural_neighbors.push(other);
                    }
                }
                for eidx in incident_edges {
                    push_edge_heap(&mut state, eidx);
                }
                for nb in structural_neighbors {
                    push_node_heap(&mut state, nb);
                }
            }
            touched_nodes.insert(idx);
            local_map.insert(key, idx);
        }

        // Link same-host parent <-> child process `spawns` edges (including out-of-order arrivals).
        let mut extra_process_edges: Vec<(NodeIndex, NodeIndex, String)> = Vec::new();
        if let Some(pctx) = &event.process_ctx {
            let curr_key = (
                EntityKind::Process,
                format!("{}:{}", pctx.pid, pctx.exe.trim()),
            );
            if let Some(&curr_idx) = local_map.get(&curr_key) {
                let curr_pid = pctx.pid.to_string();
                let ppid_str = pctx.ppid.map(|p| p.to_string());
                for idx in state.graph.node_indices() {
                    if idx == curr_idx {
                        continue;
                    }
                    let Some(node) = state.graph.node_weight(idx) else {
                        continue;
                    };
                    if node.entity.kind != EntityKind::Process || node.host_id != event.host_id {
                        continue;
                    }
                    if ppid_str
                        .as_ref()
                        .is_some_and(|pp| node.entity.attributes.get("pid") == Some(pp))
                    {
                        extra_process_edges.push((idx, curr_idx, "spawns".to_owned()));
                    }
                    if node.entity.attributes.get("ppid") == Some(&curr_pid) {
                        extra_process_edges.push((curr_idx, idx, "spawns".to_owned()));
                    }
                }
            }
        }

        let mut pending_edges: Vec<(NodeIndex, NodeIndex, String)> = Vec::new();
        let mut pending_seen: HashSet<(NodeIndex, NodeIndex, String)> = HashSet::new();
        for (from_key, to_key, relation) in collected.edges {
            if let (Some(&fidx), Some(&tidx)) = (local_map.get(&from_key), local_map.get(&to_key))
                && fidx != tidx
                && pending_seen.insert((fidx, tidx, relation.clone()))
            {
                pending_edges.push((fidx, tidx, relation));
            }
        }
        for edge in extra_process_edges {
            if pending_seen.insert(edge.clone()) {
                pending_edges.push(edge);
            }
        }

        let new_edges_needed = pending_edges
            .iter()
            .filter(|(fidx, tidx, rel)| {
                !state.edge_index.contains_key(&(*fidx, *tidx, rel.clone()))
            })
            .count();
        ensure_edge_capacity(
            &mut state,
            self.config.max_edges,
            new_edges_needed,
            incoming_tier,
        );

        let mut inserted_edge_indices = Vec::new();
        for (fidx, tidx, relation) in pending_edges {
            let key = (fidx, tidx, relation.clone());
            if !state.edge_index.contains_key(&key)
                && state.graph.edge_count() >= self.config.max_edges
            {
                continue;
            }
            let eidx = upsert_edge(
                &mut state,
                fidx,
                tidx,
                relation,
                event.ingest_ts,
                event.source_ts,
                event.severity,
            );
            inserted_edge_indices.push(eidx);
        }

        refresh_lateral_involvement_around(&mut state, &touched_nodes);
        for &idx in &touched_nodes {
            push_node_heap(&mut state, idx);
        }
        for eidx in inserted_edge_indices {
            push_edge_heap(&mut state, eidx);
        }
        maybe_rebuild_heaps(&mut state);

        Ok(())
    }

    /// Extracts a bounded neighborhood snapshot and evaluates multi-dimensional structural
    /// and temporal anomalies (`fanout`, `lateral_movement`, `beaconing`, `process_lineage`,
    /// `severity/rules`, `stage2_priority_score`, and `non_benign_floor`).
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

        let has_proc = selected_nodes.iter().any(|&idx| {
            state
                .graph
                .node_weight(idx)
                .is_some_and(|n| n.entity.kind == EntityKind::Process)
        });
        let spawn_pair_counts = if has_proc {
            collect_spawn_pair_counts(&state.graph)
        } else {
            HashMap::new()
        };

        let vector = compute_anomaly_vector(
            &state.graph,
            &selected_nodes,
            &selected_edges,
            &spawn_pair_counts,
            &self.config,
        );
        let (non_benign_floor, floor_reasons) =
            evaluate_non_benign_floor(&state.graph, &selected_nodes, &vector, &self.config);
        let captured_at = state.latest_ingest_ts.unwrap_or_else(Utc::now);
        let (centrality_score, window_age_score) = compute_centrality_and_age(
            &state.graph,
            &selected_nodes,
            &selected_edges,
            captured_at,
            self.config.window_secs,
        );
        let (composite_score, stage2_priority_score) = compute_composite_and_priority(
            &vector,
            non_benign_floor,
            centrality_score,
            window_age_score,
        );

        let nodes: Vec<EntityRef> = selected_nodes
            .iter()
            .filter_map(|&idx| state.graph.node_weight(idx).map(|n| n.entity.clone()))
            .collect();
        let mut edges: Vec<GraphEdge> = selected_edges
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
        edges.sort_by(|a, b| {
            a.from_id
                .cmp(&b.from_id)
                .then_with(|| a.to_id.cmp(&b.to_id))
                .then_with(|| a.relation.cmp(&b.relation))
        });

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

fn push_collected_entity(
    entities: &mut Vec<EntityRef>,
    index_by_key: &mut HashMap<EntityKey, usize>,
    mut ent: EntityRef,
) {
    let trimmed = ent.id.trim();
    if trimmed.is_empty() {
        return;
    }
    if trimmed.len() != ent.id.len() {
        ent.id = trimmed.to_owned();
    }
    if ent.label.trim().is_empty() {
        ent.label = ent.id.clone();
    }
    let key = (ent.kind, ent.id.clone());
    if let Some(&pos) = index_by_key.get(&key) {
        for (k, v) in ent.attributes {
            entities[pos].attributes.insert(k, v);
        }
    } else {
        index_by_key.insert(key, entities.len());
        entities.push(ent);
    }
}

fn collect_event_entities_and_edges(event: &EventEnvelope) -> CollectedEventGraph {
    let mut entities: Vec<EntityRef> = Vec::new();
    let mut index_by_key: HashMap<EntityKey, usize> = HashMap::new();

    for ent in &event.entities {
        push_collected_entity(&mut entities, &mut index_by_key, ent.clone());
    }

    let host_key = event.host_id.as_deref().and_then(|h| {
        let trimmed = h.trim();
        (!trimmed.is_empty()).then(|| {
            push_collected_entity(
                &mut entities,
                &mut index_by_key,
                EntityRef {
                    kind: EntityKind::Host,
                    id: trimmed.to_owned(),
                    label: trimmed.to_owned(),
                    attributes: BTreeMap::new(),
                },
            );
            (EntityKind::Host, trimmed.to_owned())
        })
    });

    if let Some(tuple) = &event.network_tuple {
        if !tuple.src_ip.is_unspecified() {
            let src_str = tuple.src_ip.to_string();
            push_collected_entity(
                &mut entities,
                &mut index_by_key,
                EntityRef {
                    kind: EntityKind::Ip,
                    id: src_str.clone(),
                    label: src_str,
                    attributes: BTreeMap::new(),
                },
            );
        }
        if !tuple.dst_ip.is_unspecified() {
            let dst_str = tuple.dst_ip.to_string();
            push_collected_entity(
                &mut entities,
                &mut index_by_key,
                EntityRef {
                    kind: EntityKind::Ip,
                    id: dst_str.clone(),
                    label: dst_str,
                    attributes: BTreeMap::new(),
                },
            );
        }
    }

    let proc_key = event.process_ctx.as_ref().and_then(|p| {
        let exe = p.exe.trim();
        (!exe.is_empty()).then(|| {
            let pid_id = format!("{}:{}", p.pid, exe);
            let mut attrs = BTreeMap::new();
            attrs.insert("pid".to_owned(), p.pid.to_string());
            if let Some(ppid) = p.ppid {
                attrs.insert("ppid".to_owned(), ppid.to_string());
            }
            push_collected_entity(
                &mut entities,
                &mut index_by_key,
                EntityRef {
                    kind: EntityKind::Process,
                    id: pid_id.clone(),
                    label: exe.to_owned(),
                    attributes: attrs,
                },
            );
            if let Some(sha) = &p.sha256 {
                let norm = sha.trim().to_ascii_lowercase();
                if !norm.is_empty() {
                    push_collected_entity(
                        &mut entities,
                        &mut index_by_key,
                        EntityRef {
                            kind: EntityKind::FileHash,
                            id: norm.clone(),
                            label: norm,
                            attributes: BTreeMap::new(),
                        },
                    );
                }
            }
            (EntityKind::Process, pid_id)
        })
    });

    // Extract optional resolved_ip/answer_ip hints on Domain vertices before building edges.
    let mut domain_resolved_ips: Vec<(EntityKey, EntityKey)> = Vec::new();
    let domain_attr_ips: Vec<(EntityKey, String)> = entities
        .iter()
        .filter(|e| e.kind == EntityKind::Domain)
        .filter_map(|e| {
            let raw = e
                .attributes
                .get("resolved_ip")
                .or_else(|| e.attributes.get("answer_ip"))?;
            let ip: IpAddr = raw.trim().parse().ok()?;
            (!ip.is_unspecified()).then(|| ((EntityKind::Domain, e.id.clone()), ip.to_string()))
        })
        .collect();
    for (dom_key, ip_str) in domain_attr_ips {
        push_collected_entity(
            &mut entities,
            &mut index_by_key,
            EntityRef {
                kind: EntityKind::Ip,
                id: ip_str.clone(),
                label: ip_str.clone(),
                attributes: BTreeMap::new(),
            },
        );
        domain_resolved_ips.push((dom_key, (EntityKind::Ip, ip_str)));
    }

    let mut edges = Vec::new();
    let mut edge_seen = HashSet::new();
    let mut push_edge = |from: EntityKey, to: EntityKey, rel: String| {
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

    for (dom_key, ip_key) in domain_resolved_ips {
        push_edge(dom_key, ip_key, "resolves_to".to_owned());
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

    let domains: Vec<EntityKey> = entities
        .iter()
        .filter(|e| e.kind == EntityKind::Domain)
        .map(|e| (e.kind, e.id.clone()))
        .collect();

    if let Some(tuple) = &event.network_tuple
        && !domains.is_empty()
    {
        let is_dns_port = tuple.dst_port == 53 || tuple.src_port == 53;
        for dom_key in &domains {
            if !is_dns_port && !tuple.dst_ip.is_unspecified() {
                push_edge(
                    dom_key.clone(),
                    (EntityKind::Ip, tuple.dst_ip.to_string()),
                    "resolves_to".to_owned(),
                );
            }
            for ent in &entities {
                if ent.kind == EntityKind::Ip
                    && tuple_ips
                        .as_ref()
                        .is_none_or(|(s, d)| ent.id != *s && ent.id != *d)
                {
                    push_edge(
                        dom_key.clone(),
                        (EntityKind::Ip, ent.id.clone()),
                        "resolves_to".to_owned(),
                    );
                }
            }
        }
    }

    if let Some(anchor) = anchor_key {
        for ent in &entities {
            let key = (ent.kind, ent.id.clone());
            if ent.kind == EntityKind::Ip
                && tuple_ips
                    .as_ref()
                    .is_some_and(|(s, d)| ent.id == *s || ent.id == *d)
            {
                continue;
            }
            match ent.kind {
                EntityKind::User => {
                    if let Some(ref pkey) = proc_key {
                        push_edge(pkey.clone(), key.clone(), "runs_as".to_owned());
                    }
                    if key != anchor && anchor.0 != EntityKind::Process {
                        push_edge(key, anchor.clone(), "authenticated_on".to_owned());
                    }
                }
                EntityKind::FileHash => {
                    if let Some(ref pkey) = proc_key {
                        push_edge(pkey.clone(), key, "executes_hash".to_owned());
                    } else if key != anchor {
                        push_edge(anchor.clone(), key, "executes_hash".to_owned());
                    }
                }
                EntityKind::Rule => {
                    if let Some(ref pkey) = proc_key {
                        push_edge(key.clone(), pkey.clone(), "triggered_rule".to_owned());
                    }
                    if key != anchor && Some(&anchor) != proc_key.as_ref() {
                        push_edge(key, anchor.clone(), "triggered_rule".to_owned());
                    }
                }
                EntityKind::Domain => {
                    if key != anchor {
                        push_edge(anchor.clone(), key, "resolves_or_connects".to_owned());
                    }
                }
                EntityKind::Host | EntityKind::Ip => {
                    if key != anchor {
                        push_edge(anchor.clone(), key, "communicates_with".to_owned());
                    }
                }
                EntityKind::Process => {
                    if key != anchor {
                        push_edge(anchor.clone(), key, "spawns".to_owned());
                    }
                }
            }
        }
    }

    CollectedEventGraph { entities, edges }
}

fn incoming_event_tier(severity: Severity, has_rule: bool) -> u8 {
    if severity >= Severity::Critical {
        5
    } else if severity >= Severity::High {
        4
    } else if has_rule {
        3
    } else if severity == Severity::Medium {
        2
    } else if severity == Severity::Low {
        1
    } else {
        0
    }
}

fn window_cutoff(reference_ts: DateTime<Utc>, window_secs: u64) -> DateTime<Utc> {
    let delta = TimeDelta::seconds(i64::try_from(window_secs).unwrap_or(i64::MAX / 2));
    reference_ts
        .checked_sub_signed(delta)
        .unwrap_or(DateTime::<Utc>::MIN_UTC)
}

fn upsert_node(
    state: &mut GraphState,
    ent: EntityRef,
    host_id: Option<String>,
    ingest_ts: DateTime<Utc>,
    severity: Severity,
    tactics: &[String],
    rule_involved: bool,
) -> NodeIndex {
    let key = (ent.kind, ent.id.clone());
    if let Some(&idx) = state.node_index.get(&key) {
        if let Some(rec) = state.graph.node_weight_mut(idx) {
            rec.first_seen = rec.first_seen.min(ingest_ts);
            rec.last_seen = rec.last_seen.max(ingest_ts);
            rec.max_severity = rec.max_severity.max(severity);
            rec.rule_involved |= rule_involved;
            if rec.host_id.is_none() && host_id.is_some() {
                rec.host_id = host_id;
            }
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
        host_id,
        first_seen: ingest_ts,
        last_seen: ingest_ts,
        max_severity: severity,
        mitre_tactics,
        rule_involved,
        lateral_involved: false,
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

fn is_identity_structural_relation(relation: &str) -> bool {
    matches!(
        relation,
        "runs_on"
            | "spawns"
            | "parent_of"
            | "executes_hash"
            | "runs_as"
            | "triggered_rule"
            | "matched_rule"
            | "authenticated_on"
    )
}

fn is_structural_edge_relation(relation: &str) -> bool {
    is_identity_structural_relation(relation)
        || matches!(
            relation,
            "resolves_or_connects" | "resolves_to" | "connects_to"
        )
}

fn node_eviction_key(state: &GraphState, idx: NodeIndex) -> Option<NodeEvictionKey> {
    let rec = state.graph.node_weight(idx)?;
    let mut tier = rec.eviction_tier();
    let mut degree = 0usize;
    for edge in state
        .graph
        .edges_directed(idx, Direction::Outgoing)
        .chain(state.graph.edges_directed(idx, Direction::Incoming))
    {
        degree += 1;
        if tier < 3 && is_identity_structural_relation(&edge.weight().relation) {
            let other = if edge.source() == idx {
                edge.target()
            } else {
                edge.source()
            };
            if state
                .graph
                .node_weight(other)
                .is_some_and(|n| n.eviction_tier() >= 3)
            {
                tier = 3;
            }
        }
    }
    Some((tier, degree, rec.last_seen))
}

fn edge_eviction_key(state: &GraphState, eidx: EdgeIndex) -> Option<EdgeEvictionKey> {
    let rec = state.graph.edge_weight(eidx)?;
    let (src, dst) = state.graph.edge_endpoints(eidx)?;
    let base_tier = if rec.max_severity >= Severity::Critical {
        5
    } else if rec.max_severity >= Severity::High {
        4
    } else if rec.max_severity == Severity::Medium {
        2
    } else if rec.max_severity == Severity::Low {
        1
    } else {
        0
    };
    let endpoint_protected_tier = state
        .graph
        .node_weight(src)
        .zip(state.graph.node_weight(dst))
        .map_or(0, |(s, d)| {
            let max_ep_tier = s.eviction_tier().max(d.eviction_tier());
            let is_rule_or_lateral_pair = s.entity.kind == EntityKind::Rule
                || d.entity.kind == EntityKind::Rule
                || (s.lateral_involved && d.lateral_involved);
            if is_rule_or_lateral_pair
                || (max_ep_tier >= 3 && is_structural_edge_relation(&rec.relation))
            {
                max_ep_tier.max(3)
            } else {
                0
            }
        });
    let tier = base_tier.max(endpoint_protected_tier);
    Some((tier, rec.event_count, rec.last_seen))
}

fn push_node_heap(state: &mut GraphState, idx: NodeIndex) {
    if let Some(key) = node_eviction_key(state, idx) {
        state.node_heap.push((Reverse(key), idx));
    }
}

fn push_edge_heap(state: &mut GraphState, eidx: EdgeIndex) {
    if let Some(key) = edge_eviction_key(state, eidx) {
        state.edge_heap.push((Reverse(key), eidx));
    }
}

fn rebuild_node_heap(state: &mut GraphState) {
    state.node_heap.clear();
    let ids: Vec<NodeIndex> = state.graph.node_indices().collect();
    for idx in ids {
        push_node_heap(state, idx);
    }
}

fn rebuild_edge_heap(state: &mut GraphState) {
    state.edge_heap.clear();
    let ids: Vec<EdgeIndex> = state.graph.edge_indices().collect();
    for eidx in ids {
        push_edge_heap(state, eidx);
    }
}

fn maybe_rebuild_heaps(state: &mut GraphState) {
    if state.node_heap.len()
        > state
            .graph
            .node_count()
            .saturating_mul(4)
            .saturating_add(64)
    {
        rebuild_node_heap(state);
    }
    if state.edge_heap.len()
        > state
            .graph
            .edge_count()
            .saturating_mul(4)
            .saturating_add(64)
    {
        rebuild_edge_heap(state);
    }
}

fn refresh_lateral_involvement_around(state: &mut GraphState, touched: &HashSet<NodeIndex>) {
    let mut newly_marked = Vec::new();
    for &idx in touched {
        let Some(node) = state.graph.node_weight(idx) else {
            continue;
        };
        if !is_internal_lateral_node(node) {
            continue;
        }
        let in_sources = collect_internal_hop_sources(&state.graph, idx);
        let out_targets = collect_internal_hop_targets(&state.graph, idx);
        if !in_sources.is_empty() && !out_targets.is_empty() {
            newly_marked.push(idx);
            newly_marked.extend(in_sources);
            newly_marked.extend(out_targets);
        }
    }
    for nidx in newly_marked {
        let runs_on_hosts: Vec<NodeIndex> = state
            .graph
            .edges_directed(nidx, Direction::Incoming)
            .filter(|e| e.weight().relation == "runs_on")
            .map(|e| e.source())
            .collect();
        if let Some(rec) = state.graph.node_weight_mut(nidx) {
            rec.lateral_involved = true;
        }
        for hidx in runs_on_hosts {
            if let Some(hrec) = state.graph.node_weight_mut(hidx) {
                hrec.lateral_involved = true;
            }
            push_node_heap(state, hidx);
        }
        push_node_heap(state, nidx);
    }
}

fn recompute_all_lateral_involvement(state: &mut GraphState) {
    let all_nodes: Vec<NodeIndex> = state.graph.node_indices().collect();
    for &idx in &all_nodes {
        if let Some(rec) = state.graph.node_weight_mut(idx) {
            rec.lateral_involved = false;
        }
    }
    let set: HashSet<NodeIndex> = all_nodes.into_iter().collect();
    refresh_lateral_involvement_around(state, &set);
}

fn collect_internal_hop_sources(
    graph: &StableDiGraph<NodeRecord, EdgeRecord>,
    idx: NodeIndex,
) -> Vec<NodeIndex> {
    let mut out = Vec::new();
    for edge in graph.edges_directed(idx, Direction::Incoming) {
        let src = edge.source();
        let Some(src_node) = graph.node_weight(src) else {
            continue;
        };
        if !is_internal_lateral_node(src_node) {
            continue;
        }
        let rel = edge.weight().relation.as_str();
        if EdgeRecord::is_lateral_hop_relation(rel) {
            out.push(src);
        } else if rel == "runs_on" {
            for host_in in graph.edges_directed(src, Direction::Incoming) {
                if EdgeRecord::is_lateral_hop_relation(&host_in.weight().relation)
                    && graph
                        .node_weight(host_in.source())
                        .is_some_and(is_internal_lateral_node)
                {
                    out.push(host_in.source());
                }
            }
        }
    }
    out
}

fn collect_internal_hop_targets(
    graph: &StableDiGraph<NodeRecord, EdgeRecord>,
    idx: NodeIndex,
) -> Vec<NodeIndex> {
    let mut out = Vec::new();
    for edge in graph.edges_directed(idx, Direction::Outgoing) {
        let dst = edge.target();
        let Some(dst_node) = graph.node_weight(dst) else {
            continue;
        };
        if !is_internal_lateral_node(dst_node) {
            continue;
        }
        let rel = edge.weight().relation.as_str();
        if EdgeRecord::is_lateral_hop_relation(rel) {
            out.push(dst);
        } else if rel == "runs_on" {
            for ip_out in graph.edges_directed(dst, Direction::Outgoing) {
                if EdgeRecord::is_lateral_hop_relation(&ip_out.weight().relation)
                    && graph
                        .node_weight(ip_out.target())
                        .is_some_and(is_internal_lateral_node)
                {
                    out.push(ip_out.target());
                }
            }
        }
    }
    out
}

fn remove_node_from_state(state: &mut GraphState, idx: NodeIndex) {
    let mut neighbors = HashSet::new();
    let connected_edges: Vec<EdgeIndex> = state
        .graph
        .edges_directed(idx, Direction::Outgoing)
        .chain(state.graph.edges_directed(idx, Direction::Incoming))
        .map(|e| {
            if e.source() != idx {
                neighbors.insert(e.source());
            }
            if e.target() != idx {
                neighbors.insert(e.target());
            }
            e.id()
        })
        .collect();
    for eidx in connected_edges {
        remove_edge_from_state(state, eidx);
    }
    if let Some(rec) = state.graph.remove_node(idx) {
        state.node_index.remove(&(rec.entity.kind, rec.entity.id));
    }
    for nb in neighbors {
        push_node_heap(state, nb);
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
    let cutoff = window_cutoff(reference_ts, window_secs);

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
    let edges_removed = !expired_edges.is_empty();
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
    if edges_removed || count > 0 {
        recompute_all_lateral_involvement(state);
        rebuild_node_heap(state);
        rebuild_edge_heap(state);
    }
    count
}

fn ensure_node_capacity(
    state: &mut GraphState,
    max_nodes: usize,
    needed_new: usize,
    incoming_tier: u8,
    protected_touched: &HashSet<NodeIndex>,
) {
    if state.graph.node_count() + needed_new <= max_nodes {
        return;
    }
    let to_evict = (state.graph.node_count() + needed_new).saturating_sub(max_nodes);
    let max_evictable_tier = incoming_tier;
    let mut deferred = Vec::new();
    let mut evicted = 0usize;

    while evicted < to_evict {
        let Some((Reverse(pushed_key), idx)) = state.node_heap.pop() else {
            break;
        };
        let Some(actual_key) = node_eviction_key(state, idx) else {
            continue;
        };
        if actual_key != pushed_key {
            state.node_heap.push((Reverse(actual_key), idx));
            continue;
        }
        if actual_key.0 > max_evictable_tier {
            state.node_heap.push((Reverse(actual_key), idx));
            break;
        }
        if protected_touched.contains(&idx) {
            deferred.push((Reverse(actual_key), idx));
            continue;
        }
        remove_node_from_state(state, idx);
        evicted += 1;
    }

    for entry in deferred {
        state.node_heap.push(entry);
    }
}

fn ensure_edge_capacity(
    state: &mut GraphState,
    max_edges: usize,
    needed_new: usize,
    incoming_tier: u8,
) {
    if state.graph.edge_count() + needed_new <= max_edges {
        return;
    }
    let to_evict = (state.graph.edge_count() + needed_new).saturating_sub(max_edges);
    let max_evictable_tier = incoming_tier;
    let mut evicted = 0usize;

    while evicted < to_evict {
        let Some((Reverse(pushed_key), eidx)) = state.edge_heap.pop() else {
            break;
        };
        let Some(actual_key) = edge_eviction_key(state, eidx) else {
            continue;
        };
        if actual_key != pushed_key {
            state.edge_heap.push((Reverse(actual_key), eidx));
            continue;
        }
        if actual_key.0 > max_evictable_tier {
            state.edge_heap.push((Reverse(actual_key), eidx));
            break;
        }
        remove_edge_from_state(state, eidx);
        evicted += 1;
    }
}

fn sorted_neighbors(state: &GraphState, curr: NodeIndex) -> Vec<NodeIndex> {
    let mut neighbors: Vec<NodeIndex> = state.graph.neighbors_undirected(curr).collect();
    neighbors.sort_by(|&a, &b| {
        let ra = state.graph.node_weight(a);
        let rb = state.graph.node_weight(b);
        match (ra, rb) {
            (Some(wa), Some(wb)) => wb
                .max_severity
                .cmp(&wa.max_severity)
                .then_with(|| wb.last_seen.cmp(&wa.last_seen))
                .then_with(|| wa.entity.kind.cmp(&wb.entity.kind))
                .then_with(|| wa.entity.id.cmp(&wb.entity.id)),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        }
    });
    neighbors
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
        let trimmed = root.id.trim();
        let Some(&start_idx) = state
            .node_index
            .get(&(root.kind, root.id.clone()))
            .or_else(|| state.node_index.get(&(root.kind, trimmed.to_owned())))
        else {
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
            for next in sorted_neighbors(state, curr) {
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

    // No root entity specified: rank vertices by tier, severity, degree, recency, and canonical id,
    // expanding connected neighborhoods deterministically up to `max_nodes`.
    struct RankedSeed {
        tier: u8,
        severity: Severity,
        degree: usize,
        last_seen: DateTime<Utc>,
        kind: EntityKind,
        id: String,
        idx: NodeIndex,
    }

    let mut ranked: Vec<RankedSeed> = state
        .graph
        .node_indices()
        .filter_map(|idx| {
            let rec = state.graph.node_weight(idx)?;
            let degree = state.graph.neighbors_undirected(idx).count();
            Some(RankedSeed {
                tier: rec.eviction_tier(),
                severity: rec.max_severity,
                degree,
                last_seen: rec.last_seen,
                kind: rec.entity.kind,
                id: rec.entity.id.clone(),
                idx,
            })
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.tier
            .cmp(&a.tier)
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| b.degree.cmp(&a.degree))
            .then_with(|| b.last_seen.cmp(&a.last_seen))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut selected = Vec::new();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();

    for entry in ranked {
        let seed = entry.idx;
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
                for next in sorted_neighbors(state, curr) {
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
