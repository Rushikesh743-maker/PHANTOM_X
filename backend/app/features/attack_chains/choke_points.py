import uuid
from typing import Dict, List, Set, Tuple
from collections import defaultdict, deque

from shared.enums.common import VulnerabilitySeverity
from app.features.attack_chains.schemas import (
    ChainNode,
    ChainEdge,
    ChokePointItem,
    ProvenanceType,
)


class ChokePointAnalyzer:
    """
    Deterministic choke-point and articulation vertex analyzer for multi-stage attack graphs.
    Identifies pivotal nodes whose remediation disconnects multiple exploit trajectories.
    """

    @staticmethod
    def identify_choke_points(
        nodes: List[ChainNode],
        edges: List[ChainEdge],
    ) -> List[ChokePointItem]:
        if not nodes:
            return []

        node_map: Dict[str, ChainNode] = {n.id: n for n in nodes}
        adjacency: Dict[str, List[str]] = defaultdict(list)
        reverse_adj: Dict[str, List[str]] = defaultdict(list)

        for e in edges:
            if e.source in node_map and e.target in node_map:
                adjacency[e.source].append(e.target)
                reverse_adj[e.target].append(e.source)

        # Identify Sources (In-degree == 0) and Targets (Out-degree == 0 or target step_types)
        sources = [n.id for n in nodes if len(reverse_adj[n.id]) == 0]
        targets = [
            n.id
            for n in nodes
            if len(adjacency[n.id]) == 0
            or n.step_type in ("EXFILTRATION", "PRIVILEGE_ESCALATION", "ADMIN_TAKEOVER")
        ]

        if not sources:
            sources = [nodes[0].id]
        if not targets:
            targets = [nodes[-1].id]

        # Enumerate all simple paths from sources to targets (capped at 100 paths for determinism)
        all_paths: List[List[str]] = []

        def dfs_paths(curr: str, dst: str, visited: Set[str], current_path: List[str]):
            if len(all_paths) >= 100:
                return
            if curr == dst:
                all_paths.append(list(current_path))
                return
            for nxt in adjacency.get(curr, []):
                if nxt not in visited:
                    visited.add(nxt)
                    current_path.append(nxt)
                    dfs_paths(nxt, dst, visited, current_path)
                    current_path.pop()
                    visited.remove(nxt)

        for s in sources:
            for t in targets:
                if s != t:
                    dfs_paths(s, t, {s}, [s])

        # If no multi-step paths found (e.g. linear chain or disconnected), consider linear sequences
        if not all_paths and len(nodes) > 1:
            all_paths.append([n.id for n in nodes])

        # Count path coverage for each candidate intermediate node (and sources if high impact)
        path_count_by_node: Dict[str, int] = defaultdict(int)
        for path in all_paths:
            for nid in set(path):
                path_count_by_node[nid] += 1

        total_paths = max(1, len(all_paths))
        choke_point_items: List[ChokePointItem] = []

        for nid, count in path_count_by_node.items():
            node = node_map.get(nid)
            if not node:
                continue

            # Prioritize nodes that sever at least 1 path, especially intermediate and vulnerability nodes
            severed_count = count
            path_fraction = severed_count / total_paths

            # Severity weight
            sev_weights = {
                VulnerabilitySeverity.CRITICAL: 1.0,
                VulnerabilitySeverity.HIGH: 0.8,
                VulnerabilitySeverity.MEDIUM: 0.5,
                VulnerabilitySeverity.LOW: 0.2,
                VulnerabilitySeverity.INFO: 0.1,
            }
            s_weight = sev_weights.get(node.severity, 0.5)

            # Provenance weight
            prov_weights = {
                ProvenanceType.VERIFIED: 1.0,
                ProvenanceType.OBSERVED: 0.8,
                ProvenanceType.INFERRED: 0.6,
                ProvenanceType.HYPOTHETICAL: 0.4,
                ProvenanceType.DISPUTED: 0.2,
            }
            p_weight = prov_weights.get(node.provenance, 0.5)

            # Impact score calculation (0 - 100)
            impact_score = round(
                (0.5 * path_fraction + 0.3 * s_weight + 0.2 * p_weight) * 100.0,
                1,
            )

            ep_desc = node.endpoint or f"Node '{node.label}'"
            rec = (
                f"Remediate {node.step_type} on {ep_desc} to neutralize "
                f"{severed_count} dependent attack path(s) and prevent escalation."
            )

            choke_point_items.append(
                ChokePointItem(
                    node_id=node.id,
                    label=node.label,
                    step_type=node.step_type,
                    endpoint=node.endpoint,
                    vulnerability_id=node.vulnerability_id,
                    severity=node.severity,
                    provenance=node.provenance,
                    severed_paths_count=severed_count,
                    impact_score=impact_score,
                    recommendation=rec,
                )
            )

        # Sort choke points by impact score descending, then severed paths descending
        choke_point_items.sort(
            key=lambda item: (item.impact_score, item.severed_paths_count),
            reverse=True,
        )

        return choke_point_items
