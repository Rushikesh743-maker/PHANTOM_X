import logging
from typing import Dict, List, Tuple
from app.features.attack_chains.schemas import ChainNode, ChainEdge, ProvenanceType

logger = logging.getLogger("phantom_x.attack_chains.provenance")


def evaluate_composite_verification(
    nodes: List[ChainNode],
    edges: List[ChainEdge],
) -> bool:
    """
    Composite Verification Invariant:
    A multi-stage attack path is marked VERIFIED (is_verified = True)
    IF AND ONLY IF every constituent node AND every connecting edge
    carries independent, verified empirical proof (ProvenanceType.VERIFIED).

    If even a single node or edge is INFERRED, HYPOTHETICAL, OBSERVED,
    or DISPUTED, the chain MUST be evaluated as NOT verified (is_verified = False).
    Mixed-evidence graphs remain fully preserved and annotated.
    """
    if not nodes:
        return False

    for node in nodes:
        if node.provenance != ProvenanceType.VERIFIED:
            logger.debug(
                "Composite verification invariant unsatisfied: Node '%s' has provenance '%s'",
                node.id,
                node.provenance.value,
            )
            return False

    for edge in edges:
        if edge.provenance != ProvenanceType.VERIFIED:
            logger.debug(
                "Composite verification invariant unsatisfied: Edge '%s' has provenance '%s'",
                edge.id,
                edge.provenance.value,
            )
            return False

    return True


def compute_provenance_summary(
    nodes: List[ChainNode],
    edges: List[ChainEdge],
) -> Dict[str, int]:
    """
    Aggregates granular provenance counts across all nodes and edges.
    """
    counts = {p.value: 0 for p in ProvenanceType}

    for node in nodes:
        prov_val = (
            node.provenance.value
            if isinstance(node.provenance, ProvenanceType)
            else str(node.provenance)
        )
        if prov_val in counts:
            counts[prov_val] += 1
        else:
            counts[prov_val] = 1

    for edge in edges:
        prov_val = (
            edge.provenance.value
            if isinstance(edge.provenance, ProvenanceType)
            else str(edge.provenance)
        )
        if prov_val in counts:
            counts[prov_val] += 1
        else:
            counts[prov_val] = 1

    return counts
