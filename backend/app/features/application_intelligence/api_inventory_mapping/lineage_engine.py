import uuid
import re
from typing import List, Dict, Any, Optional, Set, Tuple
from app.features.application_intelligence.api_inventory_mapping.schemas import (
    RelationshipClassification,
    RelationshipType,
    LineageMatchedParameter,
    LineageEdge,
    EndpointLineageProfile,
)


class LineageEngine:
    """
    Evidence-based lineage engine that constructs data dependencies and relationship
    provenance between discovered API endpoints without fabricating transitions.
    """

    @classmethod
    def extract_producer_properties(cls, response_schema: Dict[str, Any]) -> List[Dict[str, str]]:
        """
        Extracts candidate identifier and data properties produced in an endpoint's response schema.
        Returns a list of dicts: [{"name": "id", "type": "string"}, ...]
        """
        if not response_schema or not isinstance(response_schema, dict):
            return []

        properties: List[Dict[str, str]] = []

        def _traverse(obj: Any, depth: int = 0) -> None:
            if depth > 4 or not isinstance(obj, dict):
                return

            # Check direct "properties" dict
            props = obj.get("properties")
            if isinstance(props, dict):
                for p_name, p_def in props.items():
                    p_type = "string"
                    if isinstance(p_def, dict):
                        p_type = str(p_def.get("type", "string"))
                    properties.append({"name": str(p_name), "type": p_type})

            # Check array items
            items = obj.get("items")
            if isinstance(items, dict):
                _traverse(items, depth + 1)

            # Check OpenAPI 3 / Swagger status codes (e.g. "200", "201", "default")
            for key, val in obj.items():
                if key in ("200", "201", "default", 200, 201) and isinstance(val, dict):
                    # OpenAPI 3 content -> application/json -> schema
                    content = val.get("content", {})
                    if isinstance(content, dict):
                        for m_type in ("application/json", "application/problem+json"):
                            if m_type in content and isinstance(content[m_type], dict):
                                schema = content[m_type].get("schema")
                                if isinstance(schema, dict):
                                    _traverse(schema, depth + 1)
                    # OpenAPI 2 schema
                    schema_v2 = val.get("schema")
                    if isinstance(schema_v2, dict):
                        _traverse(schema_v2, depth + 1)

        _traverse(response_schema)
        # Deduplicate by property name while preserving order
        seen = set()
        deduped = []
        for prop in properties:
            key = prop["name"].lower()
            if key not in seen:
                seen.add(key)
                deduped.append(prop)
        return deduped

    @classmethod
    def extract_consumer_parameters(
        cls, parameters: List[Any], normalized_path: str
    ) -> List[Dict[str, str]]:
        """
        Extracts consumer parameters (path, query, header) required or accepted by an endpoint.
        Returns a list of dicts: [{"name": "id", "location": "path", "type": "string"}, ...]
        """
        consumers: List[Dict[str, str]] = []
        seen = set()

        if isinstance(parameters, list):
            for p in parameters:
                if isinstance(p, dict):
                    name = p.get("name", "")
                    loc = p.get("in", p.get("location", "query"))
                    ptype = p.get("type", p.get("param_type", "string"))
                elif hasattr(p, "name"):
                    name = getattr(p, "name", "")
                    loc = getattr(p, "location", getattr(p, "in", "query"))
                    ptype = getattr(p, "param_type", getattr(p, "type", "string"))
                else:
                    continue

                if name and (name.lower(), loc) not in seen:
                    seen.add((name.lower(), loc))
                    consumers.append({
                        "name": str(name),
                        "location": str(loc),
                        "type": str(ptype).lower(),
                    })

        # Ensure path parameters from normalized_path template are captured
        path_matches = re.findall(r"\{([a-zA-Z0-9_\-]+)\}", normalized_path)
        for pm in path_matches:
            if (pm.lower(), "path") not in seen:
                seen.add((pm.lower(), "path"))
                consumers.append({
                    "name": pm,
                    "location": "path",
                    "type": "string",
                })

        return consumers

    @classmethod
    def derive_resource_name(cls, normalized_path: str) -> str:
        """Derives primary resource name from a normalized path (e.g. /api/v1/users/{id} -> 'users')."""
        parts = [p.strip() for p in normalized_path.strip("/").split("/") if p.strip()]
        filtered = [p for p in parts if p.lower() not in ("api", "v1", "v2", "v3", "rest", "internal")]
        for seg in filtered:
            if not (seg.startswith("{") and seg.endswith("}")):
                return seg.lower()
        return "root"

    @classmethod
    def match_parameter_compatibility(
        cls,
        producer_prop: Dict[str, str],
        consumer_param: Dict[str, str],
        producer_resource: str,
        consumer_resource: str,
    ) -> bool:
        """
        Checks deterministic compatibility between a producer response property and a consumer parameter.
        Type checks and contextual identifier matching ensure precision.
        """
        p_name = producer_prop["name"].lower().replace("-", "_")
        c_name = consumer_param["name"].lower().replace("-", "_")

        # Type compatibility: if types are known and conflict, reject
        p_type = producer_prop.get("type", "string").lower()
        c_type = consumer_param.get("type", "string").lower()
        if p_type in ("integer", "int") and c_type in ("boolean", "array", "object"):
            return False
        if p_type == "boolean" and c_type in ("integer", "int", "array", "object"):
            return False

        # 1. Exact parameter name match (e.g. user_id == user_id or id == id)
        if p_name == c_name:
            # If both are named generic "id", require matching resource context
            if p_name == "id":
                return producer_resource == consumer_resource
            return True

        # 2. Resource-prefixed identifier matching:
        # e.g. Producer on "users" returns "id", consumer accepts "user_id" or "userId"
        singular_prod_res = producer_resource.rstrip("s")
        if p_name in ("id", "uuid") and c_name in (
            f"{producer_resource}_id",
            f"{singular_prod_res}_id",
            f"{producer_resource}id",
            f"{singular_prod_res}id",
        ):
            return True

        # e.g. Producer returns "user_id" and consumer on "users" accepts "id"
        if c_name in ("id", "uuid") and p_name in (
            f"{consumer_resource}_id",
            f"{consumer_resource.rstrip('s')}_id",
        ):
            return True

        return False

    @classmethod
    def compute_inferred_lineages(cls, endpoints: List[Any]) -> List[LineageEdge]:
        """
        Computes INFERRED lineages between endpoints based on deterministic response-to-parameter matching.
        PARAMETER-NAME MATCHING ALONE MUST NEVER PRODUCE A DECLARED OR OBSERVED RELATIONSHIP.
        """
        edges: List[LineageEdge] = []
        seen_edges: Set[Tuple[uuid.UUID, uuid.UUID]] = set()

        # Precompute producer properties and consumer parameters
        endpoint_meta = []
        for ep in endpoints:
            ep_id = ep.id
            norm_path = getattr(ep, "normalized_path", getattr(ep, "path", ""))
            res_name = cls.derive_resource_name(norm_path)
            resp_schema = getattr(ep, "request_schema", {})
            producers = cls.extract_producer_properties(getattr(ep, "response_schema", {}))
            consumers = cls.extract_consumer_parameters(
                getattr(ep, "parameters", []), norm_path
            )
            endpoint_meta.append({
                "endpoint": ep,
                "id": ep_id,
                "path": norm_path,
                "resource": res_name,
                "producers": producers,
                "consumers": consumers,
            })

        for p_entry in endpoint_meta:
            prod_id = p_entry["id"]
            for c_entry in endpoint_meta:
                cons_id = c_entry["id"]
                # Rule: avoid self-links
                if prod_id == cons_id:
                    continue

                if (prod_id, cons_id) in seen_edges:
                    continue

                matched_params: List[LineageMatchedParameter] = []
                for p_prop in p_entry["producers"]:
                    for c_param in c_entry["consumers"]:
                        if cls.match_parameter_compatibility(
                            p_prop, c_param, p_entry["resource"], c_entry["resource"]
                        ):
                            matched_params.append(
                                LineageMatchedParameter(
                                    source_property=p_prop["name"],
                                    target_parameter=c_param["name"],
                                    location=c_param.get("location", "path"),
                                    source_type=p_prop.get("type", "string"),
                                    target_type=c_param.get("type", "string"),
                                )
                            )

                if matched_params:
                    seen_edges.add((prod_id, cons_id))
                    edges.append(
                        LineageEdge(
                            source_endpoint_id=prod_id,
                            target_endpoint_id=cons_id,
                            relationship_type=RelationshipType.PRODUCES_PARAM_FOR.value,
                            classification=RelationshipClassification.INFERRED,
                            matched_parameters=matched_params,
                            evidence={
                                "source": "schema_inference",
                                "rule": "response_property_matches_consumer_parameter",
                                "matched_count": len(matched_params),
                            },
                            confidence=0.85,
                        )
                    )

        return edges

    @classmethod
    def compute_observed_lineages(
        cls,
        endpoints: List[Any],
        behavioral_transitions: Optional[List[Any]] = None,
        workflows: Optional[List[Any]] = None,
    ) -> List[LineageEdge]:
        """
        Constructs OBSERVED lineages strictly from recorded behavioral transition matrices
        or discovered workflow observation sequences. Does not invent transitions.
        """
        edges: List[LineageEdge] = []
        seen_edges: Set[Tuple[uuid.UUID, uuid.UUID]] = set()
        endpoint_map = {ep.id: ep for ep in endpoints}

        # 1. Behavioral Transitions
        if behavioral_transitions:
            for trans in behavioral_transitions:
                from_id = getattr(trans, "from_endpoint_id", None)
                to_id = getattr(trans, "to_endpoint_id", None)
                if not from_id or not to_id:
                    continue
                if from_id == to_id:
                    # Avoid self-links
                    continue
                if from_id in endpoint_map and to_id in endpoint_map:
                    edge_key = (from_id, to_id)
                    if edge_key not in seen_edges:
                        seen_edges.add(edge_key)
                        edges.append(
                            LineageEdge(
                                source_endpoint_id=from_id,
                                target_endpoint_id=to_id,
                                relationship_type=RelationshipType.OBSERVED_TRANSITION.value,
                                classification=RelationshipClassification.OBSERVED,
                                matched_parameters=[],
                                evidence={
                                    "source": "behavioral_transition",
                                    "transition_id": str(getattr(trans, "id", "")),
                                    "probability": getattr(trans, "probability", 1.0),
                                    "observation_count": getattr(trans, "observation_count", 1),
                                },
                                confidence=float(getattr(trans, "probability", 1.0)),
                            )
                        )

        # 2. Workflow Discovery Sequences
        if workflows:
            for wf in workflows:
                steps = getattr(wf, "steps_sequence", [])
                if isinstance(steps, list) and len(steps) >= 2:
                    for i in range(len(steps) - 1):
                        s1 = steps[i]
                        s2 = steps[i + 1]
                        e1_id = s1.get("endpoint_id") if isinstance(s1, dict) else None
                        e2_id = s2.get("endpoint_id") if isinstance(s2, dict) else None

                        if e1_id and e2_id:
                            try:
                                u1 = uuid.UUID(str(e1_id))
                                u2 = uuid.UUID(str(e2_id))
                                if u1 != u2 and u1 in endpoint_map and u2 in endpoint_map:
                                    if (u1, u2) not in seen_edges:
                                        seen_edges.add((u1, u2))
                                        edges.append(
                                            LineageEdge(
                                                source_endpoint_id=u1,
                                                target_endpoint_id=u2,
                                                relationship_type=RelationshipType.WORKFLOW_SEQUENCE.value,
                                                classification=RelationshipClassification.OBSERVED,
                                                matched_parameters=[],
                                                evidence={
                                                    "source": "discovered_workflow",
                                                    "workflow_id": str(getattr(wf, "id", "")),
                                                    "workflow_name": getattr(wf, "name", ""),
                                                    "step_sequence": [i, i + 1],
                                                },
                                                confidence=float(getattr(wf, "confidence_score", 1.0)),
                                            )
                                        )
                            except (ValueError, TypeError):
                                pass

        return edges

    @classmethod
    def compute_declared_lineages(cls, endpoints: List[Any]) -> List[LineageEdge]:
        """
        Constructs DECLARED lineages strictly from specification-declared linkages (e.g. OpenAPI 3 links).
        """
        edges: List[LineageEdge] = []
        seen_edges: Set[Tuple[uuid.UUID, uuid.UUID]] = set()

        op_map = {}
        for ep in endpoints:
            meta = getattr(ep, "raw_metadata", {})
            if isinstance(meta, dict):
                op_id = meta.get("operationId")
                if op_id:
                    op_map[str(op_id).strip()] = ep

        for ep in endpoints:
            src_id = ep.id
            meta = getattr(ep, "raw_metadata", {})
            if not isinstance(meta, dict):
                continue

            links = meta.get("links")
            if isinstance(links, dict):
                for link_name, link_def in links.items():
                    if not isinstance(link_def, dict):
                        continue
                    target_op = link_def.get("operationId")
                    if target_op and target_op in op_map:
                        tgt_ep = op_map[target_op]
                        tgt_id = tgt_ep.id
                        if src_id != tgt_id and (src_id, tgt_id) not in seen_edges:
                            seen_edges.add((src_id, tgt_id))
                            edges.append(
                                LineageEdge(
                                    source_endpoint_id=src_id,
                                    target_endpoint_id=tgt_id,
                                    relationship_type=RelationshipType.DECLARED_LINK.value,
                                    classification=RelationshipClassification.DECLARED,
                                    matched_parameters=[],
                                    evidence={
                                        "source": "openapi_link",
                                        "link_name": link_name,
                                        "operation_id": target_op,
                                    },
                                    confidence=1.0,
                                )
                            )

        return edges

    @classmethod
    def build_complete_lineage(
        cls,
        endpoints: List[Any],
        behavioral_transitions: Optional[List[Any]] = None,
        workflows: Optional[List[Any]] = None,
    ) -> List[LineageEdge]:
        """
        Combines all evidence-backed lineage edges with strict provenance and deduplication.
        Priority order for duplicate (source, target) pairs:
        DECLARED > OBSERVED > INFERRED
        """
        declared = cls.compute_declared_lineages(endpoints)
        observed = cls.compute_observed_lineages(endpoints, behavioral_transitions, workflows)
        inferred = cls.compute_inferred_lineages(endpoints)

        # Merge with provenance hierarchy:
        # If an edge exists with DECLARED, keep DECLARED.
        # If OBSERVED, keep OBSERVED (or augment with matched parameters if inferred also found them).
        merged_map: Dict[Tuple[uuid.UUID, uuid.UUID], LineageEdge] = {}

        for edge in declared:
            merged_map[(edge.source_endpoint_id, edge.target_endpoint_id)] = edge

        for edge in observed:
            key = (edge.source_endpoint_id, edge.target_endpoint_id)
            if key not in merged_map:
                merged_map[key] = edge

        for edge in inferred:
            key = (edge.source_endpoint_id, edge.target_endpoint_id)
            if key not in merged_map:
                merged_map[key] = edge
            else:
                # Augment the existing edge with matched parameters without degrading classification
                existing = merged_map[key]
                if not existing.matched_parameters and edge.matched_parameters:
                    existing.matched_parameters = edge.matched_parameters
                    existing.evidence["inferred_parameters"] = edge.evidence

        return list(merged_map.values())

