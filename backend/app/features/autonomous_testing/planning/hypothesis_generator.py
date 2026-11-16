import re
import uuid
from typing import Any, Dict, List, Optional, Set
from app.models.endpoint import DiscoveredEndpoint
from shared.enums.common import HttpMethod, SafetyClassification
from app.features.autonomous_testing.planning.context_aggregator import PlanningContext
from app.features.autonomous_testing.planning.prioritizer import PlanPrioritizer
from app.features.autonomous_testing.planning.schemas import (
    PlannedScenario,
    PlanningPriorityBand,
)


class HypothesisGenerator:
    """
    Evidence-based security hypothesis generator.
    Produces structured test scenarios derived strictly from observed or declared context.
    Does not execute requests or fabricate nonexistent evidence.
    """

    @classmethod
    def generate_hypotheses(
        cls,
        context: PlanningContext,
        focus_categories: Optional[List[str]] = None,
        max_scenarios: int = 50,
        auth_candidates: Optional[List[Any]] = None,
    ) -> List[PlannedScenario]:
        scenarios: List[PlannedScenario] = []

        # Build lookup indices for fast context correlation
        connected_endpoint_ids: Set[uuid.UUID] = set()
        producers_by_target: Dict[uuid.UUID, List[str]] = {}
        for edge in context.lineage_edges:
            connected_endpoint_ids.add(edge.source_endpoint_id)
            connected_endpoint_ids.add(edge.target_endpoint_id)
            producers_by_target.setdefault(edge.target_endpoint_id, []).append(
                f"Source endpoint {edge.source_endpoint_id} passes parameters"
            )

        anomalous_endpoint_ids: Set[uuid.UUID] = set()
        for anomaly in context.behavioral_anomalies:
            if hasattr(anomaly, "endpoint_id") and anomaly.endpoint_id:
                anomalous_endpoint_ids.add(anomaly.endpoint_id)

        role_discrepancy_endpoint_ids: Set[uuid.UUID] = set()
        for rm in context.role_mappings:
            if hasattr(rm, "object_id") and rm.object_id:
                try:
                    role_discrepancy_endpoint_ids.add(uuid.UUID(str(rm.object_id)))
                except Exception:
                    pass

        workflow_endpoint_ids: Set[uuid.UUID] = set()
        for wf in context.workflows:
            steps = getattr(wf, "steps", None) or getattr(wf, "step_definitions", None) or []
            if isinstance(steps, list):
                for step in steps:
                    if isinstance(step, dict) and "endpoint_id" in step:
                        try:
                            workflow_endpoint_ids.add(uuid.UUID(str(step["endpoint_id"])))
                        except Exception:
                            pass

        # 1. Process standard endpoints from inventory
        for ep in context.endpoints:
            m_str = (
                ep.method.value
                if hasattr(ep.method, "value")
                else str(ep.method).upper()
            )
            norm_path = ep.normalized_path or ep.path
            norm_path_lower = norm_path.lower()
            raw_meta = ep.raw_metadata if isinstance(ep.raw_metadata, dict) else {}

            has_path_param = bool(re.search(r"\{[a-zA-Z0-9_\-]+\}", norm_path))
            has_lineage = ep.id in connected_endpoint_ids
            has_anomaly = ep.id in anomalous_endpoint_ids
            has_role_disc = ep.id in role_discrepancy_endpoint_ids
            is_wf_step = ep.id in workflow_endpoint_ids

            # A. BOLA / IDOR Hypotheses
            if has_path_param:
                if not focus_categories or "BOLA" in focus_categories:
                    cat = "BOLA"
                    score, band, signals, explanation = PlanPrioritizer.calculate_priority(
                        endpoint=ep,
                        hypothesis_category=cat,
                        has_lineage_dependency=has_lineage,
                        has_behavioral_anomaly=has_anomaly,
                        has_role_discrepancy=has_role_disc,
                        is_workflow_step=is_wf_step,
                    )
                    evidence = [f"Path contains parameter pattern in {norm_path}"]
                    if ep.id in producers_by_target:
                        evidence.extend(producers_by_target[ep.id][:2])
                    if has_role_disc:
                        evidence.append("Subject-role mapping discrepancy exists for this resource")

                    safety = (
                        SafetyClassification.SAFE_READ_ONLY
                        if m_str in ("GET", "HEAD", "OPTIONS")
                        else SafetyClassification.STATE_MODIFYING
                    )

                    scenarios.append(
                        PlannedScenario(
                            scenario_id=f"scn-bola-{uuid.uuid4().hex[:8]}",
                            endpoint_id=ep.id,
                            endpoint_path=norm_path,
                            http_method=m_str,
                            test_category=cat,
                            title=f"BOLA / Object-Level Authorization Check on {m_str} {norm_path}",
                            hypothesis=(
                                f"Hypothesis: Endpoint {m_str} {norm_path} accepts an object identifier parameter. "
                                "If fine-grained object ownership checks are missing, an authenticated user may access "
                                "or mutate another tenant's or user's private entity."
                            ),
                            supporting_evidence=evidence,
                            preconditions=[
                                "Two distinct authorized synthetic user identities (User A and User B)",
                                "A synthetic resource object owned by User A",
                            ],
                            expected_behavior="HTTP 403 Forbidden or 404 Not Found when User B accesses User A's object.",
                            safety_classification=safety,
                            priority_score=score,
                            priority_band=band,
                            contributing_signals=signals,
                            explanation=explanation,
                            parameters={"target_param_in_path": True, "object_access": True},
                        )
                    )

            # B. Broken Function Level Authorization (BFLA) Hypotheses
            has_admin_kw = any(
                kw in norm_path_lower
                for kw in ("admin", "role", "config", "manage", "grant", "permission", "system", "purge")
            )
            if has_admin_kw or has_role_disc:
                if not focus_categories or "BFLA" in focus_categories:
                    cat = "BFLA"
                    score, band, signals, explanation = PlanPrioritizer.calculate_priority(
                        endpoint=ep,
                        hypothesis_category=cat,
                        has_lineage_dependency=has_lineage,
                        has_behavioral_anomaly=has_anomaly,
                        has_role_discrepancy=True,
                        is_workflow_step=is_wf_step,
                    )
                    evidence = []
                    if has_admin_kw:
                        evidence.append(f"Administrative keyword detected in path: {norm_path}")
                    if has_role_disc:
                        evidence.append("Observed role discrepancy from role-resource mapping analysis")

                    safety = (
                        SafetyClassification.SAFE_READ_ONLY
                        if m_str in ("GET", "HEAD", "OPTIONS")
                        else SafetyClassification.STATE_MODIFYING
                    )

                    scenarios.append(
                        PlannedScenario(
                            scenario_id=f"scn-bfla-{uuid.uuid4().hex[:8]}",
                            endpoint_id=ep.id,
                            endpoint_path=norm_path,
                            http_method=m_str,
                            test_category=cat,
                            title=f"BFLA / Privilege Boundary Check on {m_str} {norm_path}",
                            hypothesis=(
                                f"Hypothesis: Endpoint {m_str} {norm_path} exposes administrative or privileged capabilities. "
                                "If function-level access control fails to verify user roles, a lower-privileged synthetic "
                                "role may execute this action."
                            ),
                            supporting_evidence=evidence,
                            preconditions=[
                                "An elevated synthetic identity (e.g. Admin)",
                                "A lower-privileged synthetic identity (e.g. Member or Auditor)",
                            ],
                            expected_behavior="HTTP 403 Forbidden for low-privileged synthetic roles.",
                            safety_classification=safety,
                            priority_score=score,
                            priority_band=band,
                            contributing_signals=signals,
                            explanation=explanation,
                            parameters={"role_boundary_check": True},
                        )
                    )

            # C. Unauthenticated Mutation / Broken Authentication
            auth_unknown = (
                raw_meta.get("auth_determined") is False
                or raw_meta.get("auth_state") == "UNKNOWN"
            )
            is_mutation = m_str in ("POST", "PUT", "PATCH", "DELETE")
            if (not ep.auth_required and is_mutation) or auth_unknown:
                if not focus_categories or "BROKEN_AUTH" in focus_categories:
                    cat = "BROKEN_AUTH"
                    score, band, signals, explanation = PlanPrioritizer.calculate_priority(
                        endpoint=ep,
                        hypothesis_category=cat,
                        has_lineage_dependency=has_lineage,
                        has_behavioral_anomaly=has_anomaly,
                        has_role_discrepancy=has_role_disc,
                        is_workflow_step=is_wf_step,
                    )
                    evidence = []
                    if not ep.auth_required and is_mutation:
                        evidence.append("State-modifying endpoint marked with auth_required=False")
                    if auth_unknown:
                        evidence.append("Endpoint security scheme missing or undetermined in specification")

                    safety = SafetyClassification.LOW_RISK_PROBE

                    scenarios.append(
                        PlannedScenario(
                            scenario_id=f"scn-auth-{uuid.uuid4().hex[:8]}",
                            endpoint_id=ep.id,
                            endpoint_path=norm_path,
                            http_method=m_str,
                            test_category=cat,
                            title=f"Authentication Enforcement Check on {m_str} {norm_path}",
                            hypothesis=(
                                f"Hypothesis: Endpoint {m_str} {norm_path} alters state but lacks explicit authentication "
                                "guarantees. An unauthenticated attacker may submit unauthorized requests."
                            ),
                            supporting_evidence=evidence,
                            preconditions=["No authentication credentials (unauthenticated probe)"],
                            expected_behavior="HTTP 401 Unauthorized or 403 Forbidden.",
                            safety_classification=safety,
                            priority_score=score,
                            priority_band=band,
                            contributing_signals=signals,
                            explanation=explanation,
                            parameters={"unauthenticated_probe": True},
                        )
                    )

            # D. Workflow Sequence Violation
            if is_wf_step:
                if not focus_categories or "WORKFLOW_VIOLATION" in focus_categories:
                    cat = "WORKFLOW_VIOLATION"
                    score, band, signals, explanation = PlanPrioritizer.calculate_priority(
                        endpoint=ep,
                        hypothesis_category=cat,
                        has_lineage_dependency=has_lineage,
                        has_behavioral_anomaly=has_anomaly,
                        has_role_discrepancy=has_role_disc,
                        is_workflow_step=True,
                    )
                    evidence = [f"Identified as step in business workflow for {context.application.name}"]
                    safety = (
                        SafetyClassification.SAFE_READ_ONLY
                        if m_str in ("GET", "HEAD", "OPTIONS")
                        else SafetyClassification.STATE_MODIFYING
                    )

                    scenarios.append(
                        PlannedScenario(
                            scenario_id=f"scn-wf-{uuid.uuid4().hex[:8]}",
                            endpoint_id=ep.id,
                            endpoint_path=norm_path,
                            http_method=m_str,
                            test_category=cat,
                            title=f"Workflow Sequence Integrity Check on {m_str} {norm_path}",
                            hypothesis=(
                                f"Hypothesis: Endpoint {m_str} {norm_path} is part of a multi-step workflow. "
                                "Calling this step directly out-of-order without preceding prerequisite steps may bypass "
                                "validation logic."
                            ),
                            supporting_evidence=evidence,
                            preconditions=["Direct call without antecedent workflow cookies or session tokens"],
                            expected_behavior="HTTP 400 Bad Request or 428 Precondition Required when called out of sequence.",
                            safety_classification=safety,
                            priority_score=score,
                            priority_band=band,
                            contributing_signals=signals,
                            explanation=explanation,
                            parameters={"sequence_bypass_check": True},
                        )
                    )

        # 2. Process optional external Auth Candidates (Feature 10 integration)
        if auth_candidates:
            for cand in auth_candidates:
                # Duck-type candidate fields from Feature 10
                ep_id = getattr(cand, "endpoint_id", None)
                if not ep_id:
                    continue

                # Find endpoint
                matching_ep = next((e for e in context.endpoints if e.id == ep_id), None)
                if not matching_ep:
                    continue

                arch_name = getattr(cand, "archetype", "AUTH_SCENARIO")
                if hasattr(arch_name, "value"):
                    arch_name = arch_name.value

                test_cat = "BROKEN_AUTH"
                if "BOLA" in str(arch_name):
                    test_cat = "BOLA"
                elif "BFLA" in str(arch_name):
                    test_cat = "BFLA"
                elif "TENANT" in str(arch_name):
                    test_cat = "TENANT_ISOLATION"

                if focus_categories and test_cat not in focus_categories:
                    continue

                m_str = (
                    matching_ep.method.value
                    if hasattr(matching_ep.method, "value")
                    else str(matching_ep.method).upper()
                )
                norm_p = matching_ep.normalized_path or matching_ep.path

                score, band, signals, explanation = PlanPrioritizer.calculate_priority(
                    endpoint=matching_ep,
                    hypothesis_category=test_cat,
                    has_lineage_dependency=matching_ep.id in connected_endpoint_ids,
                    has_behavioral_anomaly=matching_ep.id in anomalous_endpoint_ids,
                    has_role_discrepancy=matching_ep.id in role_discrepancy_endpoint_ids,
                    is_workflow_step=matching_ep.id in workflow_endpoint_ids,
                )

                raw_hypo = getattr(cand, "rationale", f"Hypothesis based on {arch_name} analysis.")
                if not raw_hypo.startswith("Hypothesis:"):
                    raw_hypo = f"Hypothesis: {raw_hypo}"

                scenarios.append(
                    PlannedScenario(
                        scenario_id=getattr(cand, "scenario_id", f"scn-f10-{uuid.uuid4().hex[:8]}"),
                        endpoint_id=matching_ep.id,
                        endpoint_path=norm_p,
                        http_method=m_str,
                        test_category=test_cat,
                        title=getattr(cand, "name", f"{arch_name} on {m_str} {norm_p}"),
                        hypothesis=raw_hypo,
                        supporting_evidence=[f"Auth scenario archetype: {arch_name}"],
                        preconditions=["Approved synthetic identity requirements met"],
                        expected_behavior=getattr(cand, "expected_behavior", "Denied access"),
                        safety_classification=getattr(cand, "safety_classification", SafetyClassification.SAFE_READ_ONLY),
                        priority_score=score,
                        priority_band=band,
                        contributing_signals=signals + [f"AUTH_SCENARIO_{arch_name}"],
                        explanation=explanation,
                        parameters=getattr(cand, "parameters", {}),
                    )
                )

        # Deduplicate scenarios by (endpoint_id, test_category)
        unique_scenarios: Dict[str, PlannedScenario] = {}
        for s in scenarios:
            key = f"{s.endpoint_id}:{s.test_category}"
            if key not in unique_scenarios or s.priority_score > unique_scenarios[key].priority_score:
                unique_scenarios[key] = s

        result_list = list(unique_scenarios.values())
        result_list.sort(key=lambda x: x.priority_score, reverse=True)

        return result_list[:max_scenarios]
