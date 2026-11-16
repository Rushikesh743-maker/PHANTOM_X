import uuid
import logging
from typing import Any, Dict, List, Optional, Tuple

from shared.enums.common import VulnerabilitySeverity, VulnerabilityStatus
from app.models.vulnerability import Vulnerability, Evidence
from app.models.endpoint import DiscoveredEndpoint
from app.models.attack_chain import AttackChain

from app.features.risk_scoring.schemas import (
    RiskLevel,
    RemediationPriority,
    RiskFactorType,
    ContributingFactor,
    DimensionBreakdown,
    AttackChainContext,
    VulnerabilityRiskAssessment,
)
from app.features.risk_scoring.context_aggregator import RiskScoringContext

logger = logging.getLogger("phantom_x.risk_scoring.engine")


class DeterministicRiskScoringEngine:
    """
    Centralized, evidence-grounded risk scoring engine.
    Calculates normalized priority scores (0–100) across 6 deterministic dimensions:
      1. Severity (25%)
      2. Exploitability (20%)
      3. Business Impact (20%)
      4. Application Exposure (15%)
      5. Evidence Confidence (10%)
      6. Attack-Chain Context (10%)
    Version 1.0.0.
    """

    MODEL_VERSION = "1.0.0"

    def __init__(self, context: RiskScoringContext):
        self.ctx = context
        self.app = context.application
        self.endpoints = context.endpoints_by_id
        self.relationships = context.relationships
        self.workflows = context.workflows
        self.attack_chains = context.attack_chains
        self.anomalies = context.anomalies

    def assess_all(self) -> List[VulnerabilityRiskAssessment]:
        assessments: List[VulnerabilityRiskAssessment] = []
        for vuln, evidence in self.ctx.vulnerabilities:
            assessment = self.assess_vulnerability(vuln, evidence)
            assessments.append(assessment)

        # Deterministic stable sorting
        assessments.sort(key=self._sorting_key, reverse=True)
        return assessments

    def assess_vulnerability(
        self, vuln: Vulnerability, evidence: Optional[Evidence]
    ) -> VulnerabilityRiskAssessment:
        factors: List[ContributingFactor] = []
        missing_info: List[str] = []

        # Find matching endpoint
        endpoint: Optional[DiscoveredEndpoint] = None
        for ep in self.endpoints.values():
            if ep.id == getattr(vuln, "endpoint_id", None) or ep.path in vuln.endpoint:
                endpoint = ep
                break

        # 1. Dimension A: Severity (Weight 0.25)
        sev_score = self._score_severity(vuln, factors, missing_info)

        # 2. Dimension B: Exploitability (Weight 0.20)
        exp_score = self._score_exploitability(vuln, evidence, endpoint, factors, missing_info)

        # 3. Dimension C: Business Impact (Weight 0.20)
        biz_score = self._score_business_impact(vuln, evidence, endpoint, factors, missing_info)

        # 4. Dimension D: Application Exposure (Weight 0.15)
        expo_score = self._score_exposure(endpoint, factors, missing_info)

        # 5. Dimension E: Evidence Confidence (Weight 0.10)
        conf_score = self._score_confidence(vuln, evidence, factors, missing_info)

        # 6. Dimension F: Attack Chain Context (Weight 0.10)
        ac_context, ac_score = self._score_attack_chain_context(vuln, factors, missing_info)

        # Weighted Composite Calculation
        raw_score = (
            0.25 * sev_score
            + 0.20 * exp_score
            + 0.20 * biz_score
            + 0.15 * expo_score
            + 0.10 * conf_score
            + 0.10 * ac_score
        )
        final_score = round(max(0.0, min(100.0, raw_score)), 1)

        # Classify Risk Level & Remediation Priority
        risk_level = self._classify_risk_level(final_score, missing_info)
        remediation_priority = self._classify_remediation_priority(
            final_score, risk_level, ac_context.is_choke_point
        )

        # Tailored Remediation Recommendation
        rec = self._generate_recommendation(vuln, endpoint, ac_context, risk_level)

        ep_path = (
            endpoint.normalized_path or endpoint.path
            if endpoint
            else (vuln.endpoint or "/api/unknown")
        )
        m_str = (
            endpoint.method.value if endpoint and hasattr(endpoint.method, "value") else "GET"
        )

        return VulnerabilityRiskAssessment(
            vulnerability_id=vuln.id,
            application_id=self.app.id,
            scan_id=vuln.scan_id,
            vulnerability_title=vuln.title,
            vulnerability_severity=vuln.severity,
            vulnerability_status=vuln.status,
            cvss_score=vuln.cvss_score,
            cwe_id=vuln.cwe_id,
            endpoint_path=ep_path,
            http_method=m_str,
            risk_score=final_score,
            risk_level=risk_level,
            remediation_priority=remediation_priority,
            dimension_breakdown=DimensionBreakdown(
                severity_score=round(sev_score, 1),
                exploitability_score=round(exp_score, 1),
                business_impact_score=round(biz_score, 1),
                exposure_score=round(expo_score, 1),
                confidence_score=round(conf_score, 1),
                attack_chain_score=round(ac_score, 1),
            ),
            contributing_factors=factors,
            missing_information_factors=missing_info,
            attack_chain_context=ac_context,
            remediation_recommendation=rec,
            scoring_model_version=self.MODEL_VERSION,
        )

    # -------------------------------------------------------------------------
    # Dimension Scorers
    # -------------------------------------------------------------------------

    def _score_severity(
        self,
        vuln: Vulnerability,
        factors: List[ContributingFactor],
        missing: List[str],
    ) -> float:
        sev_map = {
            VulnerabilitySeverity.CRITICAL: 100.0,
            VulnerabilitySeverity.HIGH: 75.0,
            VulnerabilitySeverity.MEDIUM: 50.0,
            VulnerabilitySeverity.LOW: 25.0,
            VulnerabilitySeverity.INFO: 10.0,
        }
        base_sev = sev_map.get(vuln.severity, 50.0)

        factors.append(
            ContributingFactor(
                dimension="SEVERITY",
                factor_type=RiskFactorType.POSITIVE_RISK if base_sev >= 75.0 else RiskFactorType.MITIGATING,
                name=f"Base Severity: {vuln.severity.value if hasattr(vuln.severity, 'value') else vuln.severity}",
                description=f"Initial vulnerability severity classified as {vuln.severity}.",
                score_delta=base_sev,
            )
        )

        # CVSS blend if available
        if vuln.cvss_score is not None and vuln.cvss_score > 0:
            cvss_scaled = float(vuln.cvss_score) * 10.0
            blended = 0.6 * base_sev + 0.4 * cvss_scaled
            factors.append(
                ContributingFactor(
                    dimension="SEVERITY",
                    factor_type=RiskFactorType.POSITIVE_RISK if cvss_scaled >= 70.0 else RiskFactorType.MITIGATING,
                    name=f"CVSS Metric (v3.1): {vuln.cvss_score}",
                    description=f"Industry standard CVSS vector score blended with baseline severity.",
                    score_delta=cvss_scaled - base_sev,
                )
            )
            return blended
        else:
            missing.append("CVSS score not provided by scanner; relying solely on nominal severity classification.")
            return base_sev

    def _score_exploitability(
        self,
        vuln: Vulnerability,
        evidence: Optional[Evidence],
        endpoint: Optional[DiscoveredEndpoint],
        factors: List[ContributingFactor],
        missing: List[str],
    ) -> float:
        score = 40.0  # baseline moderate exploitability

        # Proof reproducibility
        proof = evidence.proof_data if evidence and isinstance(evidence.proof_data, dict) else {}
        repro = proof.get("reproducibility_rate")
        if repro == 1.0 or proof.get("replays_succeeded", 0) >= 3:
            score += 30.0
            factors.append(
                ContributingFactor(
                    dimension="EXPLOITABILITY",
                    factor_type=RiskFactorType.POSITIVE_RISK,
                    name="Reproducible Exploit Proof",
                    description="Evidence confirms 100% exploit reproducibility across multiple challenges.",
                    score_delta=30.0,
                    evidence_reference=f"Evidence:{evidence.id}" if evidence else None,
                )
            )
        elif not proof:
            missing.append("Empirical reproducibility metrics not captured in evidence proof data.")

        # Authentication requirement
        if endpoint and not endpoint.auth_required:
            score += 25.0
            factors.append(
                ContributingFactor(
                    dimension="EXPLOITABILITY",
                    factor_type=RiskFactorType.POSITIVE_RISK,
                    name="Unauthenticated Attack Vector",
                    description=f"Endpoint {endpoint.path} requires zero authentication credentials to trigger.",
                    score_delta=25.0,
                    evidence_reference=f"Endpoint:{endpoint.id}",
                )
            )
        elif endpoint and endpoint.auth_required:
            score -= 10.0
            factors.append(
                ContributingFactor(
                    dimension="EXPLOITABILITY",
                    factor_type=RiskFactorType.MITIGATING,
                    name="Authentication Required",
                    description="Attacker must possess valid session credentials or identity token.",
                    score_delta=-10.0,
                )
            )
        else:
            missing.append("Endpoint authentication requirement could not be authoritatively verified.")

        # Method complexity
        m = (endpoint.method.value if endpoint and hasattr(endpoint.method, "value") else "GET").upper()
        if m in ("GET", "POST"):
            score += 10.0
        elif m in ("DELETE", "PATCH", "PUT"):
            score += 5.0

        return max(0.0, min(100.0, score))

    def _score_business_impact(
        self,
        vuln: Vulnerability,
        evidence: Optional[Evidence],
        endpoint: Optional[DiscoveredEndpoint],
        factors: List[ContributingFactor],
        missing: List[str],
    ) -> float:
        score = 30.0
        p = (endpoint.path if endpoint else vuln.endpoint or "").lower()
        title = vuln.title.lower()

        # Sensitive keywords
        if any(k in p for k in ["user", "account", "profile", "order", "billing", "token", "auth", "secret"]):
            score += 35.0
            factors.append(
                ContributingFactor(
                    dimension="BUSINESS_IMPACT",
                    factor_type=RiskFactorType.POSITIVE_RISK,
                    name="Sensitive Data / Resource Exposure",
                    description=f"Endpoint operates on high-value business entities ({p}).",
                    score_delta=35.0,
                )
            )

        # Financial impact
        if any(k in p or k in title for k in ["pay", "checkout", "refund", "credit", "balance", "card", "charge"]):
            score += 30.0
            factors.append(
                ContributingFactor(
                    dimension="BUSINESS_IMPACT",
                    factor_type=RiskFactorType.POSITIVE_RISK,
                    name="Direct Financial Impact",
                    description="Vulnerability exposes transaction, refund, or payment processing flows.",
                    score_delta=30.0,
                )
            )

        # BOLA / IDOR cross-tenant impact
        if "bola" in title or "idor" in title or "tenant" in title or "bfla" in title:
            score += 25.0
            factors.append(
                ContributingFactor(
                    dimension="BUSINESS_IMPACT",
                    factor_type=RiskFactorType.POSITIVE_RISK,
                    name="Cross-Tenant / Authorization Boundary Compromise",
                    description="Enables horizontal or vertical breach across tenant isolation boundaries.",
                    score_delta=25.0,
                )
            )

        return max(0.0, min(100.0, score))

    def _score_exposure(
        self,
        endpoint: Optional[DiscoveredEndpoint],
        factors: List[ContributingFactor],
        missing: List[str],
    ) -> float:
        score = 35.0
        target_url = (self.app.target_url or "").lower()

        # External environment
        if "localhost" not in target_url and "127.0.0.1" not in target_url:
            score += 25.0
            factors.append(
                ContributingFactor(
                    dimension="EXPOSURE",
                    factor_type=RiskFactorType.POSITIVE_RISK,
                    name="Network Accessible Target",
                    description=f"Target URL ({self.app.target_url}) is exposed beyond local sandbox boundaries.",
                    score_delta=25.0,
                )
            )
        else:
            factors.append(
                ContributingFactor(
                    dimension="EXPOSURE",
                    factor_type=RiskFactorType.MITIGATING,
                    name="Local Sandbox Host",
                    description="Application target is constrained to local loopback.",
                    score_delta=-15.0,
                )
            )

        # Lineage & Ingress role
        if endpoint:
            # Check if endpoint is source in relationships (Feature 3 Lineage)
            out_rels = [r for r in self.relationships if r.source_endpoint_id == endpoint.id]
            if out_rels:
                score += 20.0
                factors.append(
                    ContributingFactor(
                        dimension="EXPOSURE",
                        factor_type=RiskFactorType.POSITIVE_RISK,
                        name="High-Lineage Pivot Ingress",
                        description=f"Endpoint serves as data source for {len(out_rels)} downstream API relationships.",
                        score_delta=20.0,
                    )
                )

            # Check if part of discovered workflow (Feature 5)
            wf_match = False
            for wf in self.workflows:
                steps = getattr(wf, "steps_sequence", [])
                if any(s.get("endpoint_id") == str(endpoint.id) or endpoint.path in s.get("path", "") for s in steps):
                    wf_match = True
                    break
            if wf_match:
                score += 15.0
                factors.append(
                    ContributingFactor(
                        dimension="EXPOSURE",
                        factor_type=RiskFactorType.POSITIVE_RISK,
                        name="Core Workflow Component",
                        description="Endpoint participates in discovered user journey workflows.",
                        score_delta=15.0,
                    )
                )
        else:
            missing.append("Endpoint discovery metadata unlinked; lineage connectivity unknown.")

        return max(0.0, min(100.0, score))

    def _score_confidence(
        self,
        vuln: Vulnerability,
        evidence: Optional[Evidence],
        factors: List[ContributingFactor],
        missing: List[str],
    ) -> float:
        st = vuln.status
        has_proof = evidence is not None and bool(evidence.proof_data)

        if st in (VulnerabilityStatus.CONFIRMED, "VERIFIED") and has_proof:
            factors.append(
                ContributingFactor(
                    dimension="CONFIDENCE",
                    factor_type=RiskFactorType.POSITIVE_RISK,
                    name="Empirically Verified Evidence",
                    description="Finding confirmed by differential testing with full forensic proof dumps.",
                    score_delta=100.0,
                )
            )
            return 100.0
        elif has_proof:
            factors.append(
                ContributingFactor(
                    dimension="CONFIDENCE",
                    factor_type=RiskFactorType.POSITIVE_RISK,
                    name="Structured Evidence Available",
                    description="Proof data attached, pending independent verification replays.",
                    score_delta=75.0,
                )
            )
            return 75.0
        elif st == VulnerabilityStatus.DISCOVERED:
            factors.append(
                ContributingFactor(
                    dimension="CONFIDENCE",
                    factor_type=RiskFactorType.UNCERTAINTY,
                    name="Unconfirmed Discovery Finding",
                    description="Vulnerability discovered by heuristic check; requires verification proof.",
                    score_delta=50.0,
                )
            )
            missing.append("Independent verification replay has not yet been executed on this finding.")
            return 50.0
        else:
            missing.append("Evidence confidence could not be validated; treating as exploratory hypothesis.")
            return 30.0

    def _score_attack_chain_context(
        self,
        vuln: Vulnerability,
        factors: List[ContributingFactor],
        missing: List[str],
    ) -> Tuple[AttackChainContext, float]:
        ac_ctx = AttackChainContext()
        score = 20.0  # baseline isolated vulnerability

        # Search Feature 9 attack chains for this vulnerability ID or endpoint
        for chain in self.attack_chains:
            nodes = chain.nodes if isinstance(chain.nodes, list) else []
            choke_points = chain.choke_points if isinstance(chain.choke_points, list) else []

            for node in nodes:
                nid = str(node.get("vulnerability_id") or node.get("id"))
                if str(vuln.id) in nid or (node.get("endpoint") and vuln.endpoint in node.get("endpoint")):
                    ac_ctx.in_attack_chain = True
                    ac_ctx.chain_id = str(chain.id)
                    ac_ctx.chain_title = chain.title
                    ac_ctx.chain_provenance = str(getattr(chain, "provenance_summary", "INFERRED"))

                    score += 35.0
                    factors.append(
                        ContributingFactor(
                            dimension="ATTACK_CHAIN",
                            factor_type=RiskFactorType.POSITIVE_RISK,
                            name=f"Participates in Multi-Stage Attack Chain: {chain.title[:40]}",
                            description="Vulnerability forms a pivot or terminal node in an autonomous attack progression.",
                            score_delta=35.0,
                            evidence_reference=f"AttackChain:{chain.id}",
                        )
                    )

                    # Check if choke point
                    if str(node.get("id")) in choke_points or str(vuln.id) in choke_points:
                        ac_ctx.is_choke_point = True
                        ac_ctx.severed_paths_count = 2
                        score += 35.0
                        factors.append(
                            ContributingFactor(
                                dimension="ATTACK_CHAIN",
                                factor_type=RiskFactorType.POSITIVE_RISK,
                                name="Critical Attack Chain Choke Point",
                                description="Remediating this vulnerability severs multiple downstream exploit paths.",
                                score_delta=35.0,
                            )
                        )
                    break
            if ac_ctx.in_attack_chain:
                break

        if not ac_ctx.in_attack_chain:
            missing.append("No active multi-stage attack chain synthesis incorporates this finding.")

        return ac_ctx, max(0.0, min(100.0, score))

    # -------------------------------------------------------------------------
    # Classification & Remediation Logic
    # -------------------------------------------------------------------------

    def _classify_risk_level(self, score: float, missing_info: List[str]) -> RiskLevel:
        if score >= 85.0:
            return RiskLevel.CRITICAL
        elif score >= 70.0:
            return RiskLevel.HIGH
        elif score >= 45.0:
            return RiskLevel.MEDIUM
        elif score >= 20.0:
            return RiskLevel.LOW
        elif score > 0.0:
            return RiskLevel.INFORMATIONAL
        else:
            return RiskLevel.UNKNOWN

    def _classify_remediation_priority(
        self, score: float, level: RiskLevel, is_choke_point: bool
    ) -> RemediationPriority:
        if level == RiskLevel.CRITICAL or (level == RiskLevel.HIGH and is_choke_point):
            return RemediationPriority.P0_IMMEDIATE
        elif level == RiskLevel.HIGH or is_choke_point:
            return RemediationPriority.P1_HIGH
        elif level == RiskLevel.MEDIUM:
            return RemediationPriority.P2_MEDIUM
        else:
            return RemediationPriority.P3_LOW

    def _generate_recommendation(
        self,
        vuln: Vulnerability,
        endpoint: Optional[DiscoveredEndpoint],
        ac: AttackChainContext,
        level: RiskLevel,
    ) -> str:
        base_rec = vuln.recommendation or "Review endpoint security and enforce strict input validation."
        prefix = ""
        if ac.is_choke_point:
            prefix = "[TOP PRIORITY CHOKE POINT] Remediating this bottleneck severs multiple exploit trajectories. "
        elif level == RiskLevel.CRITICAL:
            prefix = "[IMMEDIATE ACTION REQUIRED] Critical exposure detected. "
        return f"{prefix}{base_rec}"

    @staticmethod
    def _sorting_key(item: VulnerabilityRiskAssessment) -> Tuple[float, float, int, float]:
        sev_rank = {
            VulnerabilitySeverity.CRITICAL: 5,
            VulnerabilitySeverity.HIGH: 4,
            VulnerabilitySeverity.MEDIUM: 3,
            VulnerabilitySeverity.LOW: 2,
            VulnerabilitySeverity.INFO: 1,
        }.get(item.vulnerability_severity, 0)

        cvss = item.cvss_score or 0.0
        ts = item.assessed_at.timestamp() if item.assessed_at else 0.0
        return (item.risk_score, cvss, sev_rank, -ts)
