import uuid
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_
from sqlalchemy.orm.attributes import flag_modified

from app.models.user import User
from app.models.application import Application
from app.models.vulnerability import Vulnerability, Evidence
from shared.enums.common import VulnerabilitySeverity, VulnerabilityStatus
from app.features.security_operations.audit_logs.event_recorder import AuditEventRecorder

from app.features.risk_scoring.schemas import (
    RiskLevel,
    RemediationPriority,
    VulnerabilityRiskAssessment,
    RiskDistributionSummary,
    AssessRiskRequest,
    PrioritizedVulnerabilitiesQuery,
)
from app.features.risk_scoring.context_aggregator import RiskContextAggregator
from app.features.risk_scoring.engine import DeterministicRiskScoringEngine

logger = logging.getLogger("phantom_x.risk_scoring.service")


class RiskScoringService:
    """
    Centralized, evidence-grounded risk scoring service.
    Coordinates evidence aggregation, deterministic scoring, audit trail recording,
    and prioritized vulnerability retrieval with strict tenant isolation.
    """

    def __init__(self, db: AsyncSession, current_user: User):
        self.db = db
        self.user = current_user
        self.org_id = current_user.organization_id

    async def _verify_application_access(self, application_id: uuid.UUID) -> Application:
        stmt = select(Application).where(
            and_(
                Application.id == application_id,
                Application.organization_id == self.org_id,
            )
        )
        app = (await self.db.execute(stmt)).scalars().first()
        if not app:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Application {application_id} not found or does not belong to your organization.",
            )
        return app

    async def assess_and_persist(
        self, req: AssessRiskRequest
    ) -> List[VulnerabilityRiskAssessment]:
        """
        Executes deterministic multi-dimensional risk evaluation across all discovered vulnerabilities
        for the given application and persists assessments in application metadata without schema migrations.
        """
        app = await self._verify_application_access(req.application_id)

        # 1. Gather context across Features 1–11
        ctx = await RiskContextAggregator.aggregate(
            db=self.db,
            application_id=req.application_id,
            org_id=self.org_id,
            scan_id=req.scan_id,
        )
        if not ctx:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Could not aggregate application security context.",
            )

        # 2. Evaluate risk deterministically
        engine = DeterministicRiskScoringEngine(ctx)
        assessments = engine.assess_all()

        # 3. Persist assessments in Application.app_metadata
        app_meta = dict(app.app_metadata or {})
        existing_assessments = dict(app_meta.get("risk_assessments") or {})

        now_iso = datetime.now(timezone.utc).isoformat()
        for assessment in assessments:
            v_id_str = str(assessment.vulnerability_id)
            existing_assessments[v_id_str] = assessment.model_dump(mode="json")

        app_meta["risk_assessments"] = existing_assessments
        app_meta["risk_scoring_last_assessed_at"] = now_iso
        app_meta["risk_scoring_model_version"] = engine.MODEL_VERSION
        app.app_metadata = app_meta
        flag_modified(app, "app_metadata")

        # 4. Record audit event
        try:
            recorder = AuditEventRecorder(self.db)
            await recorder.record_event(
                organization_id=self.org_id,
                user_id=self.user.id,
                event_type="VULNERABILITY_RISK_ASSESSED",
                resource_type="Application",
                resource_id=app.id,
                action="ASSESS_RISK",
                status="SUCCESS",
                details={
                    "total_assessed": len(assessments),
                    "model_version": engine.MODEL_VERSION,
                    "scan_id": str(req.scan_id) if req.scan_id else None,
                },
            )
        except Exception as e:
            logger.warning("Failed to record audit event for risk assessment: %s", e)

        await self.db.commit()
        return assessments

    async def list_prioritized(
        self, query: PrioritizedVulnerabilitiesQuery
    ) -> Tuple[List[VulnerabilityRiskAssessment], int]:
        """
        Retrieves prioritized vulnerability risk assessments matching filtering,
        sorting, and pagination parameters.
        """
        app = await self._verify_application_access(query.application_id)

        app_meta = dict(app.app_metadata or {})
        stored_dict = app_meta.get("risk_assessments", {})

        # If no prior assessments or empty, auto-assess once
        if not stored_dict:
            assessments = await self.assess_and_persist(
                AssessRiskRequest(
                    application_id=query.application_id,
                    scan_id=query.scan_id,
                    force_refresh=False,
                )
            )
        else:
            assessments = []
            for raw_val in stored_dict.values():
                if isinstance(raw_val, dict):
                    try:
                        assessments.append(VulnerabilityRiskAssessment.model_validate(raw_val))
                    except Exception as e:
                        logger.warning("Error parsing cached vulnerability risk assessment: %s", e)

        # Apply filtering
        filtered: List[VulnerabilityRiskAssessment] = []
        for a in assessments:
            if query.scan_id and a.scan_id != query.scan_id:
                continue
            if query.risk_level and a.risk_level != query.risk_level:
                continue
            if query.severity and a.vulnerability_severity != query.severity:
                continue
            if query.status and a.vulnerability_status != query.status:
                continue
            if query.min_score is not None and a.risk_score < query.min_score:
                continue
            if query.max_score is not None and a.risk_score > query.max_score:
                continue
            if query.choke_point_only and not a.attack_chain_context.is_choke_point:
                continue
            filtered.append(a)

        # Sorting
        sev_rank_map = {
            VulnerabilitySeverity.CRITICAL: 5,
            VulnerabilitySeverity.HIGH: 4,
            VulnerabilitySeverity.MEDIUM: 3,
            VulnerabilitySeverity.LOW: 2,
            VulnerabilitySeverity.INFO: 1,
        }

        reverse_order = query.sort_order.lower() != "asc"

        def sort_key(item: VulnerabilityRiskAssessment):
            if query.sort_by == "severity":
                return (sev_rank_map.get(item.vulnerability_severity, 0), item.risk_score)
            elif query.sort_by == "cvss_score":
                return (item.cvss_score or 0.0, item.risk_score)
            elif query.sort_by == "assessed_at":
                ts = item.assessed_at.timestamp() if item.assessed_at else 0.0
                return (ts, item.risk_score)
            else:  # default risk_score
                # Deterministic tie-breaking: (risk_score, cvss, sev_rank, id)
                cvss = item.cvss_score or 0.0
                s_rank = sev_rank_map.get(item.vulnerability_severity, 0)
                return (item.risk_score, cvss, s_rank, str(item.vulnerability_id))

        filtered.sort(key=sort_key, reverse=reverse_order)

        total_count = len(filtered)
        paged = filtered[query.offset : query.offset + query.limit]
        return paged, total_count

    async def get_assessment(
        self, application_id: uuid.UUID, vulnerability_id: uuid.UUID
    ) -> VulnerabilityRiskAssessment:
        """
        Retrieves a single vulnerability's risk assessment.
        """
        app = await self._verify_application_access(application_id)

        app_meta = dict(app.app_metadata or {})
        stored_dict = app_meta.get("risk_assessments", {})
        raw_val = stored_dict.get(str(vulnerability_id))

        if raw_val and isinstance(raw_val, dict):
            try:
                return VulnerabilityRiskAssessment.model_validate(raw_val)
            except Exception as e:
                logger.warning("Error parsing cached vulnerability assessment: %s", e)

        # If not cached, verify vulnerability exists and generate on demand
        vuln_stmt = select(Vulnerability, Evidence).outerjoin(
            Evidence, Vulnerability.id == Evidence.vulnerability_id
        ).where(
            and_(
                Vulnerability.id == vulnerability_id,
                Vulnerability.application_id == application_id,
                Vulnerability.organization_id == self.org_id,
            )
        )
        row = (await self.db.execute(vuln_stmt)).first()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Vulnerability {vulnerability_id} not found for application {application_id}.",
            )

        vuln, evidence = row
        ctx = await RiskContextAggregator.aggregate(
            db=self.db,
            application_id=application_id,
            org_id=self.org_id,
            scan_id=vuln.scan_id,
        )
        if not ctx:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Security context unavailable.",
            )

        engine = DeterministicRiskScoringEngine(ctx)
        assessment = engine.assess_vulnerability(vuln, evidence)

        # Cache it
        stored_dict[str(vulnerability_id)] = assessment.model_dump(mode="json")
        app_meta["risk_assessments"] = stored_dict
        app.app_metadata = app_meta
        flag_modified(app, "app_metadata")
        await self.db.commit()

        return assessment

    async def get_summary(
        self, application_id: uuid.UUID, scan_id: Optional[uuid.UUID] = None
    ) -> RiskDistributionSummary:
        """
        Computes high-level aggregated risk metrics and distributions across all assessed findings.
        """
        app = await self._verify_application_access(application_id)

        app_meta = dict(app.app_metadata or {})
        stored_dict = app_meta.get("risk_assessments", {})

        if not stored_dict:
            assessments = await self.assess_and_persist(
                AssessRiskRequest(
                    application_id=application_id,
                    scan_id=scan_id,
                    force_refresh=False,
                )
            )
        else:
            assessments = []
            for raw_val in stored_dict.values():
                if isinstance(raw_val, dict):
                    try:
                        assessments.append(VulnerabilityRiskAssessment.model_validate(raw_val))
                    except Exception:
                        pass

        if scan_id:
            assessments = [a for a in assessments if a.scan_id == scan_id]

        by_risk_level: Dict[str, int] = {
            RiskLevel.CRITICAL.value: 0,
            RiskLevel.HIGH.value: 0,
            RiskLevel.MEDIUM.value: 0,
            RiskLevel.LOW.value: 0,
            RiskLevel.INFORMATIONAL.value: 0,
            RiskLevel.UNKNOWN.value: 0,
        }
        by_priority: Dict[str, int] = {
            RemediationPriority.P0_IMMEDIATE.value: 0,
            RemediationPriority.P1_HIGH.value: 0,
            RemediationPriority.P2_MEDIUM.value: 0,
            RemediationPriority.P3_LOW.value: 0,
        }
        by_severity: Dict[str, int] = {
            VulnerabilitySeverity.CRITICAL.value: 0,
            VulnerabilitySeverity.HIGH.value: 0,
            VulnerabilitySeverity.MEDIUM.value: 0,
            VulnerabilitySeverity.LOW.value: 0,
            VulnerabilitySeverity.INFO.value: 0,
        }

        total_score = 0.0
        choke_points = 0
        uncertain_count = 0

        for a in assessments:
            rl = a.risk_level.value if isinstance(a.risk_level, RiskLevel) else str(a.risk_level)
            by_risk_level[rl] = by_risk_level.get(rl, 0) + 1

            rp = a.remediation_priority.value if isinstance(a.remediation_priority, RemediationPriority) else str(a.remediation_priority)
            by_priority[rp] = by_priority.get(rp, 0) + 1

            sv = a.vulnerability_severity.value if hasattr(a.vulnerability_severity, "value") else str(a.vulnerability_severity)
            by_severity[sv] = by_severity.get(sv, 0) + 1

            total_score += a.risk_score
            if a.attack_chain_context.is_choke_point:
                choke_points += 1
            if len(a.missing_information_factors) > 0 or a.risk_level == RiskLevel.UNKNOWN:
                uncertain_count += 1

        avg_score = round(total_score / len(assessments), 1) if assessments else 0.0

        last_assessed = None
        if "risk_scoring_last_assessed_at" in app_meta:
            try:
                last_assessed = datetime.fromisoformat(app_meta["risk_scoring_last_assessed_at"])
            except Exception:
                pass

        return RiskDistributionSummary(
            application_id=application_id,
            total_assessed=len(assessments),
            by_risk_level=by_risk_level,
            by_remediation_priority=by_priority,
            by_severity=by_severity,
            average_risk_score=avg_score,
            critical_choke_points_count=choke_points,
            uncertain_findings_count=uncertain_count,
            model_version=app_meta.get("risk_scoring_model_version", "1.0.0"),
            last_assessed_at=last_assessed,
        )
