import uuid
import logging
from urllib.parse import urlparse
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_, desc

from app.models.user import User
from app.models.application import Application, ApplicationEnvironment
from app.models.endpoint import DiscoveredEndpoint
from app.models.security_test import AttackPlan, SecurityTest
from app.models.vulnerability import Vulnerability, Evidence
from shared.enums.common import (
    SecurityTestStatus,
    SafetyClassification,
    VulnerabilitySeverity,
    VulnerabilityStatus,
)
from app.services.scope_safety_service import ScopeSafetyService
from app.features.security_operations.audit_logs.event_recorder import AuditEventRecorder
from safety.policy import SecuritySafetyPolicy

from app.features.counterfactual_lab.schemas import (
    ExperimentRunRequest,
    CounterfactualExperimentResponse,
    ExperimentStageResult,
)
from app.features.counterfactual_lab.identity_provider import ApprovedIdentityProvider
from app.features.counterfactual_lab.rollback_guard import RollbackGuard
from app.features.counterfactual_lab.experiment_runner import ControlledExperimentRunner
from checks.authorization.access_probe import AccessDecision

logger = logging.getLogger("phantom_x.counterfactual.service")


class CounterfactualLabService:
    """
    Counterfactual Attack Laboratory Service.
    Executes controlled differential security experiments, evaluates invariant assertions,
    sanitizes evidence, and bridges findings to the proof engine without unrestricted execution.
    """

    def __init__(self, db: AsyncSession, current_user: User):
        self.db = db
        self.user = current_user
        self.org_id = current_user.organization_id

    async def run_experiment(
        self,
        test_id: uuid.UUID,
        req: ExperimentRunRequest,
        runner_override: Optional[Any] = None,
    ) -> CounterfactualExperimentResponse:
        # 1. Fetch SecurityTest and related records
        test_stmt = (
            select(SecurityTest, AttackPlan, Application)
            .join(AttackPlan, SecurityTest.plan_id == AttackPlan.id)
            .join(Application, AttackPlan.application_id == Application.id)
            .where(
                and_(
                    SecurityTest.id == test_id,
                    Application.organization_id == self.org_id,
                )
            )
        )
        row = (await self.db.execute(test_stmt)).first()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Security test {test_id} not found or does not belong to your organization.",
            )

        sec_test, plan, app = row

        # 2. Require Plan Approval
        if plan.status not in ("APPROVED", "EXECUTING"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Parent attack plan {plan.id} has status '{plan.status}'. Experiments cannot execute until plan is APPROVED.",
            )

        # 3. Resolve Endpoint & Environment
        ep_stmt = select(DiscoveredEndpoint).where(
            and_(
                DiscoveredEndpoint.id == sec_test.endpoint_id,
                DiscoveredEndpoint.application_id == app.id,
            )
        )
        endpoint = (await self.db.execute(ep_stmt)).scalars().first()
        if not endpoint:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Endpoint {sec_test.endpoint_id} not found for application {app.name}.",
            )

        env = None
        if endpoint.environment_id:
            env_stmt = select(ApplicationEnvironment).where(
                and_(
                    ApplicationEnvironment.id == endpoint.environment_id,
                    ApplicationEnvironment.application_id == app.id,
                )
            )
            env = (await self.db.execute(env_stmt)).scalars().first()

        target_base = (env.base_url if env and env.base_url else app.target_url).rstrip("/")
        endpoint_path = endpoint.normalized_path or endpoint.path
        full_url = f"{target_base}/{endpoint_path.lstrip('/')}"
        m_str = (
            endpoint.method.value
            if hasattr(endpoint.method, "value")
            else str(endpoint.method).upper()
        )

        test_params = sec_test.test_parameters if isinstance(sec_test.test_parameters, dict) else {}

        # 4. Enforce Stateful Execution & Rollback Guard
        stateful_permitted, rejection_reason = await RollbackGuard.verify_stateful_execution(
            db=self.db,
            app=app,
            env=env,
            plan=plan,
            http_method=m_str,
            test_parameters=test_params,
            client_confirmed_rollback=req.stateful_rollback_confirmed,
        )
        if not stateful_permitted:
            sec_test.status = SecurityTestStatus.BLOCKED
            sec_test.result_summary = f"BLOCKED: {rejection_reason}"
            await self.db.commit()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=rejection_reason or "Stateful execution rejected by Rollback Guard.",
            )

        # 5. Scope Safety Pre-Flight Check
        scope_res = await ScopeSafetyService.validate_test_execution(
            db=self.db,
            target_url=full_url,
            http_method=m_str,
            application_id=app.id,
            dry_run=True,
        )
        if not scope_res.is_allowed:
            sec_test.status = SecurityTestStatus.BLOCKED
            sec_test.result_summary = f"BLOCKED: {scope_res.reason}"
            await self.db.commit()

            return CounterfactualExperimentResponse(
                test_id=sec_test.id,
                plan_id=plan.id,
                application_id=app.id,
                endpoint_id=endpoint.id,
                endpoint_path=endpoint_path,
                http_method=m_str,
                test_category=sec_test.test_category,
                access_decision=AccessDecision.BLOCKED.value,
                invariant_violated=False,
                differential_summary={"blocked_reason": scope_res.reason},
                stages=[],
                executed_at=datetime.now(timezone.utc),
                is_verified=False,
                detail=scope_res.reason or "Blocked by Scope Safety Policy.",
            )

        # 6. Resolve Approved Synthetic Identities
        owner_hdrs, attacker_hdrs, id_summary = ApprovedIdentityProvider.resolve_identities(
            app=app,
            env=env,
            test_parameters=test_params,
        )

        if req.override_headers:
            if attacker_hdrs is not None:
                attacker_hdrs.update(req.override_headers)
            else:
                attacker_hdrs = req.override_headers

        # 7. Execute Controlled Differential Experiment
        parsed_target = urlparse(full_url)
        allowed_hosts = ["localhost", "127.0.0.1", "api.example-target.local"]
        if parsed_target.hostname and parsed_target.hostname not in allowed_hosts:
            allowed_hosts.append(parsed_target.hostname)

        safety_policy = SecuritySafetyPolicy(allowed_hosts=allowed_hosts)
        exp_runner = ControlledExperimentRunner(runner=runner_override, safety_policy=safety_policy)
        (
            decision,
            invariant_violated,
            summary,
            stages,
            safe_req_dump,
            safe_resp_dump,
            verification_record,
        ) = await exp_runner.execute_experiment(
            test_id=str(sec_test.id),
            full_url=full_url,
            endpoint_path=endpoint_path,
            http_method=m_str,
            owner_headers=owner_hdrs,
            attacker_headers=attacker_hdrs,
            safety_classification=sec_test.safety_classification,
            ignore_fields=test_params.get("ignore_fields"),
            test_category=sec_test.test_category,
            dry_run=req.dry_run,
        )

        # 8. Update SecurityTest & Database Records
        sec_test.status = (
            SecurityTestStatus.FAILED if invariant_violated else SecurityTestStatus.PASSED
        )
        sec_test.result_summary = f"Decision: {decision.value} (Violated: {invariant_violated})"

        updated_params = dict(test_params)
        updated_params["differential_result"] = {
            "access_decision": decision.value,
            "invariant_violated": invariant_violated,
            "executed_at": datetime.now(timezone.utc).isoformat(),
            "identity_summary": id_summary,
            "summary": summary,
        }
        sec_test.test_parameters = updated_params

        # 9. Persist Sanitized Forensic Evidence
        evidence = Evidence(
            id=uuid.uuid4(),
            test_id=sec_test.id,
            request_dump=safe_req_dump,
            response_dump=safe_resp_dump,
            proof_data=summary,
        )
        self.db.add(evidence)
        await self.db.flush()

        # 10. Record Vulnerability if Invariant Violated
        vuln_id = None
        is_verified = False
        verif_outcome = None

        if invariant_violated:
            if verification_record and verification_record.outcome == "CONFIRMED":
                vuln_status = VulnerabilityStatus.VERIFIED
                is_verified = True
                verif_outcome = "CONFIRMED"
            else:
                vuln_status = VulnerabilityStatus.VERIFYING
                is_verified = False
                verif_outcome = (
                    verification_record.outcome if verification_record else "NEEDS_INDEPENDENT_VERIFICATION"
                )

            # Check existing vulnerability for deduplication
            existing_vuln_stmt = select(Vulnerability).where(
                and_(
                    Vulnerability.application_id == app.id,
                    Vulnerability.test_id == sec_test.id,
                )
            )
            vuln = (await self.db.execute(existing_vuln_stmt)).scalars().first()
            if not vuln:
                vuln = Vulnerability(
                    id=uuid.uuid4(),
                    organization_id=self.org_id,
                    application_id=app.id,
                    scan_id=plan.scan_id,
                    test_id=sec_test.id,
                    title=f"Access Invariant Violation on {m_str} {endpoint_path}",
                    severity=VulnerabilitySeverity.HIGH,
                    status=vuln_status,
                    endpoint=endpoint_path,
                    confidence=0.9 if is_verified else 0.75,
                    recommendation="Enforce fine-grained authorization checks and validate tenant boundaries.",
                    cwe_id="CWE-639" if sec_test.test_category == "BOLA" else "CWE-285",
                )
                self.db.add(vuln)
                await self.db.flush()

            evidence.vulnerability_id = vuln.id
            vuln_id = vuln.id

        await self.db.commit()

        # 11. Record Audit Log
        try:
            await AuditEventRecorder.record_application_event(
                db=self.db,
                org_id=self.org_id,
                app_id=app.id,
                event_type="COUNTERFACTUAL_EXPERIMENT_EXECUTED",
                action=f"Executed counterfactual experiment on {m_str} {endpoint_path} ({decision.value})",
                user_id=self.user.id,
                actor_email=self.user.email,
                details={
                    "test_id": str(sec_test.id),
                    "access_decision": decision.value,
                    "invariant_violated": invariant_violated,
                    "is_verified": is_verified,
                },
            )
        except Exception:
            pass

        return CounterfactualExperimentResponse(
            test_id=sec_test.id,
            plan_id=plan.id,
            application_id=app.id,
            endpoint_id=endpoint.id,
            endpoint_path=endpoint_path,
            http_method=m_str,
            test_category=sec_test.test_category,
            access_decision=decision.value,
            invariant_violated=invariant_violated,
            differential_summary=summary,
            stages=stages,
            evidence_id=evidence.id,
            vulnerability_id=vuln_id,
            verification_outcome=verif_outcome,
            executed_at=datetime.now(timezone.utc),
            is_verified=is_verified,
            detail=summary.get("decision_rationale", ""),
        )

    async def get_experiment(self, test_id: uuid.UUID) -> CounterfactualExperimentResponse:
        test_stmt = (
            select(SecurityTest, AttackPlan, Application)
            .join(AttackPlan, SecurityTest.plan_id == AttackPlan.id)
            .join(Application, AttackPlan.application_id == Application.id)
            .where(
                and_(
                    SecurityTest.id == test_id,
                    Application.organization_id == self.org_id,
                )
            )
        )
        row = (await self.db.execute(test_stmt)).first()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Security test {test_id} not found.",
            )

        sec_test, plan, app = row
        test_params = sec_test.test_parameters if isinstance(sec_test.test_parameters, dict) else {}
        diff_res = test_params.get("differential_result", {})

        ep_stmt = select(DiscoveredEndpoint).where(DiscoveredEndpoint.id == sec_test.endpoint_id)
        endpoint = (await self.db.execute(ep_stmt)).scalars().first()

        # Find evidence if exists
        ev_stmt = select(Evidence).where(Evidence.test_id == sec_test.id).limit(1)
        evidence = (await self.db.execute(ev_stmt)).scalars().first()

        m_str = (
            endpoint.method.value
            if endpoint and hasattr(endpoint.method, "value")
            else (str(endpoint.method).upper() if endpoint else "GET")
        )
        ep_path = (endpoint.normalized_path or endpoint.path) if endpoint else ""

        return CounterfactualExperimentResponse(
            test_id=sec_test.id,
            plan_id=plan.id,
            application_id=app.id,
            endpoint_id=sec_test.endpoint_id,
            endpoint_path=ep_path,
            http_method=m_str,
            test_category=sec_test.test_category,
            access_decision=diff_res.get("access_decision", AccessDecision.INCONCLUSIVE.value),
            invariant_violated=diff_res.get("invariant_violated", False),
            differential_summary=diff_res.get("summary", {}),
            stages=[],
            evidence_id=evidence.id if evidence else None,
            vulnerability_id=evidence.vulnerability_id if evidence else None,
            verification_outcome=diff_res.get("verification_outcome"),
            executed_at=sec_test.updated_at or sec_test.created_at,
            is_verified=diff_res.get("is_verified", False),
            detail=diff_res.get("summary", {}).get("decision_rationale", sec_test.result_summary or ""),
        )

    async def list_experiments(
        self,
        application_id: Optional[uuid.UUID] = None,
        plan_id: Optional[uuid.UUID] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[CounterfactualExperimentResponse]:
        query = (
            select(SecurityTest)
            .join(AttackPlan, SecurityTest.plan_id == AttackPlan.id)
            .join(Application, AttackPlan.application_id == Application.id)
            .where(Application.organization_id == self.org_id)
        )
        if application_id:
            query = query.where(AttackPlan.application_id == application_id)
        if plan_id:
            query = query.where(SecurityTest.plan_id == plan_id)

        query = query.order_by(desc(SecurityTest.updated_at)).limit(limit).offset(offset)
        tests = (await self.db.execute(query)).scalars().all()

        results = []
        for t in tests:
            try:
                res = await self.get_experiment(t.id)
                results.append(res)
            except Exception:
                pass
        return results
