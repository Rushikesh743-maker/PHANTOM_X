import logging
from typing import Any, Dict, List, Optional, Tuple
from execution.http_runner import ControlledHttpRunner, ControlledHttpResponse
from safety.policy import SecuritySafetyPolicy, SafetyViolationError
from shared.enums.common import SafetyClassification
from evidence.redact import redact_headers, redact_body, build_response_dump

from app.features.counterfactual_lab.schemas import (
    ExperimentStage,
    ExperimentStageResult,
)
from app.features.counterfactual_lab.invariant_evaluator import InvariantEvaluator
from app.features.counterfactual_lab.verification_bridge import VerificationBridge
from checks.authorization.access_probe import AccessDecision

logger = logging.getLogger("phantom_x.counterfactual.experiment_runner")


class ControlledExperimentRunner:
    """
    Executes controlled differential experiments via ControlledHttpRunner.
    Respects Central Safety Policy, performs differential probing, redacts sensitive evidence,
    and submits confirmed discrepancies to the proof engine.
    """

    def __init__(
        self,
        runner: Optional[ControlledHttpRunner] = None,
        safety_policy: Optional[SecuritySafetyPolicy] = None,
    ):
        self.safety = safety_policy or SecuritySafetyPolicy()
        self.runner = runner or ControlledHttpRunner(safety_policy=self.safety)

    async def execute_experiment(
        self,
        test_id: str,
        full_url: str,
        endpoint_path: str,
        http_method: str,
        owner_headers: Optional[Dict[str, str]],
        attacker_headers: Optional[Dict[str, str]],
        safety_classification: SafetyClassification,
        ignore_fields: Optional[List[str]] = None,
        test_category: str = "BOLA",
        dry_run: bool = False,
    ) -> Tuple[AccessDecision, bool, Dict[str, Any], List[ExperimentStageResult], str, str, Optional[Any]]:
        """
        Executes baseline, control, and attack requests.
        Returns:
          (access_decision, invariant_violated, summary, stages, safe_req_dump, safe_resp_dump, verification_record)
        """
        stages: List[ExperimentStageResult] = []
        baseline_resp: Optional[ControlledHttpResponse] = None
        control_resp: Optional[ControlledHttpResponse] = None
        attack_resp: Optional[ControlledHttpResponse] = None

        if dry_run:
            # Simulated run for dry-run validation
            simulated_summary = {
                "dry_run": True,
                "target_url": full_url,
                "method": http_method,
                "category": test_category,
            }
            return (
                AccessDecision.DENIED,
                False,
                simulated_summary,
                [],
                f"{http_method} {full_url} [DRY RUN]",
                "HTTP 200 [DRY RUN]",
                None,
            )

        # 1. Stage 1: Baseline Request (Resource Owner)
        try:
            if owner_headers is not None:
                baseline_resp = await self.runner.execute_request(
                    method=http_method,
                    url=full_url,
                    headers=owner_headers,
                    safety_classification=safety_classification,
                )
                stages.append(
                    ExperimentStageResult(
                        stage=ExperimentStage.BASELINE,
                        status_code=baseline_resp.status_code,
                        elapsed_ms=baseline_resp.elapsed_ms,
                        body_snippet=baseline_resp.body[:200] if baseline_resp.body else None,
                    )
                )
            else:
                stages.append(
                    ExperimentStageResult(
                        stage=ExperimentStage.BASELINE,
                        skipped=True,
                        skip_reason="Scenario does not require owner baseline headers.",
                    )
                )
        except SafetyViolationError as e:
            decision, violated, summary = InvariantEvaluator.evaluate(
                None, None, None, is_blocked=True, blocked_reason=str(e)
            )
            return decision, violated, summary, stages, f"{http_method} {full_url}", f"BLOCKED: {e}", None
        except Exception as e:
            stages.append(
                ExperimentStageResult(
                    stage=ExperimentStage.BASELINE,
                    skipped=True,
                    skip_reason=f"Baseline request error: {e}",
                )
            )

        # 2. Stage 2: Control Request (No Authentication)
        try:
            control_resp = await self.runner.execute_request(
                method=http_method,
                url=full_url,
                headers={},
                safety_classification=safety_classification,
            )
            stages.append(
                ExperimentStageResult(
                    stage=ExperimentStage.CONTROL,
                    status_code=control_resp.status_code,
                    elapsed_ms=control_resp.elapsed_ms,
                    body_snippet=control_resp.body[:200] if control_resp.body else None,
                )
            )
        except SafetyViolationError as e:
            decision, violated, summary = InvariantEvaluator.evaluate(
                None, None, None, is_blocked=True, blocked_reason=str(e)
            )
            return decision, violated, summary, stages, f"{http_method} {full_url}", f"BLOCKED: {e}", None
        except Exception as e:
            stages.append(
                ExperimentStageResult(
                    stage=ExperimentStage.CONTROL,
                    skipped=True,
                    skip_reason=f"Control request error: {e}",
                )
            )

        # 3. Stage 3: Attack Request (Unauthorized Synthetic Identity / Tampered Token)
        try:
            attack_headers_effective = attacker_headers if attacker_headers is not None else {}
            attack_resp = await self.runner.execute_request(
                method=http_method,
                url=full_url,
                headers=attack_headers_effective,
                safety_classification=safety_classification,
            )
            stages.append(
                ExperimentStageResult(
                    stage=ExperimentStage.ATTACK,
                    status_code=attack_resp.status_code,
                    elapsed_ms=attack_resp.elapsed_ms,
                    body_snippet=attack_resp.body[:200] if attack_resp.body else None,
                )
            )
        except SafetyViolationError as e:
            decision, violated, summary = InvariantEvaluator.evaluate(
                None, None, None, is_blocked=True, blocked_reason=str(e)
            )
            return decision, violated, summary, stages, f"{http_method} {full_url}", f"BLOCKED: {e}", None
        except Exception as e:
            stages.append(
                ExperimentStageResult(
                    stage=ExperimentStage.ATTACK,
                    skipped=True,
                    skip_reason=f"Attack request error: {e}",
                )
            )

        # 4. Evaluate Invariant Semantics
        decision, invariant_violated, summary = InvariantEvaluator.evaluate(
            baseline_resp=baseline_resp,
            control_resp=control_resp,
            attack_resp=attack_resp,
            ignore_fields=ignore_fields,
        )

        # 5. Build Sanitized Evidence Strings
        last_resp = attack_resp or control_resp or baseline_resp
        sent_headers = (
            attacker_headers
            if attacker_headers is not None
            else (owner_headers if owner_headers is not None else {})
        )

        safe_req_dump = f"{http_method} {full_url}\nHeaders: {redact_headers(sent_headers)}\nBody: None"
        if last_resp:
            safe_resp_dump = build_response_dump(
                status_code=last_resp.status_code,
                headers=last_resp.headers,
                body=last_resp.body,
            )
        else:
            safe_resp_dump = "No response received."

        # 6. Verification Handoff (if invariant violated)
        verification_record = None
        if invariant_violated and baseline_resp:
            verification_record = await VerificationBridge.submit_for_verification(
                test_id=test_id,
                target_url=full_url.split(endpoint_path)[0] if endpoint_path in full_url else full_url,
                endpoint_path=endpoint_path,
                http_method=http_method,
                finding_title=f"Differential Access Violation on {http_method} {endpoint_path}",
                baseline_body=baseline_resp.body,
                owner_headers=owner_headers or {},
                attacker_headers=attacker_headers or {},
                proof_data=summary,
                evidence_request=safe_req_dump,
                evidence_response=safe_resp_dump,
                runner=self.runner,
                ignore_fields=ignore_fields,
            )

        return (
            decision,
            invariant_violated,
            summary,
            stages,
            safe_req_dump,
            safe_resp_dump,
            verification_record,
        )
