import logging
from typing import Any, Dict, List, Optional, Tuple
from checks.base import SecurityCheckContext, SecurityCheckResult
from evidence.collector import EvidenceCollector
from execution.http_runner import ControlledHttpRunner
from verification.pipeline import verify_and_record, VerificationRecord
from verification.proof_engine import (
    SelfChallengingProofEngine,
    VerificationOutcome,
    to_vulnerability_status,
)
from shared.enums.common import VulnerabilitySeverity, VulnerabilityStatus

logger = logging.getLogger("phantom_x.counterfactual.verification_bridge")


class VerificationBridge:
    """
    Bridges counterfactual findings to the canonical SelfChallengingProofEngine.
    Never marks a finding as VERIFIED solely based on the initial differential probe;
    runs 4 independent negative-control challenges to confirm or disprove.
    """

    @classmethod
    async def submit_for_verification(
        cls,
        test_id: str,
        target_url: str,
        endpoint_path: str,
        http_method: str,
        finding_title: str,
        baseline_body: str,
        owner_headers: Dict[str, str],
        attacker_headers: Dict[str, str],
        proof_data: Dict[str, Any],
        evidence_request: str,
        evidence_response: str,
        runner: Optional[ControlledHttpRunner] = None,
        ignore_fields: Optional[List[str]] = None,
    ) -> Optional[VerificationRecord]:
        try:
            effective_runner = runner or ControlledHttpRunner()
            engine = SelfChallengingProofEngine(runner=effective_runner, replays=3)
            collector = EvidenceCollector()

            check_result = SecurityCheckResult(
                check_name="CounterfactualExperimentCheck",
                is_vulnerable=True,
                severity=VulnerabilitySeverity.HIGH,
                confidence=0.85,
                title=finding_title,
                description=f"Counterfactual differential probe detected access boundary violation on {http_method} {endpoint_path}.",
                recommendation="Enforce strict resource ownership and role verification on this endpoint.",
                evidence_request=evidence_request,
                evidence_response=evidence_response,
                proof_data=proof_data,
            )

            check_context = SecurityCheckContext(
                test_id=test_id,
                target_url=target_url,
                endpoint_path=endpoint_path,
                http_method=http_method,
                auth_headers=owner_headers or {},
                secondary_auth_headers=attacker_headers or {},
                parameters={
                    "_baseline_body": baseline_body,
                    "ignore_fields": ignore_fields or [],
                },
            )

            return await verify_and_record(
                result=check_result,
                context=check_context,
                engine=engine,
                collector=collector,
            )
        except Exception as e:
            logger.warning(f"Verification bridge execution encountered an error: {e}")
            return None
