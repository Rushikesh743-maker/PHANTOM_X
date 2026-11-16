import json
from typing import Any, Dict, List, Optional, Tuple
from checks.authorization.access_probe import AccessDecision, bodies_equal
from execution.http_runner import ControlledHttpResponse

DEFAULT_IGNORE_FIELDS = [
    "id",
    "_id",
    "timestamp",
    "created_at",
    "updated_at",
    "last_login",
    "etag",
    "csrf_token",
    "_csrf",
    "nonce",
]


class InvariantEvaluator:
    """
    Evaluates response semantics across baseline, control, and attack responses.
    Distinguishes ACCESS_GRANTED, DENIED, PUBLIC, BODY_DIFFERS, BLOCKED, and INCONCLUSIVE.
    Never relies solely on HTTP status codes.
    """

    @classmethod
    def evaluate(
        cls,
        baseline_resp: Optional[ControlledHttpResponse],
        control_resp: Optional[ControlledHttpResponse],
        attack_resp: Optional[ControlledHttpResponse],
        ignore_fields: Optional[List[str]] = None,
        is_blocked: bool = False,
        blocked_reason: Optional[str] = None,
    ) -> Tuple[AccessDecision, bool, Dict[str, Any]]:
        """
        Returns (access_decision, invariant_violated, differential_summary).
        """
        fields_to_ignore = list(DEFAULT_IGNORE_FIELDS)
        if ignore_fields:
            fields_to_ignore.extend(ignore_fields)

        summary: Dict[str, Any] = {
            "baseline_status": baseline_resp.status_code if baseline_resp else None,
            "control_status": control_resp.status_code if control_resp else None,
            "attack_status": attack_resp.status_code if attack_resp else None,
            "blocked": is_blocked,
            "blocked_reason": blocked_reason,
            "ignored_fields": fields_to_ignore,
        }

        # 1. Blocked check
        if is_blocked:
            summary["decision_rationale"] = f"Experiment was blocked by safety policy: {blocked_reason}"
            return AccessDecision.BLOCKED, False, summary

        # 2. Baseline validity
        if not baseline_resp or baseline_resp.status_code >= 400:
            summary["decision_rationale"] = (
                f"Baseline request as resource owner failed with HTTP {baseline_resp.status_code if baseline_resp else 'None'}. "
                "Preconditions not met; experiment is inconclusive."
            )
            return AccessDecision.INCONCLUSIVE, False, summary

        # 3. Control (Unauthenticated) check
        is_control_public = False
        if control_resp and 200 <= control_resp.status_code < 300:
            if bodies_equal(baseline_resp.body, control_resp.body, fields_to_ignore):
                is_control_public = True

        if is_control_public:
            summary["decision_rationale"] = (
                "Unauthenticated control request returned HTTP 2xx matching baseline body. "
                "Endpoint behaves publicly for this resource."
            )
            return AccessDecision.PUBLIC, False, summary

        # 4. Attack response evaluation
        if not attack_resp:
            summary["decision_rationale"] = "Attack request did not produce a response."
            return AccessDecision.INCONCLUSIVE, False, summary

        # Check denial
        if attack_resp.status_code in (401, 403, 404):
            summary["decision_rationale"] = (
                f"Attack request was properly rejected with HTTP {attack_resp.status_code}. "
                "Security invariant held: unauthorized access was denied."
            )
            return AccessDecision.DENIED, False, summary

        # Check 2xx success
        if 200 <= attack_resp.status_code < 300:
            body_matches = bodies_equal(baseline_resp.body, attack_resp.body, fields_to_ignore)
            summary["body_matches_baseline"] = body_matches

            if body_matches:
                summary["decision_rationale"] = (
                    f"INVARIANT VIOLATED: Attack request returned HTTP {attack_resp.status_code} "
                    "with body matching private baseline. Unauthorized access was granted."
                )
                return AccessDecision.ACCESS_GRANTED, True, summary
            else:
                summary["decision_rationale"] = (
                    f"Attack request returned HTTP {attack_resp.status_code} but response body differed "
                    "from owner baseline. Requires forensic inspection."
                )
                return AccessDecision.BODY_DIFFERS, False, summary

        # Any other status
        summary["decision_rationale"] = (
            f"Attack request returned unexpected status HTTP {attack_resp.status_code}. Inconclusive."
        )
        return AccessDecision.INCONCLUSIVE, False, summary
