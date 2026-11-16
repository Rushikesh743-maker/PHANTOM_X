import logging
from typing import Any, Dict, Optional, Tuple
from app.models.application import Application, ApplicationEnvironment
from app.models.security_test import AttackPlan
from app.models.scope_safety import BlockedExecutionLog
from app.services.scope_safety_service import ScopeSafetyService
from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger("phantom_x.counterfactual.rollback_guard")

ALLOWED_TEST_ENV_TYPES = {"staging", "test", "isolated_test", "sandbox", "lab"}


class RollbackVerificationError(Exception):
    """Raised when a stateful experiment fails rollback verification gates."""
    pass


class RollbackGuard:
    """
    Enforces the Stateful Execution & Rollback Safety Gate.
    All counterfactual experiments default to read-only.
    Stateful operations require verified rollback mechanisms and are rejected if unavailable.
    """

    @classmethod
    async def verify_stateful_execution(
        cls,
        db: AsyncSession,
        app: Application,
        env: Optional[ApplicationEnvironment],
        plan: AttackPlan,
        http_method: str,
        test_parameters: Dict[str, Any],
        client_confirmed_rollback: bool = False,
    ) -> Tuple[bool, Optional[str]]:
        """
        Validates whether a stateful experiment is permitted.
        Returns (is_permitted, rejection_reason).
        """
        method_upper = http_method.upper().strip()
        if method_upper in ("GET", "HEAD", "OPTIONS"):
            return True, None

        # 1. Environment Verification
        env_type = (env.env_type if env else "production").lower().strip()
        if env_type not in ALLOWED_TEST_ENV_TYPES:
            reason = (
                f"Stateful execution ({method_upper}) blocked: Environment '{env_type}' is not an authorized "
                f"isolated testing environment. Allowed environments: {sorted(list(ALLOWED_TEST_ENV_TYPES))}."
            )
            await cls._record_blocked(db, app, http_method, reason)
            return False, reason

        # 2. Plan Approval Check
        if plan.status not in ("APPROVED", "EXECUTING"):
            reason = (
                f"Stateful execution ({method_upper}) blocked: Parent attack plan {plan.id} has status '{plan.status}'. "
                "Explicit human approval ('APPROVED' or 'EXECUTING') is required before state-modifying experiments."
            )
            await cls._record_blocked(db, app, http_method, reason)
            return False, reason

        # 3. Explicit Experiment Approval
        has_experiment_approval = client_confirmed_rollback or test_parameters.get("stateful_approved") is True
        if not has_experiment_approval:
            reason = (
                f"Stateful execution ({method_upper}) blocked: Explicit human approval and rollback confirmation "
                "for this state-modifying experiment was not provided."
            )
            await cls._record_blocked(db, app, http_method, reason)
            return False, reason

        # 4. Verified Rollback Mechanism Verification
        # Check registered rollback hook in environment configuration
        env_meta = getattr(env, "app_metadata", {}) if env and isinstance(getattr(env, "app_metadata", None), dict) else {}
        rollback_hook = env_meta.get("verified_rollback_hook") or test_parameters.get("verified_rollback_mechanism")

        if not rollback_hook or not isinstance(rollback_hook, dict):
            reason = (
                f"Stateful execution ({method_upper}) blocked: No verified automated reset/rollback mechanism is registered "
                f"for environment '{env.name if env else 'unknown'}'. State-changing tests are rejected without verified rollback."
            )
            await cls._record_blocked(db, app, http_method, reason)
            return False, reason

        # Verify hook parameters
        hook_type = rollback_hook.get("type")
        if hook_type not in ("DATABASE_TRANSACTION_ROLLBACK", "FIXTURE_RESET_ENDPOINT", "ISOLATED_CONTAINER_TEARDOWN"):
            reason = (
                f"Stateful execution ({method_upper}) blocked: Unrecognized rollback mechanism type '{hook_type}'. "
                "Must be a registered, tested rollback mechanism."
            )
            await cls._record_blocked(db, app, http_method, reason)
            return False, reason

        return True, None

    @classmethod
    async def _record_blocked(cls, db: AsyncSession, app: Application, method: str, reason: str):
        try:
            blocked_log = BlockedExecutionLog(
                organization_id=app.organization_id,
                application_id=app.id,
                target_url=app.target_url,
                http_method=method,
                violation_category="STATEFUL_WITHOUT_ROLLBACK",
                blocked_reason=reason,
                source_agent="COUNTERFACTUAL_LAB_ROLLBACK_GUARD",
            )
            db.add(blocked_log)
            await db.flush()
        except Exception as e:
            logger.debug(f"Failed to record blocked execution log: {e}")
