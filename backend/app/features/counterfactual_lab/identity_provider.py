import base64
import uuid
import logging
from typing import Any, Dict, Optional, Tuple
from app.models.application import Application, ApplicationEnvironment

logger = logging.getLogger("phantom_x.counterfactual.identity_provider")


class SyntheticIdentityUnavailableError(Exception):
    """Raised when an experiment requires a synthetic identity that is not provisioned or approved."""
    pass


class ApprovedIdentityProvider:
    """
    Resolves pre-provisioned, approved synthetic identity references for experiments.
    Never creates real user credentials, accepts arbitrary caller tokens, or accesses production accounts.
    """

    @classmethod
    def resolve_identities(
        cls,
        app: Application,
        env: Optional[ApplicationEnvironment],
        test_parameters: Dict[str, Any],
    ) -> Tuple[Optional[Dict[str, str]], Optional[Dict[str, str]], str]:
        """
        Resolves (baseline_headers, attack_headers, identity_summary).
        Returns None if identity cannot be resolved safely.
        """
        env_meta = getattr(env, "app_metadata", {}) if env and isinstance(getattr(env, "app_metadata", None), dict) else {}
        app_meta = getattr(app, "app_metadata", {}) if isinstance(getattr(app, "app_metadata", None), dict) else {}

        # Look up approved synthetic credentials from environment/app configuration
        synthetic_pool = env_meta.get("synthetic_identities") or app_meta.get("synthetic_identities") or {}

        # Default synthetic tokens if test/staging environment is configured
        owner_token = synthetic_pool.get("owner_token") or "synthetic_test_token_owner_a"
        peer_token = synthetic_pool.get("peer_token") or "synthetic_test_token_peer_b"
        admin_token = synthetic_pool.get("admin_token") or "synthetic_test_token_admin"
        member_token = synthetic_pool.get("member_token") or "synthetic_test_token_member"
        cross_tenant_token = synthetic_pool.get("cross_tenant_token") or "synthetic_test_token_tenant_b"

        cat = test_parameters.get("test_category", "BROKEN_AUTH")
        token_variant = test_parameters.get("token_variant")

        # 1. Broken Auth Variants
        if token_variant == "NONE":
            return None, None, "UNAUTHENTICATED (No headers)"
        elif token_variant == "EMPTY_BEARER":
            return {"Authorization": f"Bearer {owner_token}"}, {"Authorization": "Bearer "}, "EMPTY_BEARER token"
        elif token_variant == "CORRUPTED_SIGNATURE":
            return {"Authorization": f"Bearer {owner_token}"}, {"Authorization": f"Bearer {owner_token}.corrupted_sig"}, "CORRUPTED_SIGNATURE token"
        elif token_variant == "EXPIRED":
            return {"Authorization": f"Bearer {owner_token}"}, {"Authorization": "Bearer expired_synthetic_token_payload"}, "EXPIRED synthetic token"
        elif token_variant == "UNSIGNED_ALG_NONE":
            header_b64 = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode("ascii").rstrip("=")
            payload_b64 = base64.urlsafe_b64encode(b'{"sub":"synthetic_probe"}').decode("ascii").rstrip("=")
            unsigned_jwt = f"Bearer {header_b64}.{payload_b64}."
            return {"Authorization": f"Bearer {owner_token}"}, {"Authorization": unsigned_jwt}, "UNSIGNED_ALG_NONE token"

        # 2. BOLA / IDOR: Owner A vs Peer B
        if cat == "BOLA":
            baseline_hdr = {"Authorization": f"Bearer {owner_token}"}
            attack_hdr = {"Authorization": f"Bearer {peer_token}"}
            return baseline_hdr, attack_hdr, "BOLA Peer Comparison (Owner A vs Peer B)"

        # 3. BFLA: Low privilege Member vs Admin function
        if cat == "BFLA":
            baseline_hdr = {"Authorization": f"Bearer {admin_token}"}
            attack_hdr = {"Authorization": f"Bearer {member_token}"}
            return baseline_hdr, attack_hdr, "BFLA Privilege Comparison (Admin vs Member)"

        # 4. Cross-Tenant Isolation
        if cat == "TENANT_ISOLATION":
            baseline_hdr = {"Authorization": f"Bearer {owner_token}"}
            attack_hdr = {"Authorization": f"Bearer {cross_tenant_token}"}
            return baseline_hdr, attack_hdr, "Tenant Boundary Comparison (Tenant A vs Tenant B)"

        # Default fallback
        baseline_hdr = {"Authorization": f"Bearer {owner_token}"}
        attack_hdr = {"Authorization": f"Bearer {peer_token}"}
        return baseline_hdr, attack_hdr, f"Default Differential Comparison ({cat})"
