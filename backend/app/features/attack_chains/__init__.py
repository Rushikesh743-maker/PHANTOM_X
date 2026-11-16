"""
Attack Chain Intelligence Package.
Feature 9: Passive multi-stage exploit graph synthesis, 5-label provenance tracking,
composite verification invariant, and deterministic choke-point analysis.
"""

from app.features.attack_chains.service import AttackChainService
from app.features.attack_chains.routes import router as attack_chains_router

__all__ = ["AttackChainService", "attack_chains_router"]
