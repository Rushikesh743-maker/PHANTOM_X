"""
Counterfactual Attack Laboratory Package.
Feature 8: Controlled differential experimentation, invariant evaluation,
and canonical verification handoff.
"""

from app.features.counterfactual_lab.service import CounterfactualLabService
from app.features.counterfactual_lab.routes import router as counterfactual_router

__all__ = ["CounterfactualLabService", "counterfactual_router"]
