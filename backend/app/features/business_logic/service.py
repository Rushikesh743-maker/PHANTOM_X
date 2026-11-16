import uuid
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_

from app.models.user import User
from app.models.application import Application
from app.features.security_operations.audit_logs.event_recorder import AuditEventRecorder

from app.features.business_logic.schemas import (
    BusinessLogicCategory,
    BusinessLogicScenario,
    EvidenceProvenanceType,
    GenerateBusinessLogicScenariosRequest,
    ReviewStatus,
    UpdateScenarioReviewRequest,
    BusinessLogicScenarioSummaryResponse,
)
from app.features.business_logic.context_aggregator import BusinessLogicContextAggregator
from app.features.business_logic.engine import BusinessLogicScenarioEngine

logger = logging.getLogger("phantom_x.business_logic.service")


class BusinessLogicScenarioService:
    """
    Business Logic Scenario Management Service.
    Coordinates evidence aggregation, scenario rule synthesis, audit trail recording,
    and review status tracking with strict tenant isolation.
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

    async def generate_scenarios(
        self, req: GenerateBusinessLogicScenariosRequest
    ) -> List[BusinessLogicScenario]:
        app = await self._verify_application_access(req.application_id)

        # 1. Aggregate Context
        ctx = await BusinessLogicContextAggregator.aggregate(
            db=self.db,
            application_id=req.application_id,
            org_id=self.org_id,
            workflow_id=req.workflow_id,
        )
        if not ctx:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Could not aggregate application context.",
            )

        # 2. Synthesize Scenarios
        engine = BusinessLogicScenarioEngine(ctx)
        new_scenarios = engine.generate(
            categories=req.categories,
            min_confidence=req.min_confidence,
            max_scenarios=req.max_scenarios,
        )

        # 3. Merge with existing scenarios in app_metadata to preserve past review status
        app_meta = dict(app.app_metadata or {})
        existing_raw = app_meta.get("business_logic_scenarios", [])
        existing_map = {s.get("scenario_id"): s for s in existing_raw if isinstance(s, dict)}

        merged_list = []
        for scenario in new_scenarios:
            s_dict = scenario.model_dump(mode="json")
            if scenario.scenario_id in existing_map:
                # Preserve prior review status & notes if present
                prior = existing_map[scenario.scenario_id]
                s_dict["review_status"] = prior.get("review_status", s_dict["review_status"])
                s_dict["review_notes"] = prior.get("review_notes", s_dict["review_notes"])
                s_dict["reviewed_by"] = prior.get("reviewed_by", s_dict["reviewed_by"])
            merged_list.append(s_dict)

        app_meta["business_logic_scenarios"] = merged_list
        app_meta["business_logic_last_generated_at"] = datetime.now(timezone.utc).isoformat()
        app.app_metadata = app_meta

        # 4. Audit Log
        try:
            recorder = AuditEventRecorder(self.db)
            await recorder.record_event(
                organization_id=self.org_id,
                user_id=self.user.id,
                event_type="BUSINESS_LOGIC_SCENARIOS_GENERATED",
                resource_type="Application",
                resource_id=app.id,
                action="GENERATE_SCENARIOS",
                status="SUCCESS",
                details={
                    "total_generated": len(new_scenarios),
                    "categories_requested": [c.value for c in req.categories] if req.categories else "ALL",
                },
            )
        except Exception as e:
            logger.warning("Failed to record audit event for business logic generation: %s", e)

        await self.db.commit()
        return [BusinessLogicScenario.model_validate(s) for s in merged_list]

    async def list_scenarios(
        self,
        application_id: uuid.UUID,
        workflow_id: Optional[uuid.UUID] = None,
        category: Optional[BusinessLogicCategory] = None,
        provenance: Optional[EvidenceProvenanceType] = None,
        review_status: Optional[ReviewStatus] = None,
        min_confidence: Optional[float] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[BusinessLogicScenario]:
        app = await self._verify_application_access(application_id)
        raw_list = (app.app_metadata or {}).get("business_logic_scenarios", [])

        results: List[BusinessLogicScenario] = []
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            sc = BusinessLogicScenario.model_validate(item)

            if workflow_id and sc.workflow_id != workflow_id:
                continue
            if category and sc.category != category:
                continue
            if provenance and sc.provenance != provenance:
                continue
            if review_status and sc.review_status != review_status:
                continue
            if min_confidence is not None and sc.confidence_score < min_confidence:
                continue

            results.append(sc)

        return results[offset : offset + limit]

    async def get_scenario(
        self,
        scenario_id: str,
        application_id: Optional[uuid.UUID] = None,
    ) -> BusinessLogicScenario:
        # Search applications in tenant
        query = select(Application).where(Application.organization_id == self.org_id)
        if application_id:
            query = query.where(Application.id == application_id)

        apps = (await self.db.execute(query)).scalars().all()
        for app in apps:
            raw_list = (app.app_metadata or {}).get("business_logic_scenarios", [])
            for item in raw_list:
                if isinstance(item, dict) and item.get("scenario_id") == scenario_id:
                    return BusinessLogicScenario.model_validate(item)

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Business logic scenario '{scenario_id}' not found.",
        )

    async def update_review(
        self,
        scenario_id: str,
        req: UpdateScenarioReviewRequest,
        application_id: Optional[uuid.UUID] = None,
    ) -> BusinessLogicScenario:
        query = select(Application).where(Application.organization_id == self.org_id)
        if application_id:
            query = query.where(Application.id == application_id)

        apps = (await self.db.execute(query)).scalars().all()
        target_app = None
        target_item = None

        for app in apps:
            app_meta = dict(app.app_metadata or {})
            raw_list = app_meta.get("business_logic_scenarios", [])
            for item in raw_list:
                if isinstance(item, dict) and item.get("scenario_id") == scenario_id:
                    item["review_status"] = req.review_status.value
                    item["review_notes"] = req.review_notes
                    item["reviewed_by"] = str(self.user.id)
                    target_item = item
                    target_app = app
                    break
            if target_app:
                app.app_metadata = app_meta
                break

        if not target_app or not target_item:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Business logic scenario '{scenario_id}' not found.",
            )

        # Audit event
        try:
            recorder = AuditEventRecorder(self.db)
            await recorder.record_event(
                organization_id=self.org_id,
                user_id=self.user.id,
                event_type="BUSINESS_LOGIC_SCENARIO_REVIEWED",
                resource_type="BusinessLogicScenario",
                resource_id=target_app.id,
                action="UPDATE_REVIEW_STATUS",
                status="SUCCESS",
                details={
                    "scenario_id": scenario_id,
                    "review_status": req.review_status.value,
                    "review_notes": req.review_notes,
                },
            )
        except Exception as e:
            logger.warning("Failed to record audit event for scenario review: %s", e)

        await self.db.commit()
        return BusinessLogicScenario.model_validate(target_item)

    async def get_summary(
        self, application_id: uuid.UUID
    ) -> BusinessLogicScenarioSummaryResponse:
        app = await self._verify_application_access(application_id)
        raw_list = (app.app_metadata or {}).get("business_logic_scenarios", [])

        by_cat: Dict[str, int] = {}
        by_prov: Dict[str, int] = {}
        by_status: Dict[str, int] = {}
        conf_sum = 0.0
        requires_review_count = 0

        valid_count = 0
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            cat = str(item.get("category", "UNKNOWN"))
            prov = str(item.get("provenance", "UNKNOWN"))
            st = str(item.get("review_status", "PENDING_REVIEW"))
            c = float(item.get("confidence_score", 0.0))

            by_cat[cat] = by_cat.get(cat, 0) + 1
            by_prov[prov] = by_prov.get(prov, 0) + 1
            by_status[st] = by_status.get(st, 0) + 1
            conf_sum += c
            valid_count += 1

            if item.get("requires_human_review") or prov in ("HYPOTHETICAL", "UNKNOWN"):
                requires_review_count += 1

        avg_conf = (conf_sum / valid_count) if valid_count > 0 else 0.0

        return BusinessLogicScenarioSummaryResponse(
            application_id=application_id,
            total_scenarios=valid_count,
            by_category=by_cat,
            by_provenance=by_prov,
            by_review_status=by_status,
            average_confidence=round(avg_conf, 2),
            requires_review_count=requires_review_count,
        )
