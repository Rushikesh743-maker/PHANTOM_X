import uuid
import logging
from typing import Any, Dict, List, Optional, Set
from shared.enums.common import SafetyClassification

from app.features.business_logic.schemas import (
    BusinessLogicCategory,
    BusinessLogicScenario,
    BusinessRuleDefinition,
    EvidenceProvenanceType,
    ReviewStatus,
    ScenarioStep,
)
from app.features.business_logic.context_aggregator import BusinessLogicContext

logger = logging.getLogger("phantom_x.business_logic.engine")


class BusinessLogicScenarioEngine:
    """
    Evidence-grounded Business Logic Scenario Generator.
    Analyzes application workflows, endpoint specifications, state machines, and parameter schemas
    to synthesize actionable positive baseline and negative test scenarios.
    Purely deterministic and passive; generates zero network traffic.
    """

    def __init__(self, context: BusinessLogicContext):
        self.ctx = context
        self.app = context.application
        self.endpoints = context.endpoints
        self.workflows = context.workflows
        self.relationships = context.relationships
        self.role_mappings = context.role_mappings

    def generate(
        self,
        categories: Optional[List[BusinessLogicCategory]] = None,
        min_confidence: float = 0.3,
        max_scenarios: int = 50,
    ) -> List[BusinessLogicScenario]:
        scenarios: List[BusinessLogicScenario] = []
        selected_cats = set(categories) if categories else set(BusinessLogicCategory)

        # 1. Booking & Reservation Scenarios
        if BusinessLogicCategory.BOOKING_RESERVATION in selected_cats:
            scenarios.extend(self._generate_booking_scenarios())

        # 2. Cancellation & Refund Scenarios
        if BusinessLogicCategory.CANCELLATION_REFUND in selected_cats:
            scenarios.extend(self._generate_refund_scenarios())

        # 3. Payment & Transaction Scenarios
        if BusinessLogicCategory.PAYMENT_TRANSACTION in selected_cats:
            scenarios.extend(self._generate_payment_scenarios())

        # 4. Order Lifecycle Scenarios
        if BusinessLogicCategory.ORDER_LIFECYCLE in selected_cats:
            scenarios.extend(self._generate_order_lifecycle_scenarios())

        # 5. Duplicate Operation & Replay Scenarios
        if BusinessLogicCategory.DUPLICATE_REPLAY in selected_cats:
            scenarios.extend(self._generate_duplicate_replay_scenarios())

        # 6. Invalid State Transitions
        if BusinessLogicCategory.INVALID_STATE_TRANSITION in selected_cats:
            scenarios.extend(self._generate_state_transition_scenarios())

        # 7. Quantity, Price & Limit Manipulation
        if BusinessLogicCategory.QUANTITY_PRICE_LIMIT in selected_cats:
            scenarios.extend(self._generate_quantity_price_scenarios())

        # 8. Workflow Sequence Violations
        if BusinessLogicCategory.WORKFLOW_SEQUENCE in selected_cats:
            scenarios.extend(self._generate_workflow_sequence_scenarios())

        # 9. Time-Dependent Rule Violations
        if BusinessLogicCategory.TIME_DEPENDENT_RULE in selected_cats:
            scenarios.extend(self._generate_temporal_scenarios())

        # 10. Ownership & Entitlement Violations
        if BusinessLogicCategory.OWNERSHIP_ENTITLEMENT in selected_cats:
            scenarios.extend(self._generate_entitlement_scenarios())

        # Filter by min_confidence and cap at max_scenarios
        filtered = [s for s in scenarios if s.confidence_score >= min_confidence]
        filtered.sort(key=lambda s: s.confidence_score, reverse=True)
        return filtered[:max_scenarios]

    # -------------------------------------------------------------------------
    # Helper matchers
    # -------------------------------------------------------------------------
    def _find_endpoints_by_keywords(self, keywords: List[str], methods: Optional[List[str]] = None) -> List[Any]:
        results = []
        for ep in self.endpoints:
            p = (ep.normalized_path or ep.path or "").lower()
            m = (ep.method.value if hasattr(ep.method, "value") else str(ep.method)).upper()
            if methods and m not in methods:
                continue
            if any(k.lower() in p for k in keywords):
                results.append(ep)
        return results

    # -------------------------------------------------------------------------
    # Category Generators
    # -------------------------------------------------------------------------

    def _generate_booking_scenarios(self) -> List[BusinessLogicScenario]:
        scenarios = []
        booking_eps = self._find_endpoints_by_keywords(
            ["book", "reserve", "slot", "schedule", "appointment", "room", "ticket"],
            methods=["POST", "PUT", "PATCH", "DELETE"],
        )

        for ep in booking_eps:
            path = ep.normalized_path or ep.path
            m = ep.method.value if hasattr(ep.method, "value") else str(ep.method)

            # Scenario A: Double-booking concurrent collision
            rule_a = BusinessRuleDefinition(
                rule_id="RULE-BOOK-01",
                rule_name="Slot Exclusivity Invariant",
                rule_statement="A single reservation slot or resource key cannot be concurrently double-booked by distinct actors.",
                invariant_type="EXCLUSIVE_ALLOCATION_INVARIANT",
                context_source="ENDPOINT_SCHEMA_MATCH",
            )
            scenarios.append(
                BusinessLogicScenario(
                    scenario_id=f"BLS-BOOK-COLLISION-{uuid.uuid4().hex[:8]}",
                    application_id=self.app.id,
                    name=f"Concurrent Slot Collision on {m} {path}",
                    description=f"Attempt concurrent duplicate reservation requests against {path} with identical resource identifiers.",
                    category=BusinessLogicCategory.BOOKING_RESERVATION,
                    business_rule=rule_a,
                    target_endpoint_id=ep.id,
                    target_endpoint_path=path,
                    target_http_method=m,
                    positive_baseline_step=ScenarioStep(
                        step_index=1,
                        action="BASELINE_VALID_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"slot_id": "SLOT-1001", "quantity": 1},
                        expected_behavior="HTTP 200/201 Reservation Confirmed",
                    ),
                    negative_test_step=ScenarioStep(
                        step_index=2,
                        action="VIOLATING_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"slot_id": "SLOT-1001", "actor": "concurrent_second_user"},
                        expected_behavior="HTTP 409 Conflict / 400 Already Allocated",
                    ),
                    rationale=f"Endpoint {path} performs reservation allocations; must reject conflicting multi-party allocations.",
                    supporting_evidence=[{"source": "DiscoveredEndpoint", "endpoint_id": str(ep.id), "path": path}],
                    confidence_score=0.82,
                    provenance=EvidenceProvenanceType.INFERRED,
                    requires_human_review=False,
                    safety_classification=SafetyClassification.STATE_MODIFYING,
                )
            )

            # Scenario B: Modifying or cancelling past/completed reservation
            if "cancel" in path.lower() or m in ["DELETE", "PATCH"]:
                rule_b = BusinessRuleDefinition(
                    rule_id="RULE-BOOK-02",
                    rule_name="Completed Booking Immutability",
                    rule_statement="A booking that has already entered a completed, past, or checked-in state cannot be cancelled or retroactively modified.",
                    invariant_type="TERMINAL_STATE_IMMUTABILITY",
                    context_source="RESERVATION_LIFECYCLE_INFERENCE",
                )
                scenarios.append(
                    BusinessLogicScenario(
                        scenario_id=f"BLS-BOOK-PAST-CANCEL-{uuid.uuid4().hex[:8]}",
                        application_id=self.app.id,
                        name=f"Retroactive Cancellation of Completed Booking on {m} {path}",
                        description="Attempt to trigger cancellation or refund against a booking marked as COMPLETED or EXPIRED.",
                        category=BusinessLogicCategory.BOOKING_RESERVATION,
                        business_rule=rule_b,
                        target_endpoint_id=ep.id,
                        target_endpoint_path=path,
                        target_http_method=m,
                        positive_baseline_step=ScenarioStep(
                            step_index=1,
                            action="BASELINE_VALID_REQUEST",
                            endpoint_path=path,
                            http_method=m,
                            endpoint_id=ep.id,
                            payload_modifications={"status": "ACTIVE"},
                            expected_behavior="HTTP 200 Cancellation Accepted",
                        ),
                        negative_test_step=ScenarioStep(
                            step_index=2,
                            action="VIOLATING_REQUEST",
                            endpoint_path=path,
                            http_method=m,
                            endpoint_id=ep.id,
                            payload_modifications={"booking_state": "COMPLETED_PAST"},
                            expected_behavior="HTTP 400/422 Cannot cancel completed booking",
                        ),
                        rationale="Cancellation lifecycle must verify the booking timestamp and status prior to accepting void mutations.",
                        supporting_evidence=[{"source": "DiscoveredEndpoint", "path": path}],
                        confidence_score=0.78,
                        provenance=EvidenceProvenanceType.INFERRED,
                        requires_human_review=False,
                        safety_classification=SafetyClassification.STATE_MODIFYING,
                    )
                )

        return scenarios

    def _generate_refund_scenarios(self) -> List[BusinessLogicScenario]:
        scenarios = []
        refund_eps = self._find_endpoints_by_keywords(["refund", "cancel", "return", "void", "reimburse"], methods=["POST", "PUT"])

        for ep in refund_eps:
            path = ep.normalized_path or ep.path
            m = ep.method.value if hasattr(ep.method, "value") else str(ep.method)

            # Scenario: Excess refund amount
            rule = BusinessRuleDefinition(
                rule_id="RULE-REFUND-01",
                rule_name="Non-Exceeding Refund Upper Bound",
                rule_statement="A cumulative refund transaction cannot exceed the initial authorized settlement total.",
                invariant_type="NUMERIC_UPPER_BOUND_INVARIANT",
                context_source="TRANSACTION_SETTLEMENT_LOGIC",
            )
            scenarios.append(
                BusinessLogicScenario(
                    scenario_id=f"BLS-REFUND-EXCESS-{uuid.uuid4().hex[:8]}",
                    application_id=self.app.id,
                    name=f"Excessive Refund Amount on {m} {path}",
                    description=f"Attempt to issue a refund with an amount exceeding the original purchase price on {path}.",
                    category=BusinessLogicCategory.CANCELLATION_REFUND,
                    business_rule=rule,
                    target_endpoint_id=ep.id,
                    target_endpoint_path=path,
                    target_http_method=m,
                    positive_baseline_step=ScenarioStep(
                        step_index=1,
                        action="BASELINE_VALID_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"amount": 50.0, "currency": "USD"},
                        expected_behavior="HTTP 200 Refund Processed",
                    ),
                    negative_test_step=ScenarioStep(
                        step_index=2,
                        action="VIOLATING_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"amount": 99999.0, "currency": "USD"},
                        expected_behavior="HTTP 400 Bad Request / Exceeds Original Charge",
                    ),
                    rationale="Financial settlement endpoints must constrain refund amounts to settled ledger records.",
                    supporting_evidence=[{"source": "DiscoveredEndpoint", "endpoint_id": str(ep.id), "path": path}],
                    confidence_score=0.88,
                    provenance=EvidenceProvenanceType.INFERRED,
                    requires_human_review=False,
                    safety_classification=SafetyClassification.STATE_MODIFYING,
                )
            )

        return scenarios

    def _generate_payment_scenarios(self) -> List[BusinessLogicScenario]:
        scenarios = []
        payment_eps = self._find_endpoints_by_keywords(["pay", "checkout", "charge", "order/confirm", "purchase"], methods=["POST"])

        for ep in payment_eps:
            path = ep.normalized_path or ep.path
            m = ep.method.value if hasattr(ep.method, "value") else str(ep.method)

            # Scenario: Negative payment amount
            rule = BusinessRuleDefinition(
                rule_id="RULE-PAY-01",
                rule_name="Positive Ledger Flow Invariant",
                rule_statement="Payment transaction amounts must be strictly positive non-zero quantities.",
                invariant_type="STRICT_POSITIVE_NUMERIC",
                context_source="PAYMENT_GATEWAY_INTEGRATION",
            )
            scenarios.append(
                BusinessLogicScenario(
                    scenario_id=f"BLS-PAY-NEGATIVE-{uuid.uuid4().hex[:8]}",
                    application_id=self.app.id,
                    name=f"Negative Transaction Amount on {m} {path}",
                    description=f"Attempt payment submission with negative value (e.g. -100.00) to invert cash flow on {path}.",
                    category=BusinessLogicCategory.PAYMENT_TRANSACTION,
                    business_rule=rule,
                    target_endpoint_id=ep.id,
                    target_endpoint_path=path,
                    target_http_method=m,
                    positive_baseline_step=ScenarioStep(
                        step_index=1,
                        action="BASELINE_VALID_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"amount": 100.0},
                        expected_behavior="HTTP 200 Payment Processed",
                    ),
                    negative_test_step=ScenarioStep(
                        step_index=2,
                        action="VIOLATING_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"amount": -100.0},
                        expected_behavior="HTTP 400 Bad Request / Invalid Amount",
                    ),
                    rationale="Payment APIs must reject negative numbers to prevent balance injection and reverse billing flaws.",
                    supporting_evidence=[{"source": "DiscoveredEndpoint", "endpoint_id": str(ep.id), "path": path}],
                    confidence_score=0.91,
                    provenance=EvidenceProvenanceType.INFERRED,
                    requires_human_review=False,
                    safety_classification=SafetyClassification.STATE_MODIFYING,
                )
            )

        return scenarios

    def _generate_order_lifecycle_scenarios(self) -> List[BusinessLogicScenario]:
        scenarios = []
        order_eps = self._find_endpoints_by_keywords(["order", "cart", "delivery", "ship"], methods=["PUT", "PATCH", "POST"])

        for ep in order_eps:
            path = ep.normalized_path or ep.path
            m = ep.method.value if hasattr(ep.method, "value") else str(ep.method)

            rule = BusinessRuleDefinition(
                rule_id="RULE-ORDER-01",
                rule_name="Monotonic Order State Progression",
                rule_statement="Order state machines cannot skip verification gates or regress from terminal fulfillment states.",
                invariant_type="MONOTONIC_STATE_INVARIANT",
                context_source="ORDER_PROCESSING_STATE_MACHINE",
            )
            scenarios.append(
                BusinessLogicScenario(
                    scenario_id=f"BLS-ORDER-SKIP-{uuid.uuid4().hex[:8]}",
                    application_id=self.app.id,
                    name=f"Fulfillment State Jump on {m} {path}",
                    description=f"Attempt direct state mutation from DRAFT/PENDING to FULFILLED bypassing payment validation on {path}.",
                    category=BusinessLogicCategory.ORDER_LIFECYCLE,
                    business_rule=rule,
                    target_endpoint_id=ep.id,
                    target_endpoint_path=path,
                    target_http_method=m,
                    positive_baseline_step=ScenarioStep(
                        step_index=1,
                        action="BASELINE_VALID_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"status": "PENDING"},
                        expected_behavior="HTTP 200 Order Created",
                    ),
                    negative_test_step=ScenarioStep(
                        step_index=2,
                        action="VIOLATING_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"status": "DELIVERED"},
                        expected_behavior="HTTP 400 Invalid State Transition",
                    ),
                    rationale="Orders must progress sequentially through payment and authorization phases before fulfillment.",
                    supporting_evidence=[{"source": "DiscoveredEndpoint", "path": path}],
                    confidence_score=0.84,
                    provenance=EvidenceProvenanceType.INFERRED,
                    requires_human_review=False,
                    safety_classification=SafetyClassification.STATE_MODIFYING,
                )
            )

        return scenarios

    def _generate_duplicate_replay_scenarios(self) -> List[BusinessLogicScenario]:
        scenarios = []
        replay_eps = self._find_endpoints_by_keywords(["coupon", "voucher", "discount", "redeem", "claim", "promo"], methods=["POST", "PUT"])

        for ep in replay_eps:
            path = ep.normalized_path or ep.path
            m = ep.method.value if hasattr(ep.method, "value") else str(ep.method)

            rule = BusinessRuleDefinition(
                rule_id="RULE-REPLAY-01",
                rule_name="Single-Use Promotion Idempotency",
                rule_statement="A single-use voucher, discount code, or promotional entitlement cannot be redeemed multiple times.",
                invariant_type="IDEMPOTENCY_CONSUMPTION_INVARIANT",
                context_source="PROMOTION_LEDGER",
            )
            scenarios.append(
                BusinessLogicScenario(
                    scenario_id=f"BLS-PROMO-REPLAY-{uuid.uuid4().hex[:8]}",
                    application_id=self.app.id,
                    name=f"Duplicate Voucher Replay on {m} {path}",
                    description=f"Execute secondary redemption of an already-applied promotion code against {path}.",
                    category=BusinessLogicCategory.DUPLICATE_REPLAY,
                    business_rule=rule,
                    target_endpoint_id=ep.id,
                    target_endpoint_path=path,
                    target_http_method=m,
                    positive_baseline_step=ScenarioStep(
                        step_index=1,
                        action="BASELINE_VALID_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"code": "PROMO2026", "order_id": "1001"},
                        expected_behavior="HTTP 200 Discount Applied",
                    ),
                    negative_test_step=ScenarioStep(
                        step_index=2,
                        action="VIOLATING_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"code": "PROMO2026", "order_id": "1002"},
                        expected_behavior="HTTP 400/409 Voucher Already Claimed",
                    ),
                    rationale="Promotional endpoints must record consumption state to prevent race conditions and duplicate claims.",
                    supporting_evidence=[{"source": "DiscoveredEndpoint", "endpoint_id": str(ep.id), "path": path}],
                    confidence_score=0.86,
                    provenance=EvidenceProvenanceType.INFERRED,
                    requires_human_review=False,
                    safety_classification=SafetyClassification.STATE_MODIFYING,
                )
            )

        return scenarios

    def _generate_state_transition_scenarios(self) -> List[BusinessLogicScenario]:
        scenarios = []
        for wf in self.workflows:
            steps = getattr(wf, "steps_sequence", [])
            if len(steps) >= 3:
                step1 = steps[0]
                step3 = steps[-1]
                p3 = step3.get("normalized_path") or step3.get("path") or "/api/final"
                m3 = (step3.get("method") or "POST").upper()

                rule = BusinessRuleDefinition(
                    rule_id="RULE-STATE-01",
                    rule_name="Workflow Gate Transition Precedence",
                    rule_statement="Terminal workflow actions require prior valid execution of preliminary validation steps.",
                    invariant_type="WORKFLOW_GATE_INVARIANT",
                    context_source="OBSERVED_WORKFLOW",
                )
                scenarios.append(
                    BusinessLogicScenario(
                        scenario_id=f"BLS-STATE-GATE-{uuid.uuid4().hex[:8]}",
                        application_id=self.app.id,
                        workflow_id=wf.id,
                        workflow_name=wf.name,
                        name=f"Workflow Stage Bypass on {wf.name} ({m3} {p3})",
                        description=f"Attempt invoking terminal step '{p3}' directly without completing prior step in workflow '{wf.name}'.",
                        category=BusinessLogicCategory.INVALID_STATE_TRANSITION,
                        business_rule=rule,
                        target_endpoint_path=p3,
                        target_http_method=m3,
                        positive_baseline_step=ScenarioStep(
                            step_index=1,
                            action="BASELINE_VALID_REQUEST",
                            endpoint_path=p3,
                            http_method=m3,
                            expected_behavior="HTTP 200 Workflow Completed Sequentially",
                        ),
                        negative_test_step=ScenarioStep(
                            step_index=2,
                            action="VIOLATING_REQUEST",
                            endpoint_path=p3,
                            http_method=m3,
                            expected_behavior="HTTP 400/403 Prerequisite Step Incomplete",
                        ),
                        rationale=f"Observed workflow {wf.name} specifies ordered sequence; stage skipping bypasses business checks.",
                        supporting_evidence=[{
                            "source": "DiscoveredWorkflow",
                            "workflow_id": str(wf.id),
                            "workflow_name": wf.name,
                            "steps_count": len(steps),
                        }],
                        confidence_score=float(getattr(wf, "confidence_score", 0.9)),
                        provenance=EvidenceProvenanceType.OBSERVED,
                        requires_human_review=False,
                        safety_classification=SafetyClassification.STATE_MODIFYING,
                    )
                )

        return scenarios

    def _generate_quantity_price_scenarios(self) -> List[BusinessLogicScenario]:
        scenarios = []
        cart_eps = self._find_endpoints_by_keywords(["cart", "item", "product", "order", "price"], methods=["POST", "PUT", "PATCH"])

        for ep in cart_eps:
            path = ep.normalized_path or ep.path
            m = ep.method.value if hasattr(ep.method, "value") else str(ep.method)

            rule = BusinessRuleDefinition(
                rule_id="RULE-LIMIT-01",
                rule_name="Positive Quantity & Boundary Enforcement",
                rule_statement="Product purchase quantities must be positive integers within configured stock and transaction limits.",
                invariant_type="NUMERIC_BOUNDARY_INVARIANT",
                context_source="CATALOG_ORDER_SCHEMA",
            )
            scenarios.append(
                BusinessLogicScenario(
                    scenario_id=f"BLS-QTY-ZERO-{uuid.uuid4().hex[:8]}",
                    application_id=self.app.id,
                    name=f"Zero / Negative Quantity Parameter on {m} {path}",
                    description=f"Submit cart/order request with negative quantity (-1) or zero quantity to trigger inventory anomalies on {path}.",
                    category=BusinessLogicCategory.QUANTITY_PRICE_LIMIT,
                    business_rule=rule,
                    target_endpoint_id=ep.id,
                    target_endpoint_path=path,
                    target_http_method=m,
                    positive_baseline_step=ScenarioStep(
                        step_index=1,
                        action="BASELINE_VALID_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"quantity": 1},
                        expected_behavior="HTTP 200 Item Added",
                    ),
                    negative_test_step=ScenarioStep(
                        step_index=2,
                        action="VIOLATING_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"quantity": -1},
                        expected_behavior="HTTP 400 Bad Request / Invalid Quantity",
                    ),
                    rationale="Parameter schemas accepting quantity fields must enforce integer lower bounds to prevent pricing subtraction.",
                    supporting_evidence=[{"source": "DiscoveredEndpoint", "endpoint_id": str(ep.id), "path": path}],
                    confidence_score=0.85,
                    provenance=EvidenceProvenanceType.INFERRED,
                    requires_human_review=False,
                    safety_classification=SafetyClassification.STATE_MODIFYING,
                )
            )

        return scenarios

    def _generate_workflow_sequence_scenarios(self) -> List[BusinessLogicScenario]:
        scenarios = []
        for wf in self.workflows:
            steps = getattr(wf, "steps_sequence", [])
            if len(steps) >= 2:
                step_last = steps[-1]
                path = step_last.get("normalized_path") or step_last.get("path") or "/api/step"
                m = (step_last.get("method") or "POST").upper()

                rule = BusinessRuleDefinition(
                    rule_id="RULE-SEQ-01",
                    rule_name="Sequential Workflow Dependency",
                    rule_statement="Multi-step user journeys must enforce that dependent steps possess verified session state from prior stages.",
                    invariant_type="TEMPORAL_SEQUENCE_INVARIANT",
                    context_source="OBSERVED_WORKFLOW",
                )
                scenarios.append(
                    BusinessLogicScenario(
                        scenario_id=f"BLS-SEQ-PREV-{uuid.uuid4().hex[:8]}",
                        application_id=self.app.id,
                        workflow_id=wf.id,
                        workflow_name=wf.name,
                        name=f"Premature Step Execution on {wf.name}",
                        description=f"Execute terminal action {m} {path} in isolation without active session tokens from preceding steps in '{wf.name}'.",
                        category=BusinessLogicCategory.WORKFLOW_SEQUENCE,
                        business_rule=rule,
                        target_endpoint_path=path,
                        target_http_method=m,
                        positive_baseline_step=ScenarioStep(
                            step_index=1,
                            action="BASELINE_VALID_REQUEST",
                            endpoint_path=path,
                            http_method=m,
                            expected_behavior="HTTP 200 Executed with prior session",
                        ),
                        negative_test_step=ScenarioStep(
                            step_index=2,
                            action="VIOLATING_REQUEST",
                            endpoint_path=path,
                            http_method=m,
                            expected_behavior="HTTP 403 Forbidden / 400 Session Incomplete",
                        ),
                        rationale="Discovered multi-step workflow relies on state handoffs; independent step execution indicates authorization gaps.",
                        supporting_evidence=[{
                            "source": "DiscoveredWorkflow",
                            "workflow_id": str(wf.id),
                            "workflow_name": wf.name,
                        }],
                        confidence_score=float(getattr(wf, "confidence_score", 0.88)),
                        provenance=EvidenceProvenanceType.OBSERVED,
                        requires_human_review=False,
                        safety_classification=SafetyClassification.STATE_MODIFYING,
                    )
                )

        return scenarios

    def _generate_temporal_scenarios(self) -> List[BusinessLogicScenario]:
        scenarios = []
        time_eps = self._find_endpoints_by_keywords(["verify", "token", "otp", "reset", "session", "pass", "expire"], methods=["POST", "PUT"])

        for ep in time_eps:
            path = ep.normalized_path or ep.path
            m = ep.method.value if hasattr(ep.method, "value") else str(ep.method)

            rule = BusinessRuleDefinition(
                rule_id="RULE-TIME-01",
                rule_name="Temporal Validity Window Invariant",
                rule_statement="Time-bounded authorizations and tokens cannot be claimed outside their active TTL window.",
                invariant_type="TIME_WINDOW_INVARIANT",
                context_source="SECURITY_TOKEN_SCHEMA",
            )
            scenarios.append(
                BusinessLogicScenario(
                    scenario_id=f"BLS-TIME-TTL-{uuid.uuid4().hex[:8]}",
                    application_id=self.app.id,
                    name=f"Expired Token / OTP Claim on {m} {path}",
                    description=f"Attempt redeeming expired authorization challenge or verification token against {path}.",
                    category=BusinessLogicCategory.TIME_DEPENDENT_RULE,
                    business_rule=rule,
                    target_endpoint_id=ep.id,
                    target_endpoint_path=path,
                    target_http_method=m,
                    positive_baseline_step=ScenarioStep(
                        step_index=1,
                        action="BASELINE_VALID_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"token": "FRESH_TOKEN_TTL_VALID"},
                        expected_behavior="HTTP 200 Token Validated",
                    ),
                    negative_test_step=ScenarioStep(
                        step_index=2,
                        action="VIOLATING_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"token": "EXPIRED_TOKEN_TIMESTAMP_OLD"},
                        expected_behavior="HTTP 401/410 Token Expired",
                    ),
                    rationale="Time-dependent verification challenges must reject expired credentials.",
                    supporting_evidence=[{"source": "DiscoveredEndpoint", "endpoint_id": str(ep.id), "path": path}],
                    confidence_score=0.79,
                    provenance=EvidenceProvenanceType.INFERRED,
                    requires_human_review=False,
                    safety_classification=SafetyClassification.SAFE_READ_ONLY,
                )
            )

        return scenarios

    def _generate_entitlement_scenarios(self) -> List[BusinessLogicScenario]:
        scenarios = []
        resource_eps = self._find_endpoints_by_keywords(["profile", "account", "settings", "tenant", "organization"], methods=["PUT", "PATCH", "DELETE"])

        for ep in resource_eps:
            path = ep.normalized_path or ep.path
            m = ep.method.value if hasattr(ep.method, "value") else str(ep.method)

            rule = BusinessRuleDefinition(
                rule_id="RULE-OWNER-01",
                rule_name="Tenant Entitlement Boundary Invariant",
                rule_statement="Mutations against account, profile, and organization resources must strictly verify ownership boundaries.",
                invariant_type="ENTITLEMENT_OWNERSHIP_INVARIANT",
                context_source="ROLE_RESOURCE_MAPPING",
            )
            scenarios.append(
                BusinessLogicScenario(
                    scenario_id=f"BLS-OWNER-TAMPER-{uuid.uuid4().hex[:8]}",
                    application_id=self.app.id,
                    name=f"Cross-Tenant Entitlement Tampering on {m} {path}",
                    description=f"Attempt submitting account modifications targeting another tenant's identifier on {path}.",
                    category=BusinessLogicCategory.OWNERSHIP_ENTITLEMENT,
                    business_rule=rule,
                    target_endpoint_id=ep.id,
                    target_endpoint_path=path,
                    target_http_method=m,
                    positive_baseline_step=ScenarioStep(
                        step_index=1,
                        action="BASELINE_VALID_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"account_id": "OWNER_ACCOUNT"},
                        expected_behavior="HTTP 200 Account Updated",
                    ),
                    negative_test_step=ScenarioStep(
                        step_index=2,
                        action="VIOLATING_REQUEST",
                        endpoint_path=path,
                        http_method=m,
                        endpoint_id=ep.id,
                        payload_modifications={"account_id": "VICTIM_ACCOUNT_CROSS_TENANT"},
                        expected_behavior="HTTP 403 Forbidden / 404 Not Found",
                    ),
                    rationale="Resource mutation handlers must enforce strict subject-to-resource ownership checks.",
                    supporting_evidence=[{"source": "DiscoveredEndpoint", "endpoint_id": str(ep.id), "path": path}],
                    confidence_score=0.87,
                    provenance=EvidenceProvenanceType.INFERRED,
                    requires_human_review=False,
                    safety_classification=SafetyClassification.STATE_MODIFYING,
                )
            )

        return scenarios
