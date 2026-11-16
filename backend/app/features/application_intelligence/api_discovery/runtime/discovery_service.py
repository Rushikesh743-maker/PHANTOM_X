import uuid
import time
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Callable
from urllib.parse import urlparse, urljoin
import httpx
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models.application import Application, ApplicationEnvironment
from app.models.endpoint import DiscoveredEndpoint
from app.models.specification import ApiSpecification
from app.models.scope_safety import ApplicationScopePolicy, BlockedExecutionLog
from app.services.scope_safety_service import (
    ScopeSafetyService,
    rate_tracker,
)
from app.features.security_operations.audit_logs.event_recorder import AuditEventRecorder
from app.features.security_operations.audit_logs.schemas import (
    AuditCategory,
    AuditSeverity,
    AuditStatus,
    AuditEventCreate,
)
from app.schemas.scope_safety import (
    ScopeStatus,
    AuthorizationStatus,
    ViolationCategory,
)
from shared.enums.common import (
    HttpMethod,
    EndpointRiskLevel,
    DiscoverySource,
    DiscoveryStatus,
)
from app.features.application_intelligence.application_profiling.validator import (
    PassiveTargetValidator,
    TargetValidationError,
)
from app.features.application_intelligence.api_discovery.normalization.url_normalizer import (
    UrlNormalizer,
)
from app.features.application_intelligence.api_discovery.normalization.parameter_extractor import (
    ParameterExtractor,
)
from app.features.application_intelligence.api_discovery.parsers.base_parser import (
    sanitize_headers,
)
from app.features.application_intelligence.api_discovery.runtime.models import (
    DiscoveryJobStatus,
    DiscoveryJobConfig,
    DiscoveryObservation,
    ScopeRejectionRecord,
    DiscoveryJobResult,
)
from app.features.application_intelligence.api_discovery.runtime.concurrency_tracker import (
    concurrency_tracker,
)
from app.features.application_intelligence.api_discovery.runtime.network_guard import (
    SSRFNetworkGuard,
    SSRFBlockedError,
    DNSResolutionError,
    SafeTransport,
)


class RuntimeDiscoveryService:
    """
    Authoritative controlled runtime discovery service.
    Orchestrates bounded, safe HTTP discovery probing of authorized applications.
    Strictly enforces Feature 26 scope safety, multi-tenant boundaries, rate limits,
    concurrency constraints, and SSRF connection pinning before every request.
    """

    @classmethod
    async def run_discovery(
        cls,
        db: AsyncSession,
        application_id: uuid.UUID,
        organization_id: uuid.UUID,
        environment_id: Optional[uuid.UUID] = None,
        initiating_user_id: Optional[uuid.UUID] = None,
        seed_paths: Optional[List[str]] = None,
        config: Optional[DiscoveryJobConfig] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        dns_resolver: Optional[Callable[[str], List[str]]] = None,
    ) -> DiscoveryJobResult:
        """
        Executes bounded runtime API discovery for an application in a tenant organization.
        Fails closed on any unmet prerequisite or policy violation.
        """
        cfg = config or DiscoveryJobConfig()
        job = DiscoveryJobResult(
            application_id=application_id,
            organization_id=organization_id,
            environment_id=environment_id,
            initiated_by_user_id=initiating_user_id,
            status=DiscoveryJobStatus.PENDING,
            started_at=datetime.now(timezone.utc),
        )

        # ----------------------------------------------------------------------
        # 1. Prerequisite Validation
        # ----------------------------------------------------------------------
        # A. Load and verify Application
        app_res = await db.execute(
            select(Application).where(
                Application.id == application_id,
                Application.organization_id == organization_id,
            )
        )
        app = app_res.scalars().first()
        if not app:
            job.status = DiscoveryJobStatus.FAILED
            job.completed_at = datetime.now(timezone.utc)
            job.error_message = f"Application {application_id} not found in organization."
            raise ValueError(job.error_message)

        if app.is_archived or app.status != "ACTIVE":
            job.status = DiscoveryJobStatus.FAILED
            job.completed_at = datetime.now(timezone.utc)
            job.error_message = "Application is archived or inactive."
            raise ValueError(job.error_message)

        # B. Load and verify Environment
        base_url = app.target_url
        if environment_id:
            env_res = await db.execute(
                select(ApplicationEnvironment).where(
                    ApplicationEnvironment.id == environment_id,
                    ApplicationEnvironment.application_id == application_id,
                )
            )
            env = env_res.scalars().first()
            if not env:
                job.status = DiscoveryJobStatus.FAILED
                job.completed_at = datetime.now(timezone.utc)
                job.error_message = f"Environment {environment_id} does not belong to application {application_id}."
                raise ValueError(job.error_message)
            base_url = env.base_url

        # Passive target validation
        try:
            norm_target = PassiveTargetValidator.validate_and_normalize(base_url)
            base_url = norm_target.base_url
        except TargetValidationError as e:
            job.status = DiscoveryJobStatus.FAILED
            job.completed_at = datetime.now(timezone.utc)
            job.error_message = f"Invalid target URL structure: {e}"
            raise ValueError(job.error_message) from e

        # C. Load and verify Scope Policy & Authorization (Feature 26 Gate)
        policy_res = await db.execute(
            select(ApplicationScopePolicy).where(
                ApplicationScopePolicy.application_id == application_id,
                ApplicationScopePolicy.organization_id == organization_id,
            )
        )
        policy = policy_res.scalars().first()
        if not policy:
            job.status = DiscoveryJobStatus.FAILED
            job.completed_at = datetime.now(timezone.utc)
            job.error_message = f"No scope policy found for application {application_id}."
            raise ValueError(job.error_message)

        if policy.scope_status != ScopeStatus.ACTIVE.value:
            job.status = DiscoveryJobStatus.FAILED
            job.completed_at = datetime.now(timezone.utc)
            job.error_message = (
                f"Scope policy for application {application_id} is not ACTIVE (current status: {policy.scope_status})."
            )
            raise ValueError(job.error_message)

        if policy.authorization_status != AuthorizationStatus.AUTHORIZED.value:
            job.status = DiscoveryJobStatus.FAILED
            job.completed_at = datetime.now(timezone.utc)
            job.error_message = (
                f"Scope policy authorization is not AUTHORIZED (current status: {policy.authorization_status})."
            )
            raise ValueError(job.error_message)

        # Expiry check
        now = datetime.now(timezone.utc)
        if policy.valid_until:
            valid_until_utc = policy.valid_until if policy.valid_until.tzinfo else policy.valid_until.replace(tzinfo=timezone.utc)
            if now > valid_until_utc:
                policy.authorization_status = AuthorizationStatus.EXPIRED.value
                policy.scope_status = ScopeStatus.EXPIRED.value
                await db.commit()
                job.status = DiscoveryJobStatus.FAILED
                job.completed_at = datetime.now(timezone.utc)
                job.error_message = f"Scope policy authorization expired on {policy.valid_until.isoformat()}."
                raise ValueError(job.error_message)

        # Permitted paths check
        if not policy.permitted_paths:
            job.status = DiscoveryJobStatus.FAILED
            job.completed_at = datetime.now(timezone.utc)
            job.error_message = "Scope policy contains no permitted paths."
            raise ValueError(job.error_message)

        # SSRF validation on target base URL
        try:
            SSRFNetworkGuard.validate_target_url(
                base_url,
                allow_private=cfg.allow_internal_targets,
                resolver=dns_resolver,
            )
        except (SSRFBlockedError, DNSResolutionError) as e:
            job.status = DiscoveryJobStatus.FAILED
            job.completed_at = datetime.now(timezone.utc)
            job.error_message = f"Target URL failed SSRF network validation: {e}"
            raise ValueError(job.error_message) from e

        # ----------------------------------------------------------------------
        # 2. Concurrency Control
        # ----------------------------------------------------------------------
        acquired = concurrency_tracker.acquire(str(application_id), policy.max_concurrency)
        if not acquired:
            job.status = DiscoveryJobStatus.FAILED
            job.completed_at = datetime.now(timezone.utc)
            job.error_message = (
                f"Application {application_id} exceeded maximum allowed concurrency of {policy.max_concurrency}."
            )
            raise ValueError(job.error_message)

        try:
            # Transition to RUNNING
            job.status = DiscoveryJobStatus.RUNNING

            # Emit start audit event
            try:
                await AuditEventRecorder.record_security_testing_event(
                    db=db,
                    org_id=organization_id,
                    event_type="DISCOVERY_JOB_STARTED",
                    action="START_RUNTIME_DISCOVERY",
                    app_id=application_id,
                    status=AuditStatus.SUCCESS,
                    details={
                        "job_id": str(job.job_id),
                        "application_id": str(application_id),
                        "environment_id": str(environment_id) if environment_id else None,
                        "base_url": base_url,
                    },
                )
            except Exception:
                pass  # Non-blocking audit logger in test environments

            # ------------------------------------------------------------------
            # 3. Gather Bounded Discovery Candidate Paths
            # ------------------------------------------------------------------
            candidate_paths: List[str] = []

            # 1. Root / base path (only if explicitly matching permitted scope)
            parsed_base = urlparse(base_url)
            base_path = parsed_base.path or "/"
            if any(ScopeSafetyService._match_pattern(base_path, p) for p in (policy.permitted_paths or [])):
                candidate_paths.append(base_path)

            # 2. Existing inventory paths
            existing_eps_res = await db.execute(
                select(DiscoveredEndpoint.path).where(DiscoveredEndpoint.application_id == application_id)
            )
            for ep_path in existing_eps_res.scalars().all():
                if ep_path:
                    candidate_paths.append(ep_path)

            # 3. Uploaded specification paths
            specs_res = await db.execute(
                select(ApiSpecification).where(ApiSpecification.application_id == application_id)
            )
            for spec in specs_res.scalars().all():
                if spec.raw_spec and isinstance(spec.raw_spec, dict):
                    paths_obj = spec.raw_spec.get("paths", {})
                    if isinstance(paths_obj, dict):
                        for p in paths_obj.keys():
                            if isinstance(p, str) and p.startswith("/"):
                                candidate_paths.append(p)

            # 4. Explicit seed paths if provided
            if seed_paths:
                for sp in seed_paths:
                    if isinstance(sp, str):
                        candidate_paths.append(sp if sp.startswith("/") else f"/{sp}")

            # 5. Permitted paths from policy (non-wildcard entries)
            for pp in policy.permitted_paths or []:
                if isinstance(pp, str) and not any(c in pp for c in "*?[]"):
                    candidate_paths.append(pp if pp.startswith("/") else f"/{pp}")

            # Deduplicate preserving order
            unique_candidates = list(dict.fromkeys(candidate_paths))

            # ------------------------------------------------------------------
            # 4. Outbound Request Execution with Pre-Request Scope Guard
            # ------------------------------------------------------------------
            # Construct HTTP client with safe transport
            http_transport = transport or SafeTransport(
                allow_private=cfg.allow_internal_targets,
                resolver=dns_resolver,
            )

            async with httpx.AsyncClient(
                transport=http_transport,
                follow_redirects=False,
                timeout=cfg.timeout_seconds,
            ) as client:
                for cand_path in unique_candidates:
                    if job.request_count >= cfg.max_requests:
                        break

                    # Probe safe methods (GET, HEAD, OPTIONS)
                    methods_to_probe = [m.upper() for m in cfg.default_methods]

                    for method in methods_to_probe:
                        if job.request_count >= cfg.max_requests:
                            break

                        target_url = urljoin(base_url, cand_path)

                        # Enforce Scope & Safety BEFORE EVERY REQUEST
                        validation_error = await cls._validate_single_request(
                            db=db,
                            application_id=application_id,
                            organization_id=organization_id,
                            policy=policy,
                            target_url=target_url,
                            method=method,
                            cfg=cfg,
                            dns_resolver=dns_resolver,
                        )

                        if validation_error:
                            category, reason = validation_error
                            job.blocked_request_count += 1
                            job.scope_rejections.append(
                                ScopeRejectionRecord(
                                    url=target_url,
                                    method=method,
                                    violation_category=category,
                                    reason=reason,
                                )
                            )
                            # Log blocked action to BlockedExecutionLog
                            await cls._record_blocked_log(
                                db=db,
                                org_id=organization_id,
                                app_id=application_id,
                                target_url=target_url,
                                method=method,
                                category=category,
                                reason=reason,
                            )
                            continue

                        # Execute bounded request
                        try:
                            start_time = time.perf_counter()
                            job.request_count += 1

                            # Send request without request body
                            headers = {
                                "User-Agent": cfg.user_agent,
                                "Accept": "*/*",
                            }
                            resp = await client.request(
                                method=method,
                                url=target_url,
                                headers=headers,
                            )
                            latency_ms = (time.perf_counter() - start_time) * 1000.0

                            # Handle redirects safely with revalidation
                            curr_url = target_url
                            redirect_hops = 0
                            while resp.is_redirect and redirect_hops < cfg.max_redirects:
                                redirect_hops += 1
                                loc = resp.headers.get("location")
                                if not loc:
                                    break

                                next_url = urljoin(curr_url, loc)

                                # Revalidate redirect destination against scope and SSRF
                                redirect_error = await cls._validate_single_request(
                                    db=db,
                                    application_id=application_id,
                                    organization_id=organization_id,
                                    policy=policy,
                                    target_url=next_url,
                                    method=method,
                                    cfg=cfg,
                                    dns_resolver=dns_resolver,
                                )
                                if redirect_error:
                                    category, reason = redirect_error
                                    job.blocked_request_count += 1
                                    job.scope_rejections.append(
                                        ScopeRejectionRecord(
                                            url=next_url,
                                            method=method,
                                            violation_category=f"REDIRECT_{category}",
                                            reason=f"Redirect blocked: {reason}",
                                        )
                                    )
                                    await cls._record_blocked_log(
                                        db=db,
                                        org_id=organization_id,
                                        app_id=application_id,
                                        target_url=next_url,
                                        method=method,
                                        category=f"REDIRECT_{category}",
                                        reason=f"Redirect to '{next_url}' blocked: {reason}",
                                    )
                                    break

                                # Follow authorized redirect
                                curr_url = next_url
                                job.request_count += 1
                                resp = await client.request(
                                    method=method,
                                    url=next_url,
                                    headers=headers,
                                )

                            if resp.is_redirect and redirect_hops >= cfg.max_redirects:
                                job.blocked_request_count += 1
                                job.scope_rejections.append(
                                    ScopeRejectionRecord(
                                        url=curr_url,
                                        method=method,
                                        violation_category="REDIRECT_LIMIT_EXCEEDED",
                                        reason=f"Exceeded maximum authorized redirect limit of {cfg.max_redirects}.",
                                    )
                                )
                                continue

                            # Bounded response reading
                            body_bytes = resp.content[:cfg.max_response_bytes]
                            resp_size = len(body_bytes)
                            job.successful_response_count += 1

                            # Scrub response headers
                            clean_headers = sanitize_headers(dict(resp.headers))

                            norm_path = UrlNormalizer.normalize(cand_path)
                            obs = DiscoveryObservation(
                                url=target_url,
                                normalized_path=norm_path,
                                method=method,
                                status_code=resp.status_code,
                                response_headers=clean_headers,
                                response_size=resp_size,
                                latency_ms=latency_ms,
                            )
                            job.evidence.append(obs)

                            # --------------------------------------------------
                            # 5. Endpoint Inventory Integration & Deduplication
                            # --------------------------------------------------
                            await cls._upsert_discovered_endpoint(
                                db=db,
                                organization_id=organization_id,
                                application_id=application_id,
                                environment_id=environment_id,
                                method_str=method,
                                raw_path=cand_path,
                                normalized_path=norm_path,
                                status_code=resp.status_code,
                                clean_headers=clean_headers,
                                job=job,
                            )

                        except (httpx.TimeoutException, TimeoutError):
                            job.error_count += 1
                        except (httpx.NetworkError, httpx.ConnectError, OSError):
                            job.error_count += 1
                        except Exception:
                            job.error_count += 1

            # Job completed
            job.status = DiscoveryJobStatus.COMPLETED
            job.completed_at = datetime.now(timezone.utc)

            # Emit completion audit event
            try:
                await AuditEventRecorder.record_security_testing_event(
                    db=db,
                    org_id=organization_id,
                    event_type="DISCOVERY_JOB_COMPLETED",
                    action="COMPLETE_RUNTIME_DISCOVERY",
                    app_id=application_id,
                    status=AuditStatus.SUCCESS,
                    details={
                        "job_id": str(job.job_id),
                        "request_count": job.request_count,
                        "discovered_endpoint_count": job.discovered_endpoint_count,
                        "blocked_request_count": job.blocked_request_count,
                        "error_count": job.error_count,
                    },
                )
            except Exception:
                pass

            return job

        except Exception as e:
            job.status = DiscoveryJobStatus.FAILED
            job.completed_at = datetime.now(timezone.utc)
            job.error_message = str(e)
            try:
                await AuditEventRecorder.record_security_testing_event(
                    db=db,
                    org_id=organization_id,
                    event_type="DISCOVERY_JOB_FAILED",
                    action="FAIL_RUNTIME_DISCOVERY",
                    app_id=application_id,
                    status=AuditStatus.FAILURE,
                    details={"job_id": str(job.job_id), "error": str(e)},
                )
            except Exception:
                pass
            raise

        finally:
            concurrency_tracker.release(str(application_id))

    @classmethod
    async def _validate_single_request(
        cls,
        db: AsyncSession,
        application_id: uuid.UUID,
        organization_id: uuid.UUID,
        policy: ApplicationScopePolicy,
        target_url: str,
        method: str,
        cfg: DiscoveryJobConfig,
        dns_resolver: Optional[Callable[[str], List[str]]] = None,
    ) -> Optional[tuple]:
        """
        Validates scope, method, rate limit, excluded/permitted paths, and SSRF
        before an outbound request is dispatched.
        Returns None if valid, or a tuple (violation_category, reason) if blocked.
        """
        parsed = urlparse(target_url)
        target_host = (parsed.hostname or "").lower()
        target_path = parsed.path or "/"

        # 1. SSRF Network Guard (Fail closed immediately on prohibited destination IP/host)
        try:
            SSRFNetworkGuard.validate_target_url(
                target_url,
                allow_private=cfg.allow_internal_targets,
                resolver=dns_resolver,
            )
        except SSRFBlockedError as e:
            return (
                "SSRF_PROHIBITED_DESTINATION",
                str(e),
            )
        except DNSResolutionError as e:
            return (
                "DNS_RESOLUTION_FAILURE",
                str(e),
            )

        # 2. Method check: only GET, HEAD, OPTIONS allowed by default and must be in policy
        allowed_methods = [m.upper() for m in policy.allowed_methods or []]
        if method.upper() not in allowed_methods:
            return (
                ViolationCategory.PROHIBITED_METHOD.value,
                f"Method '{method}' is not permitted by active scope policy {allowed_methods}.",
            )

        # 3. Domain check
        allowed_domain = policy.target_domain.lower()
        if target_host != allowed_domain and not target_host.endswith(f".{allowed_domain}"):
            return (
                ViolationCategory.UNAUTHORIZED_DOMAIN.value,
                f"Target host '{target_host}' does not match authorized scope domain '{policy.target_domain}'.",
            )

        # 4. Excluded paths check (blacklist)
        for excluded in policy.excluded_paths or []:
            if ScopeSafetyService._match_pattern(target_path, excluded):
                return (
                    ViolationCategory.EXCLUDED_PATH.value,
                    f"Path '{target_path}' matches strictly excluded pattern '{excluded}'.",
                )

        # 5. Permitted paths check (whitelist)
        permitted = policy.permitted_paths or ["/*"]
        if not any(ScopeSafetyService._match_pattern(target_path, p) for p in permitted):
            return (
                ViolationCategory.PATH_NOT_PERMITTED.value,
                f"Path '{target_path}' is outside permitted scope patterns {permitted}.",
            )

        # 6. Rate limit check
        app_key = str(application_id)
        if not rate_tracker.is_allowed(app_key, policy.rate_limit_rps):
            return (
                ViolationCategory.RATE_LIMIT_EXCEEDED.value,
                f"Request exceeds authorized rate limit of {policy.rate_limit_rps} RPS.",
            )

        return None

    @classmethod
    async def _record_blocked_log(
        cls,
        db: AsyncSession,
        org_id: uuid.UUID,
        app_id: uuid.UUID,
        target_url: str,
        method: str,
        category: str,
        reason: str,
    ) -> None:
        """Records a blocked request into blocked_execution_logs."""
        try:
            blocked_log = BlockedExecutionLog(
                organization_id=org_id,
                application_id=app_id,
                target_url=target_url,
                http_method=method.upper(),
                violation_category=category,
                blocked_reason=reason,
                source_agent="RUNTIME_DISCOVERY",
            )
            db.add(blocked_log)
            await db.commit()
        except Exception:
            await db.rollback()

    @classmethod
    async def _upsert_discovered_endpoint(
        cls,
        db: AsyncSession,
        organization_id: uuid.UUID,
        application_id: uuid.UUID,
        environment_id: Optional[uuid.UUID],
        method_str: str,
        raw_path: str,
        normalized_path: str,
        status_code: int,
        clean_headers: Dict[str, str],
        job: DiscoveryJobResult,
    ) -> None:
        """
        Deduplicates and updates or creates a DiscoveredEndpoint.
        Preserves existing primary keys and foreign keys for downstream Feature 4/5/6 models.
        """
        try:
            method_enum = HttpMethod(method_str.upper())
        except ValueError:
            method_enum = HttpMethod.GET

        query = select(DiscoveredEndpoint).where(
            DiscoveredEndpoint.application_id == application_id,
            DiscoveredEndpoint.method == method_enum,
            DiscoveredEndpoint.normalized_path == normalized_path,
        )
        existing = (await db.execute(query)).scalars().first()
        now = datetime.now(timezone.utc)

        if existing:
            # Preserve existing ID and update observation metadata
            existing.environment_id = environment_id or existing.environment_id
            existing.last_seen_at = now
            existing.discovery_status = DiscoveryStatus.ACTIVE.value
            existing.confidence_score = max(existing.confidence_score, 0.95)

            # Merge response status codes
            existing_codes = set(existing.response_codes or [])
            existing_codes.add(status_code)
            existing.response_codes = sorted(list(existing_codes))

            # Merge path parameters
            new_params = ParameterExtractor.extract_from_path(normalized_path)
            existing_params = [
                p if isinstance(p, dict) else p.model_dump()
                for p in (existing.parameters or [])
            ]
            merged = ParameterExtractor.merge_parameters(existing_params, new_params)
            existing.parameters = [p.model_dump() for p in merged]

            await db.commit()
        else:
            # Create new endpoint
            path_params = ParameterExtractor.extract_from_path(normalized_path)
            auth_req = status_code in (401, 403)
            new_endpoint = DiscoveredEndpoint(
                organization_id=organization_id,
                application_id=application_id,
                environment_id=environment_id,
                path=raw_path,
                normalized_path=normalized_path,
                method=method_enum,
                auth_required=auth_req,
                parameters=[p.model_dump() for p in path_params],
                response_codes=[status_code],
                risk_level=EndpointRiskLevel.UNASSESSED,
                discovery_source=DiscoverySource.CONTROLLED_PROBE.value,
                discovery_status=DiscoveryStatus.ACTIVE.value,
                request_schema={},
                response_schema={},
                last_seen_at=now,
                confidence_score=0.95,
                raw_metadata={
                    "discovery_method": "runtime_probe",
                    "observed_status": status_code,
                },
            )
            db.add(new_endpoint)
            await db.commit()
            job.discovered_endpoint_count += 1
