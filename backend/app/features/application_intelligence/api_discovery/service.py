import uuid
import json
import hashlib
import time
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Union, Tuple
from urllib.parse import urlparse, urljoin
import yaml
import httpx
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc

from app.models.user import User
from app.models.application import Application, ApplicationEnvironment, ResourceRelationship
from app.models.endpoint import DiscoveredEndpoint
from app.models.specification import ApiSpecification
from app.models.scope_safety import ApplicationScopePolicy
from app.schemas.scope_safety import ScopeStatus, AuthorizationStatus
from shared.enums.common import HttpMethod, EndpointRiskLevel, DiscoverySource, DiscoveryStatus
from app.features.application_intelligence.api_discovery.parser_factory import parse_specification
from app.features.application_intelligence.api_discovery.runtime import (
    RuntimeDiscoveryService,
    DiscoveryJobConfig,
    DiscoveryJobResult,
    SSRFNetworkGuard,
    SSRFBlockedError,
    DNSResolutionError,
    SafeTransport,
)
from app.services.scope_safety_service import ScopeSafetyService
from app.features.security_operations.audit_logs.event_recorder import AuditEventRecorder
from app.features.security_operations.audit_logs.schemas import AuditStatus
from app.schemas.discovery import (
    SpecificationUploadResponse,
    DiscoveryCrawlResponse,
)


class DiscoveryApiService:
    """Service layer coordinating API discovery operations across parsers, runtime, and inventory."""

    # In-memory registry for job status retrieval
    _job_registry: Dict[uuid.UUID, Tuple[uuid.UUID, DiscoveryJobResult]] = {}
    _default_transport: Optional[httpx.AsyncBaseTransport] = None
    _default_dns_resolver: Optional[Any] = None

    @classmethod
    def register_job(cls, org_id: uuid.UUID, job: DiscoveryJobResult) -> None:
        """Stores a recent discovery job for status queries."""
        cls._job_registry[job.job_id] = (org_id, job)

    @classmethod
    def get_job(cls, org_id: uuid.UUID, job_id: uuid.UUID) -> Optional[DiscoveryJobResult]:
        """Retrieves a job if it belongs to the given organization."""
        entry = cls._job_registry.get(job_id)
        if not entry:
            return None
        job_org_id, job = entry
        if job_org_id != org_id:
            return None
        return job

    @classmethod
    def infer_resource_relationships(cls, normalized_path: str) -> List[Tuple[str, str]]:
        """
        Infers resource containment relationships from normalized paths.
        e.g., /api/v1/users/{id}/orders/{order_id} -> [("users", "orders")]
        """
        parts = [p.strip() for p in normalized_path.strip("/").split("/") if p.strip()]
        # Skip static API prefixes like "api", "v1", "v2"
        filtered = [p for p in parts if p.lower() not in ("api", "v1", "v2", "v3", "rest")]
        
        resources = []
        for i, seg in enumerate(filtered):
            if seg.startswith("{") and seg.endswith("}"):
                if i > 0 and not (filtered[i - 1].startswith("{") and filtered[i - 1].endswith("}")):
                    resources.append(filtered[i - 1].lower())
            elif i == len(filtered) - 1 and not (seg.startswith("{") and seg.endswith("}")):
                # Terminal collection resource
                if resources:
                    resources.append(seg.lower())

        relationships = []
        for j in range(len(resources) - 1):
            src = resources[j]
            tgt = resources[j + 1]
            if src != tgt:
                relationships.append((src, tgt))
        return relationships

    @classmethod
    async def ingest_specification(
        cls,
        db: AsyncSession,
        current_user: User,
        application_id: uuid.UUID,
        raw_content: Union[str, bytes, Dict[str, Any]],
        environment_id: Optional[uuid.UUID] = None,
        spec_type: Optional[str] = None,
        source_url: Optional[str] = None,
    ) -> SpecificationUploadResponse:
        """
        Parses an API specification, persists the document record, upserts discovered endpoints,
        synthesizes resource relationships, and emits audit records.
        """
        # 1. Verify Application Ownership
        app_res = await db.execute(
            select(Application).where(
                Application.id == application_id,
                Application.organization_id == current_user.organization_id,
            )
        )
        app_obj = app_res.scalars().first()
        if not app_obj:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Application not found",
            )

        if app_obj.is_archived:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot ingest specification for an archived application",
            )

        # 2. Verify Environment if provided
        if environment_id:
            env_res = await db.execute(
                select(ApplicationEnvironment).where(
                    ApplicationEnvironment.id == environment_id,
                    ApplicationEnvironment.application_id == application_id,
                )
            )
            if not env_res.scalars().first():
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Environment {environment_id} does not belong to application {application_id}",
                )

        # 3. Parse Specification via Milestone 3 Factory
        try:
            parse_result = parse_specification(content=raw_content, spec_type=spec_type)
        except ValueError as err:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Specification parsing failed: {err}",
            ) from err

        # 4. Compute Content Checksum and Prepare Serializable Spec
        if isinstance(raw_content, bytes):
            content_bytes = raw_content
            try:
                content_str = content_bytes.decode("utf-8")
            except UnicodeDecodeError:
                content_str = content_bytes.decode("latin-1")
        elif isinstance(raw_content, str):
            content_str = raw_content
            content_bytes = content_str.encode("utf-8")
        elif isinstance(raw_content, dict):
            content_str = json.dumps(raw_content, sort_keys=True)
            content_bytes = content_str.encode("utf-8")
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid specification content type",
            )

        checksum = hashlib.sha256(content_bytes).hexdigest()

        # Build clean JSON dict for raw_spec storage
        if isinstance(raw_content, dict):
            stored_spec = raw_content
        else:
            try:
                stored_spec = json.loads(content_str)
            except Exception:
                try:
                    stored_spec = yaml.safe_load(content_str)
                    if not isinstance(stored_spec, dict):
                        stored_spec = {"content": content_str[:1000]}
                except Exception:
                    stored_spec = {"content": content_str[:1000]}

        # 5. Persist or Reuse ApiSpecification
        spec_query = select(ApiSpecification).where(
            ApiSpecification.organization_id == current_user.organization_id,
            ApiSpecification.application_id == application_id,
            ApiSpecification.checksum_sha256 == checksum,
        )
        existing_spec = (await db.execute(spec_query)).scalars().first()

        now = datetime.now(timezone.utc)
        if existing_spec:
            spec_obj = existing_spec
            spec_obj.endpoints_count = len(parse_result.endpoints)
            spec_obj.source_url = source_url or spec_obj.source_url
            spec_obj.updated_at = now
        else:
            spec_obj = ApiSpecification(
                organization_id=current_user.organization_id,
                application_id=application_id,
                spec_type=parse_result.spec_type,
                version=parse_result.version,
                title=parse_result.title,
                raw_spec=stored_spec,
                source_url=source_url,
                checksum_sha256=checksum,
                endpoints_count=len(parse_result.endpoints),
            )
            db.add(spec_obj)

        # 6. Deduplicate and Upsert Discovered Endpoints
        endpoints_created = 0
        endpoints_updated = 0

        for draft in parse_result.endpoints:
            ep_query = select(DiscoveredEndpoint).where(
                DiscoveredEndpoint.application_id == application_id,
                DiscoveredEndpoint.method == draft.method,
                DiscoveredEndpoint.normalized_path == draft.normalized_path,
            )
            existing_ep = (await db.execute(ep_query)).scalars().first()

            if existing_ep:
                # Update existing record preserving primary key and relationships
                existing_ep.environment_id = environment_id or existing_ep.environment_id
                existing_ep.last_seen_at = now
                existing_ep.discovery_status = DiscoveryStatus.ACTIVE.value
                existing_ep.confidence_score = max(existing_ep.confidence_score, draft.confidence_score)
                
                # Merge response status codes
                existing_codes = set(existing_ep.response_codes or [])
                existing_codes.update(draft.response_codes or [])
                existing_ep.response_codes = sorted(list(existing_codes))

                # Merge schemas if draft provides them
                if draft.request_schema:
                    existing_ep.request_schema = draft.request_schema
                if draft.response_schema:
                    existing_ep.response_schema = draft.response_schema

                endpoints_updated += 1
            else:
                new_ep = draft.to_discovered_endpoint(
                    application_id=application_id,
                    organization_id=current_user.organization_id,
                    environment_id=environment_id,
                )
                new_ep.last_seen_at = now
                db.add(new_ep)
                endpoints_created += 1

            # 7. Synthesize Resource Relationships
            rel_pairs = cls.infer_resource_relationships(draft.normalized_path)
            for src_res, tgt_res in rel_pairs:
                rel_query = select(ResourceRelationship).where(
                    ResourceRelationship.application_id == application_id,
                    ResourceRelationship.source_resource == src_res,
                    ResourceRelationship.target_resource == tgt_res,
                )
                existing_rel = (await db.execute(rel_query)).scalars().first()
                if not existing_rel:
                    new_rel = ResourceRelationship(
                        application_id=application_id,
                        source_resource=src_res,
                        target_resource=tgt_res,
                        relationship_type="CONTAINS",
                        is_bidirectional=False,
                    )
                    db.add(new_rel)

        # 8. Record Audit Event
        try:
            await AuditEventRecorder.record_security_testing_event(
                db=db,
                org_id=current_user.organization_id,
                event_type="DISCOVERY_SPEC_INGESTED",
                action=f"Ingested {parse_result.spec_type} specification: {len(parse_result.endpoints)} endpoints",
                app_id=application_id,
                status=AuditStatus.SUCCESS,
                details={
                    "application_id": str(application_id),
                    "spec_type": parse_result.spec_type,
                    "title": parse_result.title,
                    "version": parse_result.version,
                    "checksum": checksum,
                    "endpoints_discovered": len(parse_result.endpoints),
                    "endpoints_created": endpoints_created,
                    "endpoints_updated": endpoints_updated,
                    "source_url": source_url,
                },
            )
        except Exception:
            pass  # Non-blocking audit logger in test environments

        await db.commit()
        await db.refresh(spec_obj)

        return SpecificationUploadResponse(
            id=spec_obj.id,
            application_id=application_id,
            spec_type=spec_obj.spec_type,
            title=spec_obj.title,
            version=spec_obj.version,
            checksum_sha256=checksum,
            endpoints_discovered=len(parse_result.endpoints),
            endpoints_created=endpoints_created,
            endpoints_updated=endpoints_updated,
            created_at=spec_obj.created_at,
        )

    @classmethod
    async def fetch_and_ingest_url(
        cls,
        db: AsyncSession,
        current_user: User,
        application_id: uuid.UUID,
        source_url: str,
        environment_id: Optional[uuid.UUID] = None,
        spec_type: Optional[str] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> SpecificationUploadResponse:
        """
        Safely fetches an API specification from an authorized remote URL under
        Feature 26 scope policies and SSRF network protections.
        """
        # 1. Validate URL syntax
        parsed_url = urlparse(source_url)
        if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid target URL '{source_url}': must be valid http or https scheme.",
            )

        # 2. Verify Application Ownership
        app_res = await db.execute(
            select(Application).where(
                Application.id == application_id,
                Application.organization_id == current_user.organization_id,
            )
        )
        app_obj = app_res.scalars().first()
        if not app_obj:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Application not found",
            )

        if app_obj.is_archived:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot fetch specification for an archived application",
            )

        # 3. Enforce Feature 26 Scope Policy & Authorization
        policy_res = await db.execute(
            select(ApplicationScopePolicy).where(
                ApplicationScopePolicy.application_id == application_id,
                ApplicationScopePolicy.organization_id == current_user.organization_id,
            )
        )
        policy = policy_res.scalars().first()
        if not policy:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"No active scope policy found for application {application_id}. Scope authorization required.",
            )

        if policy.scope_status != ScopeStatus.ACTIVE.value:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Scope policy is not ACTIVE (current status: {policy.scope_status}).",
            )

        if policy.authorization_status != AuthorizationStatus.AUTHORIZED.value:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Scope authorization is not AUTHORIZED (current status: {policy.authorization_status}).",
            )

        now = datetime.now(timezone.utc)
        if policy.valid_until:
            valid_until_utc = policy.valid_until if policy.valid_until.tzinfo else policy.valid_until.replace(tzinfo=timezone.utc)
            if now > valid_until_utc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Scope authorization expired on {policy.valid_until.isoformat()}.",
                )

        target_host = (parsed_url.hostname or "").lower()
        target_path = parsed_url.path or "/"

        # Domain check
        allowed_domain = policy.target_domain.lower()
        if target_host != allowed_domain and not target_host.endswith(f".{allowed_domain}"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Target host '{target_host}' does not match authorized scope domain '{policy.target_domain}'.",
            )

        # Excluded paths check
        for excluded in policy.excluded_paths or []:
            if ScopeSafetyService._match_pattern(target_path, excluded):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Path '{target_path}' matches strictly excluded scope pattern '{excluded}'.",
                )

        # Permitted paths check
        permitted = policy.permitted_paths or ["/*"]
        if not any(ScopeSafetyService._match_pattern(target_path, p) for p in permitted):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Path '{target_path}' is outside permitted scope patterns {permitted}.",
            )

        # 4. SSRF Network Guard Validation
        resolver = cls._default_dns_resolver
        try:
            SSRFNetworkGuard.validate_target_url(source_url, resolver=resolver)
        except (SSRFBlockedError, DNSResolutionError) as ssrf_err:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"SSRF validation failed for destination URL: {ssrf_err}",
            ) from ssrf_err

        # 5. Outbound Fetch with Safe Transport and Bounded Redirects
        http_transport = transport or cls._default_transport or SafeTransport(allow_private=False, resolver=resolver)
        curr_url = source_url
        redirect_hops = 0
        max_redirects = 3
        max_size_bytes = 10 * 1024 * 1024  # 10 MB limit

        try:
            async with httpx.AsyncClient(
                transport=http_transport,
                follow_redirects=False,
                timeout=10.0,
            ) as client:
                while True:
                    resp = await client.get(
                        curr_url,
                        headers={"User-Agent": "PHANTOM-X-Discovery/2.0", "Accept": "*/*"},
                    )

                    if resp.is_redirect:
                        redirect_hops += 1
                        if redirect_hops > max_redirects:
                            raise HTTPException(
                                status_code=status.HTTP_400_BAD_REQUEST,
                                detail=f"Exceeded maximum allowed redirect hops ({max_redirects}).",
                            )

                        loc = resp.headers.get("location")
                        if not loc:
                            raise HTTPException(
                                status_code=status.HTTP_400_BAD_REQUEST,
                                detail="Redirect response missing location header.",
                            )

                        next_url = urljoin(curr_url, loc)
                        # Re-validate redirect target against SSRF and Scope
                        try:
                            SSRFNetworkGuard.validate_target_url(next_url, resolver=resolver)
                        except (SSRFBlockedError, DNSResolutionError) as redirect_ssrf:
                            raise HTTPException(
                                status_code=status.HTTP_400_BAD_REQUEST,
                                detail=f"Redirect destination rejected by SSRF guard: {redirect_ssrf}",
                            ) from redirect_ssrf

                        parsed_next = urlparse(next_url)
                        next_host = (parsed_next.hostname or "").lower()
                        if next_host != allowed_domain and not next_host.endswith(f".{allowed_domain}"):
                            raise HTTPException(
                                status_code=status.HTTP_400_BAD_REQUEST,
                                detail=f"Redirect destination domain '{next_host}' is outside authorized scope domain '{policy.target_domain}'.",
                            )

                        curr_url = next_url
                        continue

                    # Terminal response
                    if resp.status_code >= 400:
                        raise HTTPException(
                            status_code=status.HTTP_400_BAD_REQUEST,
                            detail=f"Remote specification retrieval returned HTTP {resp.status_code}.",
                        )

                    content_bytes = resp.content
                    if len(content_bytes) > max_size_bytes:
                        raise HTTPException(
                            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            detail="Fetched specification exceeds 10MB size limit.",
                        )
                    break

        except HTTPException:
            raise
        except Exception as net_err:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Network error fetching remote specification: {net_err}",
            ) from net_err

        # 6. Parse and Ingest Fetched Content
        return await cls.ingest_specification(
            db=db,
            current_user=current_user,
            application_id=application_id,
            raw_content=content_bytes,
            environment_id=environment_id,
            spec_type=spec_type,
            source_url=source_url,
        )

    @classmethod
    async def trigger_crawl(
        cls,
        db: AsyncSession,
        current_user: User,
        application_id: uuid.UUID,
        environment_id: Optional[uuid.UUID] = None,
        seed_paths: Optional[List[str]] = None,
        max_requests: int = 100,
        max_redirects: int = 3,
        timeout_seconds: float = 5.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> DiscoveryCrawlResponse:
        """
        Coordinates runtime endpoint discovery invocation with tenant isolation
        and error mapping.
        """
        # 1. Verify Application Ownership
        app_res = await db.execute(
            select(Application).where(
                Application.id == application_id,
                Application.organization_id == current_user.organization_id,
            )
        )
        app_obj = app_res.scalars().first()
        if not app_obj:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Application not found",
            )

        if app_obj.is_archived:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot run discovery on an archived application",
            )

        # 2. Verify Environment if provided
        if environment_id:
            env_res = await db.execute(
                select(ApplicationEnvironment).where(
                    ApplicationEnvironment.id == environment_id,
                    ApplicationEnvironment.application_id == application_id,
                )
            )
            if not env_res.scalars().first():
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Environment {environment_id} does not belong to application {application_id}",
                )

        # 3. Configure Discovery Run
        config = DiscoveryJobConfig(
            max_requests=max_requests,
            max_redirects=max_redirects,
            timeout_seconds=timeout_seconds,
        )

        # 4. Execute Controlled Runtime Discovery
        used_transport = transport or cls._default_transport
        used_resolver = cls._default_dns_resolver
        try:
            job_result = await RuntimeDiscoveryService.run_discovery(
                db=db,
                application_id=application_id,
                organization_id=current_user.organization_id,
                environment_id=environment_id,
                seed_paths=seed_paths,
                config=config,
                transport=used_transport,
                dns_resolver=used_resolver,
            )
        except ValueError as err:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(err),
            ) from err

        # 5. Register Job in Memory Registry for Status Lookups
        cls.register_job(current_user.organization_id, job_result)

        return DiscoveryCrawlResponse(
            job_id=job_result.job_id,
            status=job_result.status.value,
            application_id=job_result.application_id,
            environment_id=job_result.environment_id,
            request_count=job_result.request_count,
            discovered_endpoint_count=job_result.discovered_endpoint_count,
            blocked_request_count=job_result.blocked_request_count,
            error_count=job_result.error_count,
            started_at=job_result.started_at,
            completed_at=job_result.completed_at,
            scope_rejections=[
                {
                    "url": r.url,
                    "method": r.method,
                    "violation_category": r.violation_category,
                    "reason": r.reason,
                    "timestamp": r.timestamp.isoformat(),
                }
                for r in job_result.scope_rejections
            ],
        )
