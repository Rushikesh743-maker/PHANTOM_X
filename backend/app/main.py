import time
import logging
import uuid
from typing import Optional
import jwt
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect, status, Depends, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.api.v1.api import api_router
from app.websocket.manager import ws_manager
from app.database.session import get_db
from app.models.user import User

# Configure logging
logging.basicConfig(
    level=logging.INFO if not settings.DEBUG else logging.DEBUG,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("phantom_x")

app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Autonomous Application Security Intelligence — The application that investigates itself.",
    version=settings.VERSION,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
)

# Request timing and tracing middleware
@app.middleware("http")
async def add_process_time_header(request: Request, call_next):
    start_time = time.time()
    try:
        response = await call_next(request)
    except Exception as exc:
        logger.error(f"Unhandled error processing {request.method} {request.url.path}: {exc}", exc_info=True)
        response = JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An internal server error occurred within PHANTOM-X security runtime."},
        )
    process_time = time.time() - start_time
    response.headers["X-Process-Time"] = str(process_time)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


# CORS Middleware - Registered after http middlewares so it forms the outermost layer
# Ensuring all responses (including 4xx/5xx error responses) carry appropriate CORS headers
_cors_origins = list(settings.BACKEND_CORS_ORIGINS)
for _origin in [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
]:
    if _origin not in _cors_origins:
        _cors_origins.append(_origin)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "HEAD"],
    allow_headers=["*"],
    expose_headers=["X-Process-Time"],
)


# Centralized exception handlers
@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    logger.warning(f"Validation error on {request.url.path}: {exc.errors()}")
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": exc.errors(), "body": str(exc.body)},
    )


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
    )


@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled error on {request.url.path}: {str(exc)}", exc_info=True)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal server error occurred within PHANTOM-X security runtime."},
    )


async def _authenticate_ws(websocket: WebSocket, token: Optional[str], db: AsyncSession) -> Optional[User]:
    """Validate JWT token on WebSocket handshake before accepting frames."""
    query_token = token or websocket.query_params.get("token")
    if not query_token:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication required")
        return None
    try:
        payload = jwt.decode(
            query_token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM]
        )
        user_id = payload.get("sub")
        if not user_id:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Invalid credentials")
            return None
        user_uuid = uuid.UUID(str(user_id))
        result = await db.execute(select(User).where(User.id == user_uuid))
        user = result.scalars().first()
        if not user or not user.is_active:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="User unauthorized or inactive")
            return None
        return user
    except Exception:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Could not validate credentials")
        return None


# WebSocket Endpoints
@app.websocket("/api/v1/ws/live")
async def websocket_global_feed(
    websocket: WebSocket,
    token: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db)
):
    user = await _authenticate_ws(websocket, token, db)
    if not user:
        return

    await ws_manager.connect_global(websocket)
    try:
        await websocket.send_json({
            "event": "WS_AUTHENTICATED",
            "operator": user.email
        })
        while True:
            # Echo or heartbeat
            data = await websocket.receive_text()
            await websocket.send_json({"event": "PONG", "payload": data})
    except WebSocketDisconnect:
        ws_manager.disconnect_global(websocket)


@app.websocket("/api/v1/ws/{scan_id}")
async def websocket_scan_telemetry(
    websocket: WebSocket,
    scan_id: str,
    token: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db)
):
    user = await _authenticate_ws(websocket, token, db)
    if not user:
        return

    # Verify scan existence and organization ownership
    try:
        scan_uuid = uuid.UUID(scan_id)
        scan_res = await db.execute(
            select(Scan).where(
                Scan.id == scan_uuid,
                Scan.organization_id == user.organization_id,
            )
        )
        scan_obj = scan_res.scalars().first()
        if not scan_obj:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Scan not found or tenant unauthorized")
            return
    except Exception:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Invalid scan identifier")
        return

    await ws_manager.connect_scan(scan_id, websocket)
    try:
        await websocket.send_json({
            "event": "WS_AUTHENTICATED",
            "scan_id": scan_id,
            "operator": user.email
        })
        while True:
            data = await websocket.receive_text()
            await websocket.send_json({
                "scan_id": scan_id,
                "event": "HEARTBEAT_ACK",
                "received": data
            })
    except WebSocketDisconnect:
        ws_manager.disconnect_scan(scan_id, websocket)


# Root health endpoint
@app.get("/health", tags=["Health"])
async def root_health():
    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "tagline": "Discover. Understand. Challenge. Prove. Protect.",
        "version": settings.VERSION,
    }


# Mount API V1
app.include_router(api_router, prefix=settings.API_V1_STR)

