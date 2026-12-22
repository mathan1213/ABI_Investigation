from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from config import settings
from database import init_db
from models import HealthResponse
from routers.auth import router as auth_router
from routers.admin import router as admin_router
from routers.superadmin import router as superadmin_router
from routers.network import router as network_router
from routers.repo import router as repo_router
from routers.telegram import router as telegram_router
from routers.report import router as report_router
from routers.files import router as files_router
from routers.scans import router as scans_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize database tables and run SQLite column migrations
    init_db()

    yield


app = FastAPI(
    title=settings.APP_NAME,
    description="Cybersecurity inspection backend for normal people. Plain-English account and infrastructure forensics.",
    version="2.0.0",
    docs_url="/docs" if settings.ENVIRONMENT == "development" else None,
    redoc_url="/redoc" if settings.ENVIRONMENT == "development" else None,
    openapi_url="/openapi.json" if settings.ENVIRONMENT == "development" else None,
    lifespan=lifespan,
)

# CORS configuration allowing frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_origin_regex=(r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$"
                        if settings.ENVIRONMENT == "development" else None),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Security Headers Middleware
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response

# Include Routers
app.include_router(auth_router)
app.include_router(admin_router)
app.include_router(superadmin_router)
if settings.live_tools_enabled:
    app.include_router(network_router)
    app.include_router(repo_router)
app.include_router(telegram_router)
app.include_router(report_router)
app.include_router(files_router)
app.include_router(scans_router)


# ---------------------------------------------------------------------------
# Health & Root Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/health", response_model=HealthResponse, tags=["System Health"])
async def health_check() -> HealthResponse:
    """Returns the operational status of the API."""
    return HealthResponse(
        status="ok",
        version="2.0.0",
        environment=settings.ENVIRONMENT,
    )


@app.get("/api/status", tags=["System Health"])
async def get_status_stub():
    """Stub endpoint returning minimal status with zero credentials or setup requirements."""
    return {"status": "ok"}


@app.get("/", tags=["System Health"], include_in_schema=False)
async def root():
    return {
        "service": settings.APP_NAME,
        "tagline": "Find out if you were hacked, and how.",
        "documentation": "/docs",
        "health": "/api/health",
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
