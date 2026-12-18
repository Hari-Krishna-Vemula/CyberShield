from fastapi import FastAPI, Depends
from sqlalchemy import text
from fastapi.middleware.cors import CORSMiddleware
from fastapi import HTTPException
from slowapi.errors import RateLimitExceeded
from slowapi import _rate_limit_exceeded_handler

from backend.rate_limiter import limiter

from backend.database import engine, Base
from backend import models
from backend import audit_api
from backend import ids
from backend import ml_ids
from backend import dnn_ids
from backend import dlp_api
from backend import analytics_api
from backend import alerts_api
from backend import correlation_engine

from backend import auth
from backend import settings_api

from backend.auth import get_current_user


app = FastAPI(
    title="CyberShield API",
    description="Deep Learning-Based Intrusion Detection and Data Leak Prevention System",
    version="1.0.0"
)

# -----------------------------
# Rate Limiting Configuration
# -----------------------------

app.state.limiter = limiter

app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler
)

# -----------------------------
# CORS Configuration
# -----------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=[
        "GET",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "OPTIONS",
    ],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "Accept",
    ],
)


# -----------------------------
# Protected Security APIs
# -----------------------------

protected_dependencies = [
    Depends(get_current_user)
]

app.include_router(
    ids.router,
    dependencies=protected_dependencies
)

app.include_router(
    ml_ids.router,
    dependencies=protected_dependencies
)

app.include_router(
    dnn_ids.router,
    dependencies=protected_dependencies
)

app.include_router(
    dlp_api.router,
    dependencies=protected_dependencies
)

app.include_router(
    analytics_api.router,
    dependencies=protected_dependencies
)

app.include_router(
    alerts_api.router,
    dependencies=protected_dependencies
)

app.include_router(
    correlation_engine.router,
    dependencies=protected_dependencies
)


# -----------------------------
# Authentication API
# -----------------------------

# Registration and login remain public.
# /me already requires authentication.

app.include_router(auth.router)

# Register Security Audit Logs API
app.include_router(audit_api.router)
# -----------------------------
# User Settings API
# -----------------------------

# Settings endpoints already use get_current_user.

app.include_router(settings_api.router)


# -----------------------------
# Database Tables
# -----------------------------

Base.metadata.create_all(bind=engine)


# -----------------------------
# Public Health Endpoints
# -----------------------------

@app.get("/")
def home():
    return {
        "message": "Welcome to CyberShield Security System",
        "status": "Running"
    }


@app.get("/health")
def health_check():
    return {
        "status": "Healthy",
        "project": "CyberShield"
    }


@app.get("/db-check")
def database_check():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))

        return {
            "status": "Connected",
            "database": "cybershield_db"
        }

    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable."
        )