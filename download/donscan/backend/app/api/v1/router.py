"""
DonScan — V1 API Router

Aggregates all V1 API endpoints.

Built by Cysec Don | cysecdon@gmail.com
"""

from fastapi import APIRouter

from app.api.v1.auth import router as auth_router
from app.api.v1.scans import router as scans_router
from app.api.v1.assets import router as assets_router
from app.api.v1.vulns import router as vulns_router
from app.api.v1.reports import router as reports_router
from app.api.v1.system import router as system_router

api_router = APIRouter()

api_router.include_router(auth_router, prefix="/auth", tags=["Authentication"])
api_router.include_router(scans_router, prefix="/scans", tags=["Scans"])
api_router.include_router(assets_router, prefix="/assets", tags=["Assets"])
api_router.include_router(vulns_router, prefix="/vulnerabilities", tags=["Vulnerabilities"])
api_router.include_router(reports_router, prefix="/reports", tags=["Reports"])
api_router.include_router(system_router, prefix="/system", tags=["System"])
