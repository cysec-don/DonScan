"""
DonScan — System API Tests

Built by Cysec Don | cysecdon@gmail.com
"""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_health_check(client: AsyncClient):
    """Test the system health check endpoint."""
    response = await client.get("/api/v1/system/health")
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert data["data"]["status"] == "ok"
    assert data["meta"]["creator"] == "Cysec Don"
    assert data["meta"]["contact"] == "cysecdon@gmail.com"


@pytest.mark.asyncio
async def test_banner_endpoint(client: AsyncClient):
    """Test the banner endpoint returns creator credit."""
    response = await client.get("/api/v1/system/banner")
    assert response.status_code == 200
    data = response.json()
    assert "DonScan" in data["data"]["banner"]
    assert "Cysec Don" in data["data"]["banner"]
    assert "cysecdon@gmail.com" in data["data"]["banner"]


@pytest.mark.asyncio
async def test_version_endpoint(client: AsyncClient):
    """Test the version endpoint."""
    response = await client.get("/api/v1/system/version")
    assert response.status_code == 200
    data = response.json()
    assert data["data"]["application"] == "DonScan"
    assert data["data"]["api_version"] == "v1"
