"""Test Vulnerability API — DonScan"""
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_list_vulnerabilities(client: AsyncClient, auth_headers: dict):
    """Test listing vulnerabilities."""
    response = await client.get("/api/v1/vulnerabilities", headers=auth_headers)
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True


@pytest.mark.asyncio
async def test_vulnerability_stats(client: AsyncClient, auth_headers: dict):
    """Test vulnerability statistics."""
    response = await client.get("/api/v1/vulnerabilities/stats", headers=auth_headers)
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert "total" in data["data"]


@pytest.mark.asyncio
async def test_search_vulnerabilities(client: AsyncClient, auth_headers: dict):
    """Test vulnerability search."""
    response = await client.get(
        "/api/v1/vulnerabilities/search?q=apache",
        headers=auth_headers,
    )
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
