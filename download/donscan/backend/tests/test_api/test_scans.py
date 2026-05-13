"""Test Scan API — DonScan"""
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_create_scan(client: AsyncClient, auth_headers: dict):
    """Test creating a new scan."""
    response = await client.post(
        "/api/v1/scans",
        json={"target": "127.0.0.1", "scan_type": "quick"},
        headers=auth_headers,
    )
    assert response.status_code in [201, 200]
    data = response.json()
    assert data["success"] is True
    assert data["data"]["target"] == "127.0.0.1"


@pytest.mark.asyncio
async def test_list_scans(client: AsyncClient, auth_headers: dict):
    """Test listing scans."""
    response = await client.get("/api/v1/scans", headers=auth_headers)
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert "items" in data["data"]


@pytest.mark.asyncio
async def test_invalid_target(client: AsyncClient, auth_headers: dict):
    """Test scan with invalid target."""
    response = await client.post(
        "/api/v1/scans",
        json={"target": "", "scan_type": "quick"},
        headers=auth_headers,
    )
    assert response.status_code in [400, 422]
