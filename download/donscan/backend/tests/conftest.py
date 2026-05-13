"""
DonScan — Test Configuration

Pytest fixtures for async test client, test database, and test users.

Built by Cysec Don | cysecdon@gmail.com
"""

import asyncio
import pytest
from httpx import AsyncClient, ASGITransport


@pytest.fixture(scope="session")
def event_loop():
    """Create an instance of the default event loop for the test session."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
async def client():
    """Async test client for the FastAPI application."""
    from app.main import app
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest.fixture
async def auth_token(client: AsyncClient) -> str:
    """Get a JWT token for an authenticated test user."""
    # Register a test user
    await client.post("/api/v1/auth/register", json={
        "username": "testuser",
        "email": "test@donscan.io",
        "password": "TestPass123!",
    })

    # Login
    response = await client.post("/api/v1/auth/login", json={
        "username": "testuser",
        "password": "TestPass123!",
    })
    data = response.json()
    return data.get("data", {}).get("access_token", "")


@pytest.fixture
def auth_headers(auth_token: str) -> dict:
    """Get authorization headers with Bearer token."""
    return {"Authorization": f"Bearer {auth_token}"}
