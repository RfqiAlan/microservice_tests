"""
test_auth.py - Pengujian Alur Autentikasi (Register / Login)
Nomor 2 dari tugas | Total: 13 test case
"""
import pytest
from httpx import AsyncClient

pytestmark = pytest.mark.asyncio


@pytest.mark.auth
class TestRegister:
    """TC-AUTH-01 s.d. TC-AUTH-05 — POST /auth/register"""

    async def test_register_berhasil(self, async_client: AsyncClient):
        """TC-AUTH-01: Registrasi user baru -> 201 + data user (tanpa password)."""
        resp = await async_client.post(
            "/auth/register",
            json={"username": "rifqi", "email": "rifqi@test.com",
                  "password": "SecurePass123!", "role": "user"},
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["username"] == "rifqi"
        assert data["email"]    == "rifqi@test.com"
        assert data["role"]     == "user"
        assert "id"              in data
        assert "password"        not in data
        assert "hashed_password" not in data

    async def test_register_duplikat_username(self, async_client: AsyncClient):
        """TC-AUTH-02: Duplikat username -> 400."""
        payload = {"username": "dupuser", "email": "first@test.com",
                   "password": "Pass123!", "role": "user"}
        await async_client.post("/auth/register", json=payload)
        resp = await async_client.post(
            "/auth/register",
            json={"username": "dupuser", "email": "second@test.com",
                  "password": "Pass123!", "role": "user"},
        )
        assert resp.status_code == 400
        assert "already" in resp.json()["detail"].lower()

    async def test_register_duplikat_email(self, async_client: AsyncClient):
        """TC-AUTH-03: Duplikat email -> 400."""
        await async_client.post(
            "/auth/register",
            json={"username": "user_a", "email": "sama@test.com",
                  "password": "Pass123!", "role": "user"},
        )
        resp = await async_client.post(
            "/auth/register",
            json={"username": "user_b", "email": "sama@test.com",
                  "password": "Pass123!", "role": "user"},
        )
        assert resp.status_code == 400
        assert "already" in resp.json()["detail"].lower()

    async def test_register_role_admin(self, async_client: AsyncClient):
        """TC-AUTH-04: Registrasi dengan role admin -> role tersimpan benar."""
        resp = await async_client.post(
            "/auth/register",
            json={"username": "superadmin", "email": "admin@test.com",
                  "password": "AdminPass99!", "role": "admin"},
        )
        assert resp.status_code == 201
        assert resp.json()["role"] == "admin"

    async def test_register_default_role_user(self, async_client: AsyncClient):
        """TC-AUTH-05: Tanpa field role -> default 'user'."""
        resp = await async_client.post(
            "/auth/register",
            json={"username": "noroler", "email": "norole@test.com",
                  "password": "DefaultPass99!"},
        )
        assert resp.status_code == 201
        assert resp.json()["role"] == "user"


@pytest.mark.auth
class TestLogin:
    """TC-AUTH-06 s.d. TC-AUTH-09 — POST /auth/login (OAuth2 form)"""

    async def test_login_berhasil(self, async_client: AsyncClient):
        """TC-AUTH-06: Kredensial benar -> 200 + JWT token."""
        await async_client.post(
            "/auth/register",
            json={"username": "loginuser", "email": "login@test.com",
                  "password": "LoginPass99!", "role": "user"},
        )
        resp = await async_client.post(
            "/auth/login",
            data={"username": "loginuser", "password": "LoginPass99!"},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert data["token_type"] == "bearer"
        assert len(data["access_token"]) > 50

    async def test_login_password_salah(self, async_client: AsyncClient):
        """TC-AUTH-07: Password salah -> 401."""
        await async_client.post(
            "/auth/register",
            json={"username": "correctuser", "email": "correct@test.com",
                  "password": "CorrectPass99!", "role": "user"},
        )
        resp = await async_client.post(
            "/auth/login",
            data={"username": "correctuser", "password": "SalahPassword!"},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert resp.status_code == 401

    async def test_login_username_tidak_ada(self, async_client: AsyncClient):
        """TC-AUTH-08: Username tidak terdaftar -> 401."""
        resp = await async_client.post(
            "/auth/login",
            data={"username": "usertidakada", "password": "SomePass99!"},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert resp.status_code == 401

    async def test_login_field_kosong(self, async_client: AsyncClient):
        """TC-AUTH-09: Field kosong -> 401 atau 422."""
        resp = await async_client.post(
            "/auth/login",
            data={"username": "", "password": ""},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert resp.status_code in [401, 422]


@pytest.mark.auth
class TestGetMe:
    """TC-AUTH-10 s.d. TC-AUTH-13 — GET /auth/me"""

    async def test_get_me_dengan_token_valid(
        self, async_client: AsyncClient, user_token: str
    ):
        """TC-AUTH-10: Token valid -> 200 + data user (tanpa hashed_password)."""
        resp = await async_client.get(
            "/auth/me", headers={"Authorization": f"Bearer {user_token}"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert "username"        in data
        assert "email"           in data
        assert "role"            in data
        assert "id"              in data
        assert "hashed_password" not in data
        assert "password"        not in data

    async def test_get_me_tanpa_token(self, async_client: AsyncClient):
        """TC-AUTH-11: Tanpa token -> 401."""
        resp = await async_client.get("/auth/me")
        assert resp.status_code == 401

    async def test_get_me_token_palsu(self, async_client: AsyncClient):
        """TC-AUTH-12: Token palsu/rusak -> 401."""
        resp = await async_client.get(
            "/auth/me",
            headers={"Authorization": "Bearer ini.adalah.token.palsu.tidak.valid"},
        )
        assert resp.status_code == 401

    async def test_get_me_format_non_bearer(self, async_client: AsyncClient):
        """TC-AUTH-13: Skema Basic bukan Bearer -> 401."""
        resp = await async_client.get(
            "/auth/me",
            headers={"Authorization": "Basic dXNlcjpwYXNzd29yZA=="},
        )
        assert resp.status_code == 401