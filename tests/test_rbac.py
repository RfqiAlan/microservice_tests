"""
test_rbac.py - Pengujian RBAC (Access Denied)
Nomor 3 dari tugas | Total: 17 test case
"""
import pytest
from httpx import AsyncClient

pytestmark = pytest.mark.asyncio


@pytest.mark.rbac
class TestAdminOnly:
    """TC-RBAC-01 s.d. TC-RBAC-07 — Endpoint khusus admin."""

    async def test_admin_get_semua_users(
        self, async_client: AsyncClient, admin_token: str
    ):
        """TC-RBAC-01: Admin GET /admin/users -> 200."""
        resp = await async_client.get(
            "/admin/users", headers={"Authorization": f"Bearer {admin_token}"})
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    async def test_user_biasa_tidak_bisa_akses_admin(
        self, async_client: AsyncClient, user_token: str
    ):
        """TC-RBAC-02: User biasa GET /admin/users -> 403 ACCESS DENIED."""
        resp = await async_client.get(
            "/admin/users", headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 403

    async def test_moderator_tidak_bisa_akses_admin(
        self, async_client: AsyncClient, moderator_token: str
    ):
        """TC-RBAC-03: Moderator GET /admin/users -> 403 ACCESS DENIED."""
        resp = await async_client.get(
            "/admin/users", headers={"Authorization": f"Bearer {moderator_token}"})
        assert resp.status_code == 403

    async def test_tanpa_token_admin_endpoint(self, async_client: AsyncClient):
        """TC-RBAC-04: Tanpa token GET /admin/users -> 401."""
        resp = await async_client.get("/admin/users")
        assert resp.status_code == 401

    async def test_admin_hapus_user_berhasil(
        self, async_client: AsyncClient, admin_token: str
    ):
        """TC-RBAC-05: Admin hapus user -> 204."""
        await async_client.post(
            "/auth/register",
            json={"username": "akandihapus", "email": "hapus@test.com",
                  "password": "HapusAku99!", "role": "user"})
        resp = await async_client.delete(
            "/admin/users/akandihapus",
            headers={"Authorization": f"Bearer {admin_token}"})
        assert resp.status_code == 204

    async def test_user_biasa_tidak_bisa_hapus_user(
        self, async_client: AsyncClient, user_token: str
    ):
        """TC-RBAC-06: User biasa DELETE /admin/users -> 403."""
        resp = await async_client.delete(
            "/admin/users/targetuser",
            headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 403

    async def test_admin_hapus_user_tidak_ada(
        self, async_client: AsyncClient, admin_token: str
    ):
        """TC-RBAC-07: Admin hapus user tidak ada -> 404."""
        resp = await async_client.delete(
            "/admin/users/useryangtidakpernahahda",
            headers={"Authorization": f"Bearer {admin_token}"})
        assert resp.status_code == 404


@pytest.mark.rbac
class TestModeratorAccess:
    """TC-RBAC-08 s.d. TC-RBAC-11 — Endpoint moderator + admin."""

    async def test_admin_bisa_akses_moderator_endpoint(
        self, async_client: AsyncClient, admin_token: str
    ):
        """TC-RBAC-08: Admin GET /moderator/reports -> 200."""
        resp = await async_client.get(
            "/moderator/reports",
            headers={"Authorization": f"Bearer {admin_token}"})
        assert resp.status_code == 200

    async def test_moderator_akses_endpoint_sendiri(
        self, async_client: AsyncClient, moderator_token: str
    ):
        """TC-RBAC-09: Moderator GET /moderator/reports -> 200."""
        resp = await async_client.get(
            "/moderator/reports",
            headers={"Authorization": f"Bearer {moderator_token}"})
        assert resp.status_code == 200

    async def test_user_biasa_tidak_bisa_akses_moderator(
        self, async_client: AsyncClient, user_token: str
    ):
        """TC-RBAC-10: User biasa GET /moderator/reports -> 403 ACCESS DENIED."""
        resp = await async_client.get(
            "/moderator/reports",
            headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 403

    async def test_tanpa_token_moderator_endpoint(self, async_client: AsyncClient):
        """TC-RBAC-11: Tanpa token GET /moderator/reports -> 401."""
        resp = await async_client.get("/moderator/reports")
        assert resp.status_code == 401


@pytest.mark.rbac
class TestRoleHierarchy:
    """TC-RBAC-12 s.d. TC-RBAC-15 — Hierarki hak akses tiap role."""

    async def test_admin_punya_akses_ke_semua_endpoint(
        self, async_client: AsyncClient, admin_token: str
    ):
        """TC-RBAC-12: Admin bisa akses SEMUA level endpoint."""
        h = {"Authorization": f"Bearer {admin_token}"}
        assert (await async_client.get("/admin/users",        headers=h)).status_code == 200
        assert (await async_client.get("/moderator/reports",  headers=h)).status_code == 200
        assert (await async_client.get("/items",              headers=h)).status_code == 200
        assert (await async_client.get("/auth/me",            headers=h)).status_code == 200

    async def test_user_biasa_hanya_akses_endpoint_umum(
        self, async_client: AsyncClient, user_token: str
    ):
        """TC-RBAC-13: User hanya akses endpoint umum, admin/mod ditolak."""
        h = {"Authorization": f"Bearer {user_token}"}
        assert (await async_client.get("/items",             headers=h)).status_code == 200
        assert (await async_client.get("/auth/me",           headers=h)).status_code == 200
        assert (await async_client.get("/admin/users",       headers=h)).status_code == 403
        assert (await async_client.get("/moderator/reports", headers=h)).status_code == 403

    async def test_moderator_tidak_bisa_admin_endpoint(
        self, async_client: AsyncClient, moderator_token: str
    ):
        """TC-RBAC-14: Moderator boleh /moderator, tidak boleh /admin."""
        h = {"Authorization": f"Bearer {moderator_token}"}
        assert (await async_client.get("/moderator/reports", headers=h)).status_code == 200
        assert (await async_client.get("/admin/users",       headers=h)).status_code == 403

    async def test_semua_crud_items_butuh_autentikasi(self, async_client: AsyncClient):
        """TC-RBAC-15: Semua operasi CRUD /items tanpa token -> 401."""
        assert (await async_client.get("/items")).status_code                              == 401
        assert (await async_client.post("/items", json={"title":"t"})).status_code        == 401
        assert (await async_client.get("/items/some-id")).status_code                     == 401
        assert (await async_client.put("/items/some-id", json={"title":"t"})).status_code == 401
        assert (await async_client.delete("/items/some-id")).status_code                  == 401


@pytest.mark.rbac
class TestRBACErrorMessages:
    """TC-RBAC-16 s.d. TC-RBAC-17 — Format response error 403."""

    async def test_response_403_berisi_pesan_informatif(
        self, async_client: AsyncClient, user_token: str
    ):
        """TC-RBAC-16: Response 403 harus berisi field 'detail' yang tidak kosong."""
        resp = await async_client.get(
            "/admin/users", headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 403
        data = resp.json()
        assert "detail" in data
        assert data["detail"]
        assert len(str(data["detail"])) > 5

    async def test_response_403_berformat_json_valid(
        self, async_client: AsyncClient, user_token: str
    ):
        """TC-RBAC-17: Response 403 berformat JSON valid dengan Content-Type benar."""
        resp = await async_client.get(
            "/admin/users", headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 403
        assert "application/json" in resp.headers.get("content-type", "")
        assert isinstance(resp.json(), dict)
        assert "detail" in resp.json()