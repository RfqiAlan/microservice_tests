"""
test_crud.py - Pengujian Endpoint CRUD Items
Nomor 1 dari tugas | Total: 20 test case
"""
import pytest
from httpx import AsyncClient

pytestmark = pytest.mark.asyncio


@pytest.mark.crud
class TestCreateItem:
    """TC-CRUD-01 s.d. TC-CRUD-05 — POST /items"""

    async def test_create_item_berhasil(
        self, async_client: AsyncClient, user_token: str
    ):
        """TC-CRUD-01: Buat item berhasil -> 201 + data lengkap."""
        resp = await async_client.post(
            "/items",
            json={"title": "Produk Pertama",
                  "description": "Ini produk pertama yang dibuat"},
            headers={"Authorization": f"Bearer {user_token}"},
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["title"]       == "Produk Pertama"
        assert data["description"] == "Ini produk pertama yang dibuat"
        assert "id"       in data
        assert "owner_id" in data

    async def test_create_item_tanpa_deskripsi(
        self, async_client: AsyncClient, user_token: str
    ):
        """TC-CRUD-02: Buat item tanpa description -> description default ""."""
        resp = await async_client.post(
            "/items",
            json={"title": "Item Tanpa Deskripsi"},
            headers={"Authorization": f"Bearer {user_token}"},
        )
        assert resp.status_code == 201
        assert resp.json()["description"] == ""

    async def test_create_item_tanpa_autentikasi(self, async_client: AsyncClient):
        """TC-CRUD-03: Tanpa token -> 401."""
        resp = await async_client.post("/items", json={"title": "Tanpa Auth"})
        assert resp.status_code == 401

    async def test_create_item_tanpa_title(
        self, async_client: AsyncClient, user_token: str
    ):
        """TC-CRUD-04: Tanpa field title (wajib) -> 422."""
        resp = await async_client.post(
            "/items",
            json={"description": "Hanya deskripsi"},
            headers={"Authorization": f"Bearer {user_token}"},
        )
        assert resp.status_code == 422

    async def test_create_item_dua_user_owner_berbeda(
        self, async_client: AsyncClient, user_token: str, admin_token: str
    ):
        """TC-CRUD-05: Dua user buat item -> owner_id berbeda."""
        r1 = await async_client.post(
            "/items", json={"title": "Item User"},
            headers={"Authorization": f"Bearer {user_token}"})
        r2 = await async_client.post(
            "/items", json={"title": "Item Admin"},
            headers={"Authorization": f"Bearer {admin_token}"})
        assert r1.status_code == 201
        assert r2.status_code == 201
        assert r1.json()["owner_id"] != r2.json()["owner_id"]


@pytest.mark.crud
class TestReadItem:
    """TC-CRUD-06 s.d. TC-CRUD-10 — GET /items & GET /items/{id}"""

    async def test_get_semua_items(
        self, async_client: AsyncClient, user_token: str, sample_item: dict
    ):
        """TC-CRUD-06: GET /items -> list array dengan minimal 1 item."""
        resp = await async_client.get(
            "/items", headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)
        assert len(resp.json()) >= 1

    async def test_get_items_tanpa_token(self, async_client: AsyncClient):
        """TC-CRUD-07: GET /items tanpa token -> 401."""
        resp = await async_client.get("/items")
        assert resp.status_code == 401

    async def test_get_item_by_id_valid(
        self, async_client: AsyncClient, user_token: str, sample_item: dict
    ):
        """TC-CRUD-08: GET /items/{id} valid -> data tepat."""
        item_id = sample_item["id"]
        resp = await async_client.get(
            f"/items/{item_id}",
            headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["id"]       == item_id
        assert data["title"]    == sample_item["title"]
        assert data["owner_id"] == sample_item["owner_id"]

    async def test_get_item_id_tidak_ada(
        self, async_client: AsyncClient, user_token: str
    ):
        """TC-CRUD-09: GET /items/{id} tidak ada -> 404."""
        resp = await async_client.get(
            "/items/00000000-0000-0000-0000-000000000000",
            headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 404

    async def test_get_item_id_format_tidak_valid(
        self, async_client: AsyncClient, user_token: str
    ):
        """TC-CRUD-10: GET /items/{id} format tidak valid -> 404 atau 422."""
        resp = await async_client.get(
            "/items/bukan-id-valid-sama-sekali",
            headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code in [404, 422]


@pytest.mark.crud
class TestUpdateItem:
    """TC-CRUD-11 s.d. TC-CRUD-15 — PUT /items/{id}"""

    async def test_pemilik_update_item_sendiri(
        self, async_client: AsyncClient, user_token: str, sample_item: dict
    ):
        """TC-CRUD-11: Pemilik update sendiri -> 200 + data terbarui."""
        item_id = sample_item["id"]
        resp = await async_client.put(
            f"/items/{item_id}",
            json={"title": "Judul Diperbarui", "description": "Deskripsi baru"},
            headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 200
        assert resp.json()["title"]       == "Judul Diperbarui"
        assert resp.json()["description"] == "Deskripsi baru"

    async def test_partial_update_hanya_title(
        self, async_client: AsyncClient, user_token: str, sample_item: dict
    ):
        """TC-CRUD-12: Partial update title -> description tidak berubah."""
        item_id              = sample_item["id"]
        original_description = sample_item["description"]
        resp = await async_client.put(
            f"/items/{item_id}",
            json={"title": "Hanya Title Berubah"},
            headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 200
        assert resp.json()["title"]       == "Hanya Title Berubah"
        assert resp.json()["description"] == original_description

    async def test_user_lain_tidak_bisa_update(
        self, async_client: AsyncClient, moderator_token: str, sample_item: dict
    ):
        """TC-CRUD-13: User lain (bukan owner, bukan admin) -> 403."""
        resp = await async_client.put(
            f"/items/{sample_item['id']}",
            json={"title": "Coba Update Ilegal"},
            headers={"Authorization": f"Bearer {moderator_token}"})
        assert resp.status_code == 403

    async def test_update_item_tidak_ada(
        self, async_client: AsyncClient, user_token: str
    ):
        """TC-CRUD-14: Update ID tidak ada -> 404."""
        resp = await async_client.put(
            "/items/00000000-dead-beef-cafe-000000000000",
            json={"title": "Update Gagal"},
            headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 404

    async def test_admin_bisa_update_item_user(
        self, async_client: AsyncClient, admin_token: str, sample_item: dict
    ):
        """TC-CRUD-15: Admin update item milik siapapun -> 200."""
        resp = await async_client.put(
            f"/items/{sample_item['id']}",
            json={"title": "Admin Override Title"},
            headers={"Authorization": f"Bearer {admin_token}"})
        assert resp.status_code == 200
        assert resp.json()["title"] == "Admin Override Title"


@pytest.mark.crud
class TestDeleteItem:
    """TC-CRUD-16 s.d. TC-CRUD-20 — DELETE /items/{id}"""

    async def test_pemilik_hapus_item_sendiri(
        self, async_client: AsyncClient, user_token: str, sample_item: dict
    ):
        """TC-CRUD-16: Pemilik hapus sendiri -> 204. GET setelah -> 404."""
        item_id = sample_item["id"]
        resp = await async_client.delete(
            f"/items/{item_id}",
            headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 204
        get_resp = await async_client.get(
            f"/items/{item_id}",
            headers={"Authorization": f"Bearer {user_token}"})
        assert get_resp.status_code == 404

    async def test_hapus_item_tanpa_token(
        self, async_client: AsyncClient, sample_item: dict
    ):
        """TC-CRUD-17: Hapus tanpa token -> 401."""
        resp = await async_client.delete(f"/items/{sample_item['id']}")
        assert resp.status_code == 401

    async def test_user_lain_tidak_bisa_hapus(
        self, async_client: AsyncClient, moderator_token: str, sample_item: dict
    ):
        """TC-CRUD-18: User lain (bukan owner, bukan admin) hapus -> 403."""
        resp = await async_client.delete(
            f"/items/{sample_item['id']}",
            headers={"Authorization": f"Bearer {moderator_token}"})
        assert resp.status_code == 403

    async def test_hapus_item_tidak_ada(
        self, async_client: AsyncClient, user_token: str
    ):
        """TC-CRUD-19: Hapus ID tidak ada -> 404."""
        resp = await async_client.delete(
            "/items/00000000-0000-0000-0000-999999999999",
            headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 404

    async def test_admin_hapus_item_siapapun(
        self, async_client: AsyncClient, admin_token: str, sample_item: dict
    ):
        """TC-CRUD-20: Admin hapus item milik siapapun -> 204."""
        resp = await async_client.delete(
            f"/items/{sample_item['id']}",
            headers={"Authorization": f"Bearer {admin_token}"})
        assert resp.status_code == 204