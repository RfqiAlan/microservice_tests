"""
conftest.py - Global Fixtures, FastAPI App, dan In-Memory Database
"""
import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime, timedelta
from jose import jwt, JWTError
from passlib.context import CryptContext
import uuid

# ─── KONFIGURASI ───
SECRET_KEY = "test-secret-key-microservice-2024"
ALGORITHM  = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# ─── IN-MEMORY DATABASE ───
fake_db: dict = {"users": {}, "items": {}}

# ─── UTILITIES ───
pwd_context   = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)

def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

# ─── SCHEMAS ───
class UserCreate(BaseModel):
    username: str
    email: str
    password: str
    role: Optional[str] = "user"

class UserResponse(BaseModel):
    id: str
    username: str
    email: str
    role: str

class ItemCreate(BaseModel):
    title: str
    description: Optional[str] = ""

class ItemUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None

class ItemResponse(BaseModel):
    id: str
    title: str
    description: str
    owner_id: str

class Token(BaseModel):
    access_token: str
    token_type: str

# ─── DEPENDENCIES ───
async def get_current_user(token: str = Depends(oauth2_scheme)) -> dict:
    exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload  = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if username is None:
            raise exc
    except JWTError:
        raise exc
    user = fake_db["users"].get(username)
    if user is None:
        raise exc
    return user

def require_role(*roles: str):
    async def checker(current_user: dict = Depends(get_current_user)) -> dict:
        if current_user["role"] not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Required roles: {list(roles)}. "
                       f"Your role: {current_user['role']}",
            )
        return current_user
    return checker

# ─── FASTAPI APP ───
app = FastAPI(title="Microservice Testing App", version="1.0.0")

# ── Auth Endpoints ──────────────────────────
@app.post("/auth/register", response_model=UserResponse, status_code=201)
async def register(user_data: UserCreate):
    if user_data.username in fake_db["users"]:
        raise HTTPException(400, detail="Username already registered")
    for u in fake_db["users"].values():
        if u["email"] == user_data.email:
            raise HTTPException(400, detail="Email already registered")
    uid  = str(uuid.uuid4())
    user = {
        "id": uid,
        "username": user_data.username,
        "email": user_data.email,
        "hashed_password": get_password_hash(user_data.password),
        "role": user_data.role if user_data.role else "user",
    }
    fake_db["users"][user_data.username] = user
    return UserResponse(id=uid, username=user["username"],
                        email=user["email"], role=user["role"])

@app.post("/auth/login", response_model=Token)
async def login(form_data: OAuth2PasswordRequestForm = Depends()):
    user = fake_db["users"].get(form_data.username)
    if not user or not verify_password(form_data.password, user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = create_access_token({"sub": user["username"], "role": user["role"]})
    return Token(access_token=token, token_type="bearer")

@app.get("/auth/me", response_model=UserResponse)
async def get_me(cu: dict = Depends(get_current_user)):
    return UserResponse(id=cu["id"], username=cu["username"],
                        email=cu["email"], role=cu["role"])

# ── Items CRUD Endpoints ────────────────────
@app.post("/items", response_model=ItemResponse, status_code=201)
async def create_item(item: ItemCreate, cu: dict = Depends(get_current_user)):
    iid = str(uuid.uuid4())
    obj = {"id": iid, "title": item.title,
           "description": item.description or "", "owner_id": cu["id"]}
    fake_db["items"][iid] = obj
    return ItemResponse(**obj)

@app.get("/items", response_model=List[ItemResponse])
async def get_items(cu: dict = Depends(get_current_user)):
    return [ItemResponse(**i) for i in fake_db["items"].values()]

@app.get("/items/{item_id}", response_model=ItemResponse)
async def get_item(item_id: str, cu: dict = Depends(get_current_user)):
    item = fake_db["items"].get(item_id)
    if not item:
        raise HTTPException(404, detail="Item not found")
    return ItemResponse(**item)

@app.put("/items/{item_id}", response_model=ItemResponse)
async def update_item(item_id: str, upd: ItemUpdate,
                      cu: dict = Depends(get_current_user)):
    item = fake_db["items"].get(item_id)
    if not item:
        raise HTTPException(404, detail="Item not found")
    if item["owner_id"] != cu["id"] and cu["role"] != "admin":
        raise HTTPException(403, detail="Not authorized to update this item")
    if upd.title       is not None: item["title"]       = upd.title
    if upd.description is not None: item["description"] = upd.description
    fake_db["items"][item_id] = item
    return ItemResponse(**item)

@app.delete("/items/{item_id}", status_code=204)
async def delete_item(item_id: str, cu: dict = Depends(get_current_user)):
    item = fake_db["items"].get(item_id)
    if not item:
        raise HTTPException(404, detail="Item not found")
    if item["owner_id"] != cu["id"] and cu["role"] != "admin":
        raise HTTPException(403, detail="Not authorized to delete this item")
    del fake_db["items"][item_id]

# ── Admin Endpoints ─────────────────────────
@app.get("/admin/users", response_model=List[UserResponse])
async def get_all_users(cu: dict = Depends(require_role("admin"))):
    return [UserResponse(id=u["id"], username=u["username"],
                         email=u["email"], role=u["role"])
            for u in fake_db["users"].values()]

@app.delete("/admin/users/{username}", status_code=204)
async def delete_user(username: str, cu: dict = Depends(require_role("admin"))):
    if username not in fake_db["users"]:
        raise HTTPException(404, detail=f"User '{username}' not found")
    del fake_db["users"][username]

# ── Moderator Endpoints ─────────────────────
@app.get("/moderator/reports")
async def get_reports(cu: dict = Depends(require_role("admin", "moderator"))):
    return {"reports": [], "message": "Accessible to moderators and admins",
            "accessed_by": cu["username"]}

# ─── PYTEST FIXTURES ───
@pytest.fixture(autouse=True)
def clean_db():
    """Reset database sebelum & sesudah setiap test — isolasi penuh."""
    fake_db["users"].clear()
    fake_db["items"].clear()
    yield
    fake_db["users"].clear()
    fake_db["items"].clear()

@pytest_asyncio.fixture
async def async_client():
    """HTTPX AsyncClient via ASGITransport — tidak perlu server berjalan."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client

async def _register_and_login(client, username, email, password, role) -> str:
    await client.post("/auth/register",
        json={"username": username, "email": email,
              "password": password, "role": role})
    resp = await client.post("/auth/login",
        data={"username": username, "password": password},
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    return resp.json()["access_token"]

@pytest_asyncio.fixture
async def user_token(async_client) -> str:
    return await _register_and_login(
        async_client, "testuser", "user@test.com", "UserPass99!", "user")

@pytest_asyncio.fixture
async def admin_token(async_client) -> str:
    return await _register_and_login(
        async_client, "adminuser", "admin@test.com", "AdminPass99!", "admin")

@pytest_asyncio.fixture
async def moderator_token(async_client) -> str:
    return await _register_and_login(
        async_client, "moduser", "mod@test.com", "ModPass99!", "moderator")

@pytest_asyncio.fixture
async def sample_item(async_client, user_token) -> dict:
    resp = await async_client.post(
        "/items",
        json={"title": "Sample Item", "description": "Deskripsi sample item untuk testing"},
        headers={"Authorization": f"Bearer {user_token}"})
    return resp.json()