import datetime
import pytest
from jose import jwt
from sqlalchemy import select

from app.core.config import settings
from app.core.security import decode_access_token, verify_password
from app.models.models import User
from app.routers.auth import USER_COLORS
from app.schemas.auth import AuthResponse, UserResponse


async def register_user(
    client,
    *,
    name: str = "Alice Example",
    email: str = "alice@example.com",
    password: str = "secret123",
):
    return await client.post(
        "/api/auth/register",
        json={"name": name, "email": email, "password": password},
    )


class TestRegister:
    async def test_register_success(self, client, db_session):
        res = await register_user(
            client,
            name="  Alice Example  ",
            email="  Alice@Example.COM ",
            password="secret123",
        )
        assert res.status_code == 201

        data = res.json()
        parsed = AuthResponse.model_validate(data)
        assert parsed.user.email == "alice@example.com"
        assert parsed.user.name == "Alice Example"
        assert parsed.user.color in USER_COLORS
        assert "password" not in data["user"]

        assert decode_access_token(parsed.token) == parsed.user.id
        assert res.cookies.get(settings.AUTH_COOKIE_NAME) == parsed.token

        set_cookie = res.headers.get("set-cookie", "").lower()
        assert "httponly" in set_cookie
        assert "samesite=lax" in set_cookie

        result = await db_session.execute(select(User).where(User.id == parsed.user.id))
        db_user = result.scalars().first()
        assert db_user is not None
        assert db_user.email == "alice@example.com"
        assert db_user.password != "secret123"
        assert verify_password("secret123", db_user.password)

    async def test_register_duplicate_email(self, client):
        first = await register_user(client, email="dup@example.com")
        assert first.status_code == 201

        second = await register_user(client, email="dup@example.com")
        assert second.status_code == 409
        assert second.json() == {"error": "Email already registered"}

    async def test_register_duplicate_email_case_insensitive(self, client):
        first = await register_user(client, email="alice@example.com")
        assert first.status_code == 201

        second = await register_user(client, email="Alice@Example.COM")
        assert second.status_code == 409
        assert second.json() == {"error": "Email already registered"}

    @pytest.mark.parametrize(
        "payload",
        [
            {"name": "Alice", "email": "not-an-email", "password": "secret123"},
            {"name": "Alice", "email": "alice@example.com", "password": "short"},
            {"name": "A", "email": "alice@example.com", "password": "secret123"},
            {"name": "A" * 51, "email": "alice@example.com", "password": "secret123"},
            {"name": "Alice", "password": "secret123"},
            {"name": "Alice", "email": "alice@example.com"},
            {"email": "alice@example.com", "password": "secret123"},
            {},
        ],
    )
    async def test_register_malformed_input(self, client, payload):
        res = await client.post("/api/auth/register", json=payload)
        assert res.status_code == 400
        body = res.json()
        assert body["error"] == "Validation failed"
        assert isinstance(body["details"], list) and len(body["details"]) > 0
        for item in body["details"]:
            assert "path" in item and "message" in item


class TestLogin:
    async def test_login_success(self, client):
        reg = await register_user(client, email="bob@example.com", password="password123")
        assert reg.status_code == 201
        registered = reg.json()

        client.cookies.clear()
        res = await client.post(
            "/api/auth/login",
            json={"email": "bob@example.com", "password": "password123"},
        )
        assert res.status_code == 200

        data = res.json()
        parsed = AuthResponse.model_validate(data)
        assert parsed.user.id == registered["user"]["id"]
        assert parsed.user.email == "bob@example.com"
        assert "password" not in data["user"]
        assert decode_access_token(parsed.token) == parsed.user.id
        assert res.cookies.get(settings.AUTH_COOKIE_NAME) == parsed.token

    async def test_login_case_insensitive_email(self, client):
        reg = await register_user(client, email="carol@example.com", password="password123")
        assert reg.status_code == 201

        client.cookies.clear()
        res = await client.post(
            "/api/auth/login",
            json={"email": "  Carol@Example.COM ", "password": "password123"},
        )
        assert res.status_code == 200
        AuthResponse.model_validate(res.json())

    async def test_login_wrong_password(self, client):
        reg = await register_user(client, email="dave@example.com", password="password123")
        assert reg.status_code == 201

        client.cookies.clear()
        res = await client.post(
            "/api/auth/login",
            json={"email": "dave@example.com", "password": "wrongpassword"},
        )
        assert res.status_code == 401
        assert res.json() == {"error": "Invalid credentials"}
        assert settings.AUTH_COOKIE_NAME not in res.cookies

    async def test_login_nonexistent_email(self, client):
        res = await client.post(
            "/api/auth/login",
            json={"email": "nobody@example.com", "password": "password123"},
        )
        assert res.status_code == 401
        assert res.json() == {"error": "Invalid credentials"}

    @pytest.mark.parametrize(
        "payload",
        [
            {"email": "not-an-email", "password": "password123"},
            {"email": "user@example.com"},
            {"password": "password123"},
            {},
        ],
    )
    async def test_login_malformed_input(self, client, payload):
        res = await client.post("/api/auth/login", json=payload)
        assert res.status_code == 400
        body = res.json()
        assert body["error"] == "Validation failed"
        assert isinstance(body["details"], list) and len(body["details"]) > 0
        for item in body["details"]:
            assert "path" in item and "message" in item


class TestMe:
    async def test_me_with_bearer_token(self, client):
        reg = await register_user(client, email="eve@example.com", password="password123")
        assert reg.status_code == 201
        reg_data = reg.json()

        client.cookies.clear()
        res = await client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {reg_data['token']}"},
        )
        assert res.status_code == 200

        body = res.json()
        assert "password" not in body["user"]
        user = UserResponse.model_validate(body["user"])
        assert user.id == reg_data["user"]["id"]
        assert user.email == reg_data["user"]["email"]
        assert user.name == reg_data["user"]["name"]
        assert user.color == reg_data["user"]["color"]

    async def test_me_with_cookie(self, client):
        reg = await register_user(client, email="frank@example.com", password="password123")
        assert reg.status_code == 201
        reg_data = reg.json()

        res = await client.get("/api/auth/me")
        assert res.status_code == 200
        user = UserResponse.model_validate(res.json()["user"])
        assert user.id == reg_data["user"]["id"]

    async def test_me_missing_token(self, client):
        res = await client.get("/api/auth/me")
        assert res.status_code == 401
        assert res.json() == {"error": "No token provided"}

    async def test_me_invalid_token(self, client):
        res = await client.get(
            "/api/auth/me",
            headers={"Authorization": "Bearer not.a.valid.jwt"},
        )
        assert res.status_code == 401
        assert res.json() == {"error": "Invalid token"}

    async def test_me_expired_token(self, client):
        expired_token = jwt.encode(
            {
                "userId": "some-user-id",
                "exp": datetime.datetime.utcnow() - datetime.timedelta(minutes=5),
            },
            settings.JWT_SECRET,
            algorithm=settings.JWT_ALGORITHM,
        )
        res = await client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {expired_token}"},
        )
        assert res.status_code == 401
        assert res.json() == {"error": "Invalid token"}

    async def test_me_nonexistent_user_token(self, client):
        orphan_token = jwt.encode(
            {
                "userId": "00000000-0000-0000-0000-000000000000",
                "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1),
            },
            settings.JWT_SECRET,
            algorithm=settings.JWT_ALGORITHM,
        )
        res = await client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {orphan_token}"},
        )
        assert res.status_code == 401
        assert res.json() == {"error": "User not found"}


class TestLogout:
    async def test_logout_clears_cookie(self, client):
        reg = await register_user(client, email="grace@example.com", password="password123")
        assert reg.status_code == 201

        res = await client.post("/api/auth/logout")
        assert res.status_code == 200
        assert res.json() == {"success": True}

        set_cookie = res.headers.get("set-cookie", "").lower()
        assert settings.AUTH_COOKIE_NAME in set_cookie
        assert "max-age=0" in set_cookie
