import pytest

from app import app, setup


@pytest.fixture(autouse=True)
def configure_app(monkeypatch, tmp_path):
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    for name, value in {
        "TESTING": True,
        "SECRET_KEY": "cyberrange-test-key-used-only-by-pytest",
        "DATABASE": str(tmp_path / "test.sqlite"),
        "UPLOAD_FOLDER": str(uploads),
    }.items():
        monkeypatch.setitem(app.config, name, value)
    # The app only seeds its schema in __main__, so tests must do it explicitly.
    with app.app_context():
        setup()


@pytest.fixture
def client():
    return app.test_client()


@pytest.fixture
def post():
    def submit(client, path, data=None):
        client.get("/login")
        with client.session_transaction() as session:
            token = session.get("_csrf_token")
        headers = {"X-CSRF-Token": token} if token else {}
        return client.post(path, data=data, headers=headers)

    return submit


@pytest.fixture
def sign_in(post):
    def login(client, identity="maya", password="MayaPass!2026"):
        response = post(client, "/login", {"identity": identity, "password": password})
        assert response.status_code == 302
        assert response.headers["Location"].endswith("/dashboard")

    return login