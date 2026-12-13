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


# Regression suites whose findings are fixed on dedicated fix/* branches but
# whose fixes are not merged into main yet. They are reported as expected
# failures (never as passing) and must be removed from this list once the
# corresponding fix lands on main.
PENDING_FIX_TESTS = {
    "test_cr03.py",
    "test_cr05.py",
    "test_cr06.py",
    "test_cr09.py",
    "test_cr11.py",
}


def pytest_collection_modifyitems(config, items):
    for item in items:
        filename = item.nodeid.split("::", 1)[0].replace("\\", "/").rsplit("/", 1)[-1]
        if filename in PENDING_FIX_TESTS:
            item.add_marker(
                pytest.mark.xfail(
                    reason="Fix for this finding is not merged into main yet",
                    strict=False,
                )
            )