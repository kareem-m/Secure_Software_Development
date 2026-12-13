from werkzeug.security import generate_password_hash

from app import app, db

ATTACK_HASH = (
    "scrypt:32768:8:1$nrWkgda9Yb9nu7da$"
    "ff72d51513bd0419bacd958842c5fe6700dc14e29196c781290286ffe6e52d9a5ac3c99a5e0b26b370333d9527399785b605055915c16df5591a439a9d99a80d"
)


def test_login_accepts_username_and_email_containing_apostrophes(client, sign_in):
    client.get("/login")
    username = "O'Connor"
    email = "o'connor@example.test"
    password = "test-password"
    with app.app_context():
        conn = db()
        with conn:
            conn.execute(
                "INSERT INTO users(username,email,password_hash) VALUES(?,?,?)",
                (username, email, generate_password_hash(password)),
            )

    for identity in (username, email):
        browser = app.test_client()
        sign_in(browser, identity, password)
        assert browser.get("/api/me").json["username"] == username


def test_login_rejects_union_injection_as_literal_credentials(client):
    payload = (
        "' UNION SELECT 1,'admin','admin@cyberrange.local','%s','admin' -- " % ATTACK_HASH
    )
    response = client.post("/login", data={"identity": payload, "password": "proof123"})

    assert response.status_code == 200
    assert b"Invalid credentials" in response.data
    with client.session_transaction() as session:
        assert "user_id" not in session