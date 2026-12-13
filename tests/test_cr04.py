def test_profile_updates_email_but_keeps_role_server_managed(client, sign_in, post):
    sign_in(client)
    response = post(client, "/profile", {"email": "maya.new@example.test", "role": "reviewer"})
    assert response.location == "/profile"
    profile = client.get("/api/me").json
    assert profile["email"] == "maya.new@example.test"
    assert profile["role"] == "player"
    assert client.get("/manage").status_code == 403
