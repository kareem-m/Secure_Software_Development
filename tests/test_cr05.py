def test_team_activity_and_roster_require_membership(client, sign_in):
    sign_in(client)
    assert client.get("/team/1").status_code == 200
    assert client.get("/api/team/1/activity").json == []
    assert client.get("/team/2").status_code == 404
    assert client.get("/api/team/2/activity").status_code == 404
