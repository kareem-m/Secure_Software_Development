import pytest

from app import app, db


@pytest.mark.parametrize("path,escaped", [
    ("/dashboard", b"&lt;b&gt;Notice&lt;/b&gt;"),
    ("/dashboard", b"{{ review_notes }}"),
    ("/competition/1", b"&lt;b&gt;Challenge&lt;/b&gt;"),
    ("/challenge/1", b"&lt;b&gt;Challenge&lt;/b&gt;"),
    ("/manage", b"&lt;b&gt;Title&lt;/b&gt;"),
    ("/team/1", b"&lt;b&gt;Team&lt;/b&gt;"),
    ("/leaderboard/1", b"&lt;b&gt;Team&lt;/b&gt;"),
])
def test_stored_text_is_rendered_as_data(client, sign_in, path, escaped):
    sign_in(client, "sara", "SaraPass!2026") if path == "/manage" else sign_in(client)
    with app.app_context():
        conn = db()
        with conn:
            conn.execute("UPDATE announcements SET body=?", ("<b>Notice</b> {{ review_notes }}",))
            conn.execute("UPDATE challenges SET title=?, description=? WHERE id=1",
                         ("<b>Title</b>", "<b>Challenge</b>"))
            conn.execute("UPDATE teams SET name=? WHERE id=1", ("<b>Team</b>",))
    response = client.get(path)
    assert response.status_code == 200
    assert escaped in response.data
