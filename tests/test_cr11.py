from pathlib import Path

from app import app, db


def test_public_routes_hide_drafts_and_api_excludes_flag_hash(client, sign_in, post):
    sign_in(client)
    assert "flag_hash" not in client.get("/api/challenge/1").json
    assert client.get("/challenge/1").status_code == 200
    assert b"Team Spirit" not in client.get("/competition/1").data
    assert b"Team Spirit" not in client.get("/search", query_string={"q": "Spirit"}).data
    assert client.get("/challenge/3").status_code == 404
    assert client.get("/api/challenge/3").status_code == 404
    assert post(client, "/submit/3", {"flag": "placeholder"}).status_code == 404

    uploads = Path(app.config["UPLOAD_FOLDER"])
    (uploads / "evidence_readme.txt").write_text("public attachment")
    (uploads / "draft.txt").write_text("draft fixture")
    with app.app_context():
        conn = db()
        with conn:
            conn.execute("UPDATE challenges SET file_name='draft.txt' WHERE id=3")
    assert client.get("/challenge-file/evidence_readme.txt").data == b"public attachment"
    assert client.get("/challenge-file/draft.txt").status_code == 404
