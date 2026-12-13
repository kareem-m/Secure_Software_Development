from pathlib import Path

from app import app, db


def test_download_only_serves_a_regular_file_within_upload_root(client, sign_in, tmp_path):
    sign_in(client)
    uploads = Path(app.config["UPLOAD_FOLDER"])
    (uploads / "notes.txt").write_text("challenge notes")
    with app.app_context():
        conn = db()
        with conn:
            conn.execute("UPDATE challenges SET file_name='notes.txt' WHERE id=1")
            conn.execute("UPDATE challenges SET file_name='outside.txt' WHERE id=2")
    response = client.get("/challenge-file/notes.txt")
    assert response.status_code == 200
    assert response.data == b"challenge notes"
    assert response.headers["Content-Disposition"].startswith("attachment;")

    outside = tmp_path / "private-fixture.txt"
    outside.write_text("private fixture")
    (uploads / "outside.txt").symlink_to(outside)
    assert client.get("/challenge-file/outside.txt").status_code == 404
