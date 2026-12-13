from concurrent.futures import ThreadPoolExecutor

from app import app, db


def test_one_score_per_team_and_challenge_with_concurrent_submissions(client, sign_in, post):
    sign_in(client)

    def submit_flag():
        browser = app.test_client()
        sign_in(browser)
        return post(browser, "/submit/1", {"flag": "flag{cookie_crumbs}"}).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(lambda _: submit_flag(), range(2))) == [302, 302]

    with app.app_context():
        conn = db()
        assert conn.execute("SELECT COUNT(*) FROM submissions").fetchone()[0] == 2
        assert conn.execute("SELECT points_awarded FROM solves").fetchall()[0][0] == 100
        assert conn.execute("SELECT COUNT(*) FROM solves").fetchone()[0] == 1


def test_existing_duplicate_solves_keep_the_original_award(client):
    with app.app_context():
        conn = db()
        with conn:
            conn.execute("""CREATE TABLE solves(id INTEGER PRIMARY KEY, team_id INTEGER,
                         challenge_id INTEGER, points_awarded INTEGER, solved_at TEXT)""")
            conn.execute("INSERT INTO solves VALUES(1,1,1,100,'first'), (2,1,1,200,'repeat')")

    assert client.get("/login").status_code == 200
    with app.app_context():
        assert [tuple(row) for row in db().execute(
            "SELECT id,points_awarded,solved_at FROM solves"
        )] == [(1, 100, "first")]
