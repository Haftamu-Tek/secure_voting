import csv
import io
import re
import sys
from pathlib import Path

import pytest
from werkzeug.security import generate_password_hash

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import db  # noqa: E402
from app import create_app  # noqa: E402

PASSWORD = "Correct Horse Battery Staple 2026!"


@pytest.fixture
def app(tmp_path):
    app = create_app({"INSTANCE": str(tmp_path), "TESTING": True})
    db.create_tables(app.config["DATABASE"])
    con = db.connect(app.config["DATABASE"])
    for username, role in [("root", "superadmin"), ("adm", "admin"), ("other", "admin"),
                           ("UGR/1", "voter"), ("UGR/9", "voter")]:
        con.execute("INSERT INTO users (username, full_name, role, password_hash) VALUES (?,?,?,?)",
                    (username, username, role, generate_password_hash(PASSWORD)))
    con.execute("INSERT INTO elections (title) VALUES ('President')")
    con.execute("INSERT INTO election_admins VALUES (1, 2)")
    con.execute("INSERT INTO election_voters (election_id, user_id) VALUES (1, 4)")
    for name in ("One", "Two"):
        con.execute("INSERT INTO candidates (election_id, full_name, department, gpa, manifesto) "
                    "VALUES (1, ?, 'CS', 3.5, 'Plan')", (name,))
    con.close()
    return app


def post(client, url, data=None, **kwargs):
    with client.session_transaction() as s:
        s.setdefault("csrf", "test-token")
        token = s["csrf"]
    return client.post(url, data=dict(data or {}, csrf_token=token), **kwargs)


def login(app, username, password=PASSWORD, page=None):
    client = app.test_client()
    if page is None:
        page = "/login" if username.startswith("UGR") else "/admin/login"
    post(client, page, {"username": username, "password": password})
    return client


def scalar(app, sql):
    con = db.connect(app.config["DATABASE"])
    value = con.execute(sql).fetchone()[0]
    con.close()
    return value


def step(client, state):
    return post(client, "/admin/voting/1/state", {"state": state})


def test_password_is_hashed(app):
    assert PASSWORD not in scalar(app, "SELECT password_hash FROM users WHERE username='UGR/1'")


def test_sql_injection_login_fails(app):
    client = login(app, "' OR 1=1 --", "anything", page="/login")
    assert client.get("/dashboard").status_code == 302


def test_each_login_page_refuses_the_other_role(app):
    assert login(app, "root", page="/login").get("/admin").status_code == 302
    assert login(app, "UGR/1", page="/admin/login").get("/dashboard").status_code == 302


def test_post_without_csrf_token_rejected(app):
    assert login(app, "UGR/1").post("/vote").status_code == 400


def test_voter_cannot_open_admin_pages(app):
    client = login(app, "UGR/1")
    for url in ("/admin", "/admin/voting/1", "/admin/students"):
        assert client.get(url).status_code == 403


def test_admin_only_manages_assigned_voting(app):
    other = login(app, "other")
    assert other.get("/admin/voting/1").status_code == 403
    assert step(other, "open").status_code == 403
    assert login(app, "adm").get("/admin/voting/1").status_code == 200


def test_admin_cannot_use_super_admin_actions(app):
    admin = login(app, "adm")
    for url in ("/admin/votings", "/admin/voting/1/delete", "/admin/students/4/delete",
                "/admin/admins/3/delete"):
        assert post(admin, url).status_code == 403


def test_unlisted_student_cannot_see_or_vote(app):
    step(login(app, "adm"), "open")
    stranger = login(app, "UGR/9")
    assert stranger.get("/voting/1").status_code == 403
    assert post(stranger, "/vote", {"candidate_id": 1}).status_code == 403


def test_only_one_vote_and_no_vote_when_closed(app):
    admin, voter = login(app, "adm"), login(app, "UGR/1")
    post(voter, "/vote", {"candidate_id": 1})
    step(admin, "open")
    step(admin, "closed")
    post(voter, "/vote", {"candidate_id": 1})
    assert scalar(app, "SELECT COUNT(*) FROM votes") == 0
    step(admin, "open")
    post(voter, "/vote", {"candidate_id": 1})
    post(voter, "/vote", {"candidate_id": 2})
    assert scalar(app, "SELECT COUNT(*) FROM votes") == 1


def test_finish_then_release(app):
    admin, root, voter = login(app, "adm"), login(app, "root"), login(app, "UGR/1")
    step(admin, "open")
    assert "live.js" not in admin.get("/admin/voting/1").get_data(as_text=True)
    assert step(admin, "finished").status_code == 400                # must close first
    step(admin, "closed")
    step(admin, "finished")
    assert step(admin, "open").status_code == 400                    # finished is permanent
    assert step(admin, "released").status_code == 403
    assert voter.get("/voting/1/results").status_code == 403
    step(root, "released")
    assert voter.get("/voting/1/results").status_code == 200


def test_csv_import_and_activation(app):
    data = b"student_id,full_name,department\nUGR/2,New Student,CS\nUGR/1,Old,CS\n"
    response = post(login(app, "adm"), "/admin/voting/1/voters/import",
                    {"file": (io.BytesIO(data), "v.csv")}, content_type="multipart/form-data")
    rows = list(csv.DictReader(io.StringIO(response.get_data(as_text=True))))
    assert [r["student_id"] for r in rows] == ["UGR/2"]  # existing account gets no new code
    post(app.test_client(), "/activate", {"username": "UGR/2", "code": rows[0]["activation_code"],
                                          "password": PASSWORD, "confirm": PASSWORD})
    assert login(app, "UGR/2").get("/voting/1").status_code == 403  # still a draft
    assert login(app, "UGR/2").get("/dashboard").status_code == 200
    assert scalar(app, "SELECT COUNT(*) FROM election_voters") == 2


def test_voted_student_cannot_be_deleted_and_voting_can(app):
    root, voter = login(app, "root"), login(app, "UGR/1")
    step(root, "open")
    post(voter, "/vote", {"candidate_id": 1})
    post(root, "/admin/students/4/delete")
    assert scalar(app, "SELECT COUNT(*) FROM users WHERE id = 4") == 1
    post(root, "/admin/voting/1/delete", {"confirm_title": "wrong"})
    assert scalar(app, "SELECT COUNT(*) FROM elections") == 1
    post(root, "/admin/voting/1/delete", {"confirm_title": "President"})
    for table in ("elections", "candidates", "votes", "election_voters", "election_admins"):
        assert scalar(app, f"SELECT COUNT(*) FROM {table}") == 0
    post(root, "/admin/students/4/delete")
    assert scalar(app, "SELECT COUNT(*) FROM users WHERE id = 4") == 0


def test_new_code_ends_open_session_without_error(app):
    voter = login(app, "UGR/1")
    post(login(app, "root"), "/admin/students/4/code", {"current_password": PASSWORD})
    assert voter.get("/dashboard").status_code == 302


def test_wrong_password_attempts_do_not_lock_a_victim_username(app):
    for _ in range(5):
        login(app, "UGR/1", "incorrect-passphrase")
    # Same test client IP remains below the 20-attempt network threshold.
    assert login(app, "UGR/1").get("/dashboard").status_code == 200


def test_malformed_image_with_valid_magic_header_rejected(app):
    post(login(app, "adm"), "/admin/voting/1/candidates", {
        "full_name": "Bad", "department": "CS", "gpa": "3", "manifesto": "x",
        "photo": (io.BytesIO(b"\x89PNG\r\n\x1a\n<script>alert(1)</script>"), "a.png")},
        content_type="multipart/form-data")
    assert scalar(app, "SELECT COUNT(*) FROM candidates") == 2


def test_all_pages_render(app):
    root = login(app, "root")
    for url in ("/admin", "/admin/voting/1", "/admin/students", "/admin/admins",
                "/admin/audit", "/candidate/1", "/profile"):
        assert root.get(url).status_code == 200, url
    step(root, "open")
    voter = login(app, "UGR/1")
    for url in ("/dashboard", "/voting/1", "/candidate/1", "/profile", "/login",
                "/admin/login", "/activate"):
        assert voter.get(url).status_code == 200, url


def test_counts_hidden_while_open(app):
    admin, voter = login(app, "adm"), login(app, "UGR/1")
    step(admin, "open")
    post(voter, "/vote", {"candidate_id": 1})
    assert admin.get("/admin/voting/1/live.json").status_code == 404


def test_voter_list_frozen_after_opening(app):
    admin = login(app, "adm")
    step(admin, "open")
    before = scalar(app, "SELECT COUNT(*) FROM election_voters")
    data = {"file": (io.BytesIO(b"student_id,full_name,department\nX/1,X,CS\n"), "a.csv")}
    assert post(admin, "/admin/voting/1/voters/import", data,
                content_type="multipart/form-data").status_code == 403
    uid = scalar(app, "SELECT user_id FROM election_voters LIMIT 1")
    assert post(admin, f"/admin/voting/1/voters/{uid}/remove").status_code == 403
    assert scalar(app, "SELECT COUNT(*) FROM election_voters") == before


def test_old_cookie_refused_after_logout(app):
    voter = login(app, "UGR/1")
    old = voter.get_cookie("session").value
    post(voter, "/logout")
    other = app.test_client()
    other.set_cookie("session", old)
    assert other.get("/dashboard").status_code == 302


def test_password_requires_long_passphrase():
    import security
    assert security.password_problem("short123", "short123")
    assert security.password_problem("A long unique passphrase", "different")
    assert security.password_problem("A long unique passphrase", "A long unique passphrase") is None


def test_clean_image_rejects_fake_png():
    import security
    cleaned, extension = security.clean_image(b"\x89PNG\r\n\x1a\nnot-a-real-image")
    assert cleaned is None and extension is None


def test_network_rate_limit_does_not_lock_the_account(app):
    client = app.test_client()
    for _ in range(20):
        post(client, "/login", {"username": "UGR/1", "password": "incorrect passphrase"})
    response = post(client, "/login", {"username": "UGR/1", "password": PASSWORD})
    assert response.status_code == 200  # remains on login page while this client is limited
    assert scalar(app, "SELECT locked_until FROM users WHERE username='UGR/1'") == 0


def test_reissue_code_requires_superadmin_reauthentication(app):
    root = login(app, "root")
    before = scalar(app, "SELECT password_hash FROM users WHERE username='UGR/1'")
    response = post(root, "/admin/students/4/code", {"current_password": "wrong passphrase"})
    assert response.status_code == 302
    after = scalar(app, "SELECT password_hash FROM users WHERE username='UGR/1'")
    assert after == before
