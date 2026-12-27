"""Secure Online Voting System (academic simulation)."""
import csv
import io
import logging
import hashlib
import os
import secrets
import sqlite3
import time
from datetime import timedelta
from pathlib import Path

from flask import (Flask, Response, abort, flash, g, jsonify, redirect,
                   render_template, request, send_from_directory, session, url_for)
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

import db
import security as sec

# allowed steps: "closed" is a pause, "finished" is permanent
TRANSITIONS = {"draft": ["open"], "open": ["closed"], "closed": ["open", "finished"],
               "finished": ["released"], "released": []}
ADMINS = ("admin", "superadmin")
DUMMY_HASH = generate_password_hash("dummy-password-for-timing")


def load_secret(instance):
    """Secret key comes from the environment, or a random file outside Git."""
    if os.environ.get("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    path = instance / "secret_key"
    if not path.exists():
        path.write_text(secrets.token_hex(32))
    return path.read_text()


def create_app(test_config=None):
    app = Flask(__name__)
    instance = Path((test_config or {}).get("INSTANCE", app.instance_path))
    (instance / "uploads").mkdir(parents=True, exist_ok=True)
    app.config.update(
        SECRET_KEY=load_secret(instance),
        DATABASE=str(instance / "voting_v2.db"),
        UPLOADS=str(instance / "uploads"),
        MAX_CONTENT_LENGTH=2 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=os.environ.get("HTTPS") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=20),
    )
    app.config.update(test_config or {})
    app.teardown_appcontext(db.close_db)
    db.upgrade(app.config["DATABASE"])
    logging.basicConfig(filename=instance / "errors.log", level=logging.ERROR)
    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    @app.before_request
    def prepare():
        g.user = None
        if "uid" in session:
            g.user = db.get_db().execute(
                "SELECT * FROM users WHERE id = ? AND is_active = 1", (session["uid"],)).fetchone()
            # a password change ends every other session of that user
            if (g.user is None or not g.user["password_hash"]
                    or session.get("mark") != g.user["password_hash"][-16:]
                    or session.get("sv") != g.user["session_version"]):
                session.clear()
                g.user = None
        sec.check_csrf()

    app.jinja_env.globals["csrf_token"] = sec.csrf_token  # visible inside macros too

    @app.after_request
    def headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(Exception)
    def on_error(error):
        if isinstance(error, HTTPException):
            code = error.code
        else:
            app.logger.exception("Unhandled error")  # details go to the log only
            code = 500
        messages = {400: "The request was invalid or the form expired.",
                    403: "You are not allowed to open this page.",
                    404: "Page not found.",
                    413: "The file is too large (limit 2 MB).",
                    500: "Something went wrong."}
        return render_template("error.html", code=code,
                               message=messages.get(code, "Request failed.")), code

    def sign_in(user_id, password_hash):
        session.clear()  # prevents session fixation
        session.permanent = True
        session["uid"] = user_id
        session["mark"] = password_hash[-16:]
        session["sv"] = db.get_db().execute(
            "SELECT session_version FROM users WHERE id = ?", (user_id,)).fetchone()[0]

    def home_for(role):
        return url_for("admin_dashboard" if role in ADMINS else "dashboard")

    # ---------- login, activation, logout ----------
    @app.route("/")
    def index():
        return redirect(home_for(g.user["role"]) if g.user else url_for("login"))

    def do_login(roles, template):
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")[:128]
            con = db.get_db()
            user = con.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            allowed = auth_allowed()
            usable = bool(allowed and user and user["role"] in roles and user["password_hash"]
                          and user["is_active"])
            matches = check_password_hash(user["password_hash"] if usable else DUMMY_HASH, password)
            if usable and matches:
                con.execute("UPDATE users SET failed_logins = 0 WHERE id = ?", (user["id"],))
                sign_in(user["id"], user["password_hash"])
                db.log(user["username"], "login")
                return redirect(home_for(user["role"]))
            if allowed:
                record_auth_failure()
            db.log(username[:30] or "-", "failed login")
            flash("Login failed. Check your details. Too many attempts from this network may be temporarily limited.", "bad")
        return render_template(template)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        return do_login(("voter",), "login.html")

    @app.route("/admin/login", methods=["GET", "POST"])
    def admin_login():
        return do_login(ADMINS, "admin_login.html")

    def client_key():
        # Hash the address so raw client IPs are not stored in the database.
        address = request.remote_addr or "unknown"
        return hashlib.sha256((app.config["SECRET_KEY"] + address).encode()).hexdigest()

    def auth_allowed():
        now = time.time()
        con = db.get_db()
        key = client_key()
        con.execute("DELETE FROM auth_attempts WHERE attempted_at < ?", (now - 900,))
        count = con.execute(
            "SELECT COUNT(*) FROM auth_attempts WHERE client_key = ? AND attempted_at >= ?",
            (key, now - 900)).fetchone()[0]
        return count < 20

    def record_auth_failure():
        db.get_db().execute("INSERT INTO auth_attempts (client_key, attempted_at) VALUES (?, ?)",
                            (client_key(), time.time()))


    @app.route("/activate", methods=["GET", "POST"])
    def activate():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            code = request.form.get("code", "").strip().upper()
            password = request.form.get("password", "")
            problem = sec.password_problem(password, request.form.get("confirm", ""))
            con = db.get_db()
            user = con.execute("SELECT * FROM users WHERE username = ? AND role = 'voter'",
                               (username,)).fetchone()
            allowed = auth_allowed()
            usable = bool(allowed and user and user["code_hash"])
            if problem:
                flash(problem, "bad")
            elif usable and check_password_hash(user["code_hash"], code):
                con.execute("UPDATE users SET password_hash = ?, code_hash = NULL, "
                            "failed_logins = 0 WHERE id = ?",
                            (generate_password_hash(password), user["id"]))
                db.log(user["username"], "account activated")
                flash("Account activated. You can now log in.", "good")
                return redirect(url_for("login"))
            else:
                if allowed:
                    record_auth_failure()
                flash("Activation failed. Check your student ID and code.", "bad")
        return render_template("activate.html")

    @app.post("/logout")
    def logout():
        page = "admin_login" if g.user and g.user["role"] in ADMINS else "login"
        if g.user:  # logging out ends every copy of this login
            db.get_db().execute(
                "UPDATE users SET session_version = session_version + 1 WHERE id = ?", (g.user["id"],))
        session.clear()
        return redirect(url_for(page))

    # ---------- shared lookups ----------
    def one(sql, *args):
        return db.get_db().execute(sql, args).fetchone()

    def many(sql, *args):
        return db.get_db().execute(sql, args).fetchall()

    def voting_or_404(eid):
        return one("SELECT * FROM elections WHERE id = ?", eid) or abort(404)

    def managed(eid):
        """Super admin manages every voting; an admin only the assigned ones."""
        voting = voting_or_404(eid)
        if g.user["role"] != "superadmin" and not one(
                "SELECT 1 FROM election_admins WHERE election_id = ? AND user_id = ?",
                eid, g.user["id"]):
            abort(403)
        return voting

    def ballot_of(eid):
        """The voter's place on this voting's list. Drafts stay hidden."""
        voting = voting_or_404(eid)
        mine = one("SELECT * FROM election_voters WHERE election_id = ? AND user_id = ?",
                   eid, g.user["id"])
        if mine is None or voting["state"] == "draft":
            abort(403)
        return voting, mine

    def candidates_of(eid):
        return many("SELECT * FROM candidates WHERE election_id = ? ORDER BY full_name", eid)

    def tally(voting):
        eid = voting["id"]
        # counts are hidden until the voting is finished
        show = voting["state"] in ("finished", "released")
        rows = many("SELECT c.id, c.full_name, COUNT(v.ballot_id) AS votes FROM candidates c "
                    "LEFT JOIN votes v ON v.candidate_id = c.id WHERE c.election_id = ? "
                    "GROUP BY c.id ORDER BY c.full_name", eid)
        rows = [dict(r) for r in rows]
        if show:
            rows.sort(key=lambda r: -r["votes"])
        else:
            rows = []
        voters, voted = one("SELECT COUNT(*), COALESCE(SUM(has_voted), 0) "
                            "FROM election_voters WHERE election_id = ?", eid)
        return {"state": voting["state"], "show": show, "rows": rows, "voters": voters,
                "voted": voted, "turnout": round(100 * voted / voters, 1) if voters else 0}

    # ---------- voter ----------
    @app.route("/dashboard")
    @sec.roles_required("voter")
    def dashboard():
        votings = many("SELECT e.*, ev.has_voted FROM elections e "
                       "JOIN election_voters ev ON ev.election_id = e.id "
                       "WHERE ev.user_id = ? AND e.state != 'draft' ORDER BY e.id DESC", g.user["id"])
        return render_template("dashboard.html", votings=votings)

    @app.route("/voting/<int:eid>")
    @sec.roles_required("voter")
    def voting_page(eid):
        voting, mine = ballot_of(eid)
        return render_template("voting.html", voting=voting, mine=mine,
                               candidates=candidates_of(eid))

    @app.route("/voting/<int:eid>/results")
    @sec.roles_required("voter")
    def results(eid):
        voting, _ = ballot_of(eid)
        if voting["state"] != "released":
            abort(403)
        return render_template("results.html", voting=voting, data=tally(voting))

    @app.route("/candidate/<int:cid>")
    @sec.roles_required("voter", *ADMINS)
    def candidate(cid):
        person = one("SELECT * FROM candidates WHERE id = ?", cid) or abort(404)
        if g.user["role"] == "voter":
            voting, mine = ballot_of(person["election_id"])
        else:
            voting, mine = managed(person["election_id"]), None
        return render_template("candidate.html", c=person, voting=voting, mine=mine)

    @app.route("/photo/<int:cid>")
    @sec.roles_required("voter", *ADMINS)
    def photo(cid):
        person = one("SELECT * FROM candidates WHERE id = ?", cid) or abort(404)
        if g.user["role"] == "voter":
            ballot_of(person["election_id"])
        else:
            managed(person["election_id"])
        if not person["photo"]:
            abort(404)
        return send_from_directory(app.config["UPLOADS"], person["photo"])

    @app.post("/vote")
    @sec.roles_required("voter")
    def vote():
        cid = request.form.get("candidate_id", type=int) or abort(400)
        person = one("SELECT election_id FROM candidates WHERE id = ?", cid) or abort(404)
        eid = person["election_id"]
        ballot_of(eid)
        con = db.get_db()
        try:
            con.execute("BEGIN IMMEDIATE")  # one writer at a time
            if voting_or_404(eid)["state"] != "open":
                raise ValueError("Voting is not open.")
            changed = con.execute(
                "UPDATE election_voters SET has_voted = 1 "
                "WHERE election_id = ? AND user_id = ? AND has_voted = 0",
                (eid, g.user["id"])).rowcount
            if changed != 1:
                raise ValueError("You have already voted.")
            con.execute("INSERT INTO votes (ballot_id, election_id, candidate_id) VALUES (?, ?, ?)",
                        (secrets.token_hex(16), eid, cid))
            con.execute("COMMIT")
            flash("Your vote was recorded. Thank you.", "good")
        except ValueError as problem:
            con.execute("ROLLBACK")
            flash(str(problem), "bad")
        return redirect(url_for("voting_page", eid=eid))

    @app.route("/profile", methods=["GET", "POST"])
    @sec.roles_required("voter", *ADMINS)
    def profile():
        if request.method == "POST":
            new = request.form.get("password", "")
            problem = sec.password_problem(new, request.form.get("confirm", ""))
            if not check_password_hash(g.user["password_hash"], request.form.get("current", "")):
                problem = "Current password is wrong."
                record_auth_failure()
            if problem:
                flash(problem, "bad")
            else:
                hashed = generate_password_hash(new)
                db.get_db().execute("UPDATE users SET password_hash = ? WHERE id = ?",
                                    (hashed, g.user["id"]))
                db.log(g.user["username"], "password changed")
                sign_in(g.user["id"], hashed)
                flash("Password changed.", "good")
            return redirect(url_for("profile"))
        return render_template("profile.html")

    # ---------- votings ----------
    def back(eid):
        return redirect(url_for("manage", eid=eid))

    def remove_photos(rows):
        for row in rows:
            if row["photo"]:
                (Path(app.config["UPLOADS"]) / row["photo"]).unlink(missing_ok=True)

    @app.route("/admin")
    @sec.roles_required(*ADMINS)
    def admin_dashboard():
        sql = ("SELECT e.*, "
               "(SELECT COUNT(*) FROM election_voters v WHERE v.election_id = e.id) AS voters, "
               "(SELECT COALESCE(SUM(has_voted), 0) FROM election_voters v "
               " WHERE v.election_id = e.id) AS voted FROM elections e ")
        if g.user["role"] == "superadmin":
            votings = many(sql + "ORDER BY e.id DESC")
        else:
            votings = many(sql + "JOIN election_admins a ON a.election_id = e.id "
                           "WHERE a.user_id = ? ORDER BY e.id DESC", g.user["id"])
        return render_template("admin.html", votings=votings)

    @app.post("/admin/votings")
    @sec.roles_required("superadmin")
    def create_voting():
        title = request.form.get("title", "").strip()
        if not 0 < len(title) <= 100:
            flash("Enter a title of up to 100 characters.", "bad")
            return redirect(url_for("admin_dashboard"))
        eid = db.get_db().execute(
            "INSERT INTO elections (title) VALUES (?)", (title,)).lastrowid
        db.log(g.user["username"], f"created voting #{eid} {title}")
        return back(eid)

    @app.route("/admin/voting/<int:eid>")
    @sec.roles_required(*ADMINS)
    def manage(eid):
        voting = managed(eid)
        voters = many("SELECT u.id, u.username, u.full_name, u.department, u.password_hash, "
                      "v.has_voted FROM election_voters v JOIN users u ON u.id = v.user_id "
                      "WHERE v.election_id = ? ORDER BY u.username", eid)
        assigned = many("SELECT u.* FROM election_admins a JOIN users u ON u.id = a.user_id "
                        "WHERE a.election_id = ? ORDER BY u.username", eid)
        free = many("SELECT * FROM users WHERE role = 'admin' AND is_active = 1 AND id NOT IN "
                    "(SELECT user_id FROM election_admins WHERE election_id = ?)", eid)
        steps = [s for s in TRANSITIONS[voting["state"]]
                 if s != "released" or g.user["role"] == "superadmin"]
        return render_template("manage.html", voting=voting, voters=voters, assigned=assigned,
                               free=free, steps=steps, candidates=candidates_of(eid),
                               data=tally(voting))

    @app.post("/admin/voting/<int:eid>/state")
    @sec.roles_required(*ADMINS)
    def change_state(eid):
        voting = managed(eid)
        current, target = voting["state"], request.form.get("state")
        if target not in TRANSITIONS[current]:
            abort(400)
        if target == "released" and g.user["role"] != "superadmin":
            abort(403)
        if target == "open" and (len(candidates_of(eid)) < 2 or not tally(voting)["voters"]):
            flash("Add at least two candidates and a voter list before opening.", "bad")
        else:
            changed = db.get_db().execute(
                "UPDATE elections SET state = ? WHERE id = ? AND state = ?",
                (target, eid, current)).rowcount
            if changed:
                db.log(g.user["username"], f"voting #{eid} changed from {current} to {target}")
        return back(eid)

    @app.post("/admin/voting/<int:eid>/delete")
    @sec.roles_required("superadmin")
    def delete_voting(eid):
        voting = voting_or_404(eid)
        if request.form.get("confirm_title", "").strip() != voting["title"]:
            flash("Type the exact title to delete the voting.", "bad")
            return back(eid)
        photos = candidates_of(eid)
        db.get_db().execute("DELETE FROM elections WHERE id = ?", (eid,))
        remove_photos(photos)
        db.log(g.user["username"], f"deleted voting #{eid} {voting['title']}")
        flash("Voting deleted.", "good")
        return redirect(url_for("admin_dashboard"))

    @app.post("/admin/voting/<int:eid>/admins")
    @sec.roles_required("superadmin")
    def assign_admin(eid):
        voting_or_404(eid)
        uid = request.form.get("user_id", type=int)
        if not one("SELECT 1 FROM users WHERE id = ? AND role = 'admin'", uid):
            abort(400)
        db.get_db().execute("INSERT OR IGNORE INTO election_admins VALUES (?, ?)", (eid, uid))
        db.log(g.user["username"], f"assigned admin #{uid} to voting #{eid}")
        return back(eid)

    @app.post("/admin/voting/<int:eid>/admins/<int:uid>/remove")
    @sec.roles_required("superadmin")
    def unassign_admin(eid, uid):
        db.get_db().execute("DELETE FROM election_admins WHERE election_id = ? AND user_id = ?",
                            (eid, uid))
        db.log(g.user["username"], f"removed admin #{uid} from voting #{eid}")
        return back(eid)

    # ---------- candidates ----------
    @app.post("/admin/voting/<int:eid>/candidates")
    @sec.roles_required(*ADMINS)
    def add_candidate(eid):
        if managed(eid)["state"] != "draft":
            abort(403)  # candidates are frozen once voting starts
        form = {k: request.form.get(k, "").strip() for k in
                ("full_name", "department", "gpa", "manifesto", "projects", "participation")}
        try:
            gpa = float(form["gpa"])
            if not 0 <= gpa <= 4:
                raise ValueError
        except ValueError:
            flash("GPA must be a number from 0 to 4.", "bad")
            return back(eid)
        if not (form["full_name"] and form["department"] and form["manifesto"]):
            flash("Name, department and manifesto are required.", "bad")
            return back(eid)
        if any(len(value) > 2000 for value in form.values()):
            flash("A field is longer than 2000 characters.", "bad")
            return back(eid)
        filename = None
        upload = request.files.get("photo")
        if upload and upload.filename:
            data, ext = sec.clean_image(upload.read())
            if ext is None:
                flash("Photo must be a valid PNG or JPEG image (maximum 2 MB).", "bad")
                return back(eid)
            filename = secrets.token_hex(16) + ext  # never use the user's file name
            (Path(app.config["UPLOADS"]) / filename).write_bytes(data)
        db.get_db().execute(
            "INSERT INTO candidates (election_id, full_name, department, gpa, manifesto, projects, "
            "participation, photo) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (eid, form["full_name"], form["department"], gpa, form["manifesto"],
             form["projects"], form["participation"], filename))
        db.log(g.user["username"], f"added candidate {form['full_name']} to voting #{eid}")
        flash("Candidate added.", "good")
        return back(eid)

    @app.post("/admin/voting/<int:eid>/candidates/<int:cid>/delete")
    @sec.roles_required(*ADMINS)
    def delete_candidate(eid, cid):
        if managed(eid)["state"] != "draft":
            abort(403)
        person = one("SELECT * FROM candidates WHERE id = ? AND election_id = ?", cid, eid) or abort(404)
        db.get_db().execute("DELETE FROM candidates WHERE id = ?", (cid,))
        remove_photos([person])
        db.log(g.user["username"], f"deleted candidate {person['full_name']} from voting #{eid}")
        return back(eid)

    # ---------- voter list of one voting ----------
    def codes_file(rows):
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["student_id", "full_name", "department", "activation_code"])
        writer.writerows([[sec.csv_safe(v) for v in row] for row in rows])
        return Response(out.getvalue(), mimetype="text/csv", headers={
            "Content-Disposition": "attachment; filename=activation_codes.csv"})

    def new_code():
        code = secrets.token_hex(5).upper()
        return code, generate_password_hash(code)

    @app.post("/admin/voting/<int:eid>/voters/import")
    @sec.roles_required(*ADMINS)
    def import_voters(eid):
        if managed(eid)["state"] != "draft":
            abort(403)
        upload = request.files.get("file")
        try:
            text = upload.read().decode("utf-8-sig") if upload else ""
            reader = csv.DictReader(io.StringIO(text))
            if not {"student_id", "full_name", "department"} <= set(reader.fieldnames or []):
                raise ValueError
            rows = list(reader)
        except (ValueError, csv.Error):
            flash("Upload a UTF-8 CSV with columns: student_id, full_name, department.", "bad")
            return back(eid)
        if len(rows) > 5000:
            flash("Import at most 5000 students at a time.", "bad")
            return back(eid)
        con, created, added, skipped = db.get_db(), [], 0, 0
        for row in rows:
            sid, name, dept = ((row.get(k) or "").strip()
                               for k in ("student_id", "full_name", "department"))
            user = one("SELECT id, role FROM users WHERE username = ?", sid)
            if user is None:
                if not sec.USERNAME_RE.match(sid) or not 0 < len(name) <= 100 or len(dept) > 100:
                    skipped += 1
                    continue
                code, hashed = new_code()
                uid = con.execute(
                    "INSERT INTO users (username, full_name, department, role, code_hash) "
                    "VALUES (?, ?, ?, 'voter', ?)", (sid, name, dept, hashed)).lastrowid
                created.append([sid, name, dept, code])
            elif user["role"] == "voter":
                uid = user["id"]  # existing account keeps its password
            else:
                skipped += 1
                continue
            added += con.execute("INSERT OR IGNORE INTO election_voters (election_id, user_id) "
                                 "VALUES (?, ?)", (eid, uid)).rowcount
        db.log(g.user["username"], f"voting #{eid}: added {added} voters "
                                   f"({len(created)} new accounts), skipped {skipped}")
        if created:
            return codes_file(created)  # codes are shown only this one time
        flash(f"Added {added} voters. Skipped {skipped} invalid rows. No new codes needed.", "good")
        return back(eid)

    @app.post("/admin/voting/<int:eid>/voters/<int:uid>/remove")
    @sec.roles_required(*ADMINS)
    def remove_voter(eid, uid):
        if managed(eid)["state"] != "draft":
            abort(403)
        changed = db.get_db().execute(
            "DELETE FROM election_voters WHERE election_id = ? AND user_id = ? AND has_voted = 0",
            (eid, uid)).rowcount
        if changed:
            db.log(g.user["username"], f"removed voter #{uid} from voting #{eid}")
        else:
            flash("A student who has voted cannot be removed.", "bad")
        return back(eid)

    # ---------- super admin: students, admins, audit ----------
    def student_or_404(uid):
        return one("SELECT * FROM users WHERE id = ? AND role = 'voter'", uid) or abort(404)

    @app.route("/admin/students")
    @sec.roles_required("superadmin")
    def students():
        rows = many("SELECT u.*, COALESCE(SUM(v.has_voted), 0) AS ballots FROM users u "
                    "LEFT JOIN election_voters v ON v.user_id = u.id WHERE u.role = 'voter' "
                    "GROUP BY u.id ORDER BY u.username")
        return render_template("students.html", students=rows)

    @app.post("/admin/students/<int:uid>/code")
    @sec.roles_required("superadmin")
    def reissue_code(uid):
        user = student_or_404(uid)
        current_password = request.form.get("current_password", "")
        if not auth_allowed() or not check_password_hash(g.user["password_hash"], current_password):
            record_auth_failure()
            flash("Your current super admin password is required to issue a new code.", "bad")
            return redirect(url_for("students"))
        code, hashed = new_code()
        db.get_db().execute("UPDATE users SET code_hash = ?, password_hash = NULL, "
                            "session_version = session_version + 1, failed_logins = 0, locked_until = 0 "
                            "WHERE id = ?", (hashed, uid))
        db.log(g.user["username"], f"new activation code for {user['username']}")
        return codes_file([[user["username"], user["full_name"], user["department"], code]])

    @app.post("/admin/students/<int:uid>/toggle")
    @sec.roles_required("superadmin")
    def toggle_student(uid):
        user = student_or_404(uid)
        db.get_db().execute("UPDATE users SET is_active = 1 - is_active WHERE id = ?", (uid,))
        db.log(g.user["username"], f"enabled or disabled student {user['username']}")
        return redirect(url_for("students"))

    @app.post("/admin/students/<int:uid>/delete")
    @sec.roles_required("superadmin")
    def delete_student(uid):
        user = student_or_404(uid)
        if one("SELECT 1 FROM election_voters WHERE user_id = ? AND has_voted = 1", uid):
            flash("This student has voted, so the account can only be disabled.", "bad")
        else:
            db.get_db().execute("DELETE FROM users WHERE id = ?", (uid,))
            db.log(g.user["username"], f"deleted student {user['username']}")
            flash("Student deleted.", "good")
        return redirect(url_for("students"))

    @app.route("/admin/admins", methods=["GET", "POST"])
    @sec.roles_required("superadmin")
    def admins():
        con = db.get_db()
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            name = request.form.get("full_name", "").strip()
            password = request.form.get("password", "")
            problem = sec.password_problem(password, request.form.get("confirm", ""))
            if not sec.USERNAME_RE.match(username) or not 0 < len(name) <= 100:
                problem = "Enter a name and a username of 3 to 30 characters."
            elif one("SELECT 1 FROM users WHERE username = ?", username):
                problem = "That username already exists."
            if problem:
                flash(problem, "bad")
            else:
                con.execute("INSERT INTO users (username, full_name, role, password_hash) "
                            "VALUES (?, ?, 'admin', ?)",
                            (username, name, generate_password_hash(password)))
                db.log(g.user["username"], f"created admin {username}")
                flash("Admin created. Now assign the admin to a voting.", "good")
            return redirect(url_for("admins"))
        return render_template("admins.html",
                               admins=many("SELECT * FROM users WHERE role = 'admin' ORDER BY username"))

    @app.post("/admin/admins/<int:uid>/toggle")
    @sec.roles_required("superadmin")
    def toggle_admin(uid):
        db.get_db().execute(
            "UPDATE users SET is_active = 1 - is_active WHERE id = ? AND role = 'admin'", (uid,))
        db.log(g.user["username"], f"enabled or disabled admin #{uid}")
        return redirect(url_for("admins"))

    @app.post("/admin/admins/<int:uid>/delete")
    @sec.roles_required("superadmin")
    def delete_admin(uid):
        user = one("SELECT * FROM users WHERE id = ? AND role = 'admin'", uid) or abort(404)
        db.get_db().execute("DELETE FROM users WHERE id = ?", (uid,))
        db.log(g.user["username"], f"deleted admin {user['username']}")
        flash("Admin deleted.", "good")
        return redirect(url_for("admins"))

    @app.route("/admin/audit")
    @sec.roles_required("superadmin")
    def audit():
        return render_template("audit.html",
                               entries=many("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200"))

    return app


if __name__ == "__main__":
    application = create_app()
    check = db.connect(application.config["DATABASE"])
    initialized = check.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'"
    ).fetchone()
    check.close()
    if not initialized:
        raise SystemExit("Database is not initialized. Run: python init_db.py")
    application.run(debug=False)
