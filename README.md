# Secure Online Voting System

A web-based student election system built with Python, Flask and SQLite for our Software Security course at Mekelle University.

> Academic project only. Not for real or binding elections.

## Features

- Three roles: student voter, election admin and super admin
- Student activation with one-time codes
- Voter lists imported from CSV
- Candidate profiles with photos
- Election flow: draft, open, closed, finished, released
- Vote counts hidden until voting is finished
- Audit log of logins and admin actions

## Security

- Salted password hashing, 15-character minimum
- Server-side role and ownership checks
- CSRF protection and parameterized SQL
- One vote per student, enforced in a database transaction
- No voter ID stored with the ballot
- Rate limiting on failed logins
- Uploaded images checked and re-encoded

## Run it

Requires Python 3.10+. Commands are for Git Bash on Windows.

```bash
py -m venv .venv
source .venv/Scripts/activate
python -m pip install -r requirements-dev.txt
python init_db.py
python app.py
```

- Students: http://127.0.0.1:5000/login
- Admins: http://127.0.0.1:5000/admin/login

Run `init_db.py` before `app.py`. Use `sample_students.csv` for demo voters.

## Tests

```bash
python -m pytest -v
```

23 automated tests pass.

## Known limitations

- A super admin can remove or disable a voter during an open election
- The admin who imports students can see their activation codes
- No MFA, HTTPS setup or independent security audit

## Team (Group 2)

This is a group project. I, **Haftamu Teklebrhan**, co-led the project and worked on its design.
