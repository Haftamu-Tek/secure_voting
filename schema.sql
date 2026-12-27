CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,   -- student ID or admin name
    full_name     TEXT NOT NULL,
    department    TEXT NOT NULL DEFAULT '',
    role          TEXT NOT NULL CHECK (role IN ('voter','admin','superadmin')),
    password_hash TEXT,
    code_hash     TEXT,                                  -- one-time activation code
    is_active     INTEGER NOT NULL DEFAULT 1,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    session_version INTEGER NOT NULL DEFAULT 0,
    locked_until  REAL NOT NULL DEFAULT 0
);

CREATE TABLE elections (
    id        INTEGER PRIMARY KEY,
    title     TEXT NOT NULL,
    state     TEXT NOT NULL DEFAULT 'draft'
              CHECK (state IN ('draft','open','closed','finished','released'))
);

CREATE TABLE election_admins (
    election_id INTEGER NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (election_id, user_id)
);

-- Who may vote in which voting, and whether they did (never what they chose).
CREATE TABLE election_voters (
    election_id INTEGER NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    has_voted   INTEGER NOT NULL DEFAULT 0 CHECK (has_voted IN (0,1)),
    PRIMARY KEY (election_id, user_id)
);

CREATE TABLE candidates (
    id            INTEGER PRIMARY KEY,
    election_id   INTEGER NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
    full_name     TEXT NOT NULL,
    department    TEXT NOT NULL,
    gpa           REAL NOT NULL CHECK (gpa BETWEEN 0 AND 4),
    manifesto     TEXT NOT NULL,
    projects      TEXT NOT NULL DEFAULT '',
    participation TEXT NOT NULL DEFAULT '',
    photo         TEXT,
    UNIQUE (id, election_id)
);

-- Ballot secrecy: no voter id, no time, and a random key so row order reveals nothing.
CREATE TABLE votes (
    ballot_id    TEXT PRIMARY KEY,
    election_id  INTEGER NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
    candidate_id INTEGER NOT NULL,
    FOREIGN KEY (candidate_id, election_id)
        REFERENCES candidates(id, election_id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE audit_log (
    id     INTEGER PRIMARY KEY,
    at     TEXT NOT NULL DEFAULT (datetime('now')),
    actor  TEXT NOT NULL,
    action TEXT NOT NULL
);


-- Failed authentication attempts are tracked by a keyed client identifier,
-- not by account, so an attacker cannot lock a victim's account by username.
CREATE TABLE IF NOT EXISTS auth_attempts (
    id INTEGER PRIMARY KEY,
    client_key TEXT NOT NULL,
    attempted_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_attempts_client_time ON auth_attempts(client_key, attempted_at);
