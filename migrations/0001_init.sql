CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pw_hash TEXT NOT NULL, pw_salt TEXT NOT NULL, pw_iter INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
);
CREATE INDEX idx_sessions_user ON sessions(user_id);
CREATE TABLE history (
  id TEXT PRIMARY KEY, eid TEXT NOT NULL,
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  guest_id TEXT,
  ts INTEGER NOT NULL, level TEXT NOT NULL, test TEXT NOT NULL,
  score INTEGER NOT NULL, total INTEGER NOT NULL,
  topics TEXT NOT NULL DEFAULT '{}', mistakes TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX idx_hist_user ON history(user_id, ts);
CREATE INDEX idx_hist_guest ON history(guest_id);
CREATE TABLE rate_limits (k TEXT PRIMARY KEY, n INTEGER NOT NULL, exp INTEGER NOT NULL);
