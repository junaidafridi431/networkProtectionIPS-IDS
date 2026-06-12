// ============================================================
//  database.js  —  SQLite setup for SecureNet Pro
// ============================================================
const sqlite3 = require('sqlite3').verbose();
const db = new sqlite3.Database('./securenet.db');
module.exports = db;
const bcrypt   = require('bcryptjs');
const path     = require('path');

const DB_PATH = path.join(__dirname, 'securenet.db');
const db = new Database(DB_PATH);

// Enable WAL mode for better performance
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

// ──────────────────────────────────────────────
//  TABLE CREATION
// ──────────────────────────────────────────────
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    username  TEXT    UNIQUE NOT NULL,
    password  TEXT    NOT NULL,
    role      TEXT    NOT NULL DEFAULT 'Viewer',
    active    INTEGER NOT NULL DEFAULT 1,
    created_at TEXT   DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS firewall_rules (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    src        TEXT    NOT NULL,
    dst        TEXT    NOT NULL DEFAULT '0.0.0.0/0',
    proto      TEXT    NOT NULL DEFAULT 'ANY',
    port       INTEGER NOT NULL DEFAULT 0,
    action     TEXT    NOT NULL DEFAULT 'ALLOW',
    created_by TEXT,
    created_at TEXT    DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS alerts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    src        TEXT    NOT NULL,
    geo        TEXT,
    type       TEXT    NOT NULL,
    severity   TEXT    NOT NULL,
    detail     TEXT,
    time       TEXT    DEFAULT (datetime('now', 'localtime'))
  );

  CREATE TABLE IF NOT EXISTS packet_logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    src        TEXT    NOT NULL,
    dst        TEXT    NOT NULL,
    proto      TEXT,
    port       INTEGER,
    action     TEXT    NOT NULL,
    alert_msg  TEXT,
    time       TEXT    DEFAULT (datetime('now', 'localtime'))
  );

  CREATE TABLE IF NOT EXISTS blacklist (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ip         TEXT    UNIQUE NOT NULL,
    geo        TEXT,
    reason     TEXT,
    blocked_at TEXT    DEFAULT (datetime('now', 'localtime'))
  );

  CREATE TABLE IF NOT EXISTS ips_config (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    threshold  INTEGER NOT NULL DEFAULT 3,
    duration   INTEGER NOT NULL DEFAULT 30,
    updated_at TEXT    DEFAULT (datetime('now'))
  );
`);

// ──────────────────────────────────────────────
//  SEED DEFAULT DATA
// ──────────────────────────────────────────────
function seedDefaults() {
  // Default users (only if table is empty)
  const userCount = db.prepare('SELECT COUNT(*) as c FROM users').get().c;
  if (userCount === 0) {
    const insert = db.prepare(
      'INSERT INTO users (username, password, role, active) VALUES (?, ?, ?, ?)'
    );
    const defaultUsers = [
      { username: 'admin',   password: 'admin123',   role: 'Administrator',    active: 1 },
      { username: 'analyst', password: 'analyst123', role: 'Security Analyst', active: 1 },
      { username: 'viewer',  password: 'view123',    role: 'Viewer',           active: 1 },
    ];
    for (const u of defaultUsers) {
      const hashed = bcrypt.hashSync(u.password, 10);
      insert.run(u.username, hashed, u.role, u.active);
    }
    console.log('✅ Default users seeded');
  }

  // Default IPS config
  const cfg = db.prepare('SELECT COUNT(*) as c FROM ips_config').get().c;
  if (cfg === 0) {
    db.prepare('INSERT INTO ips_config (id, threshold, duration) VALUES (1, 3, 30)').run();
    console.log('✅ IPS config seeded');
  }
}

seedDefaults();

module.exports = db;
