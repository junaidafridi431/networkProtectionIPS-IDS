// ============================================================
//  SecureNet Pro — Node.js / Express Backend
//  Run:  npm install  →  node server.js
//  API:  http://localhost:5000
// ============================================================

const express    = require('express');
const sqlite3    = require('sqlite3').verbose();
const crypto     = require('crypto');
const path       = require('path');
const fs         = require('fs');

const app  = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'securenet_secret_key_change_in_production';

// ─── Middleware ───────────────────────────────────────────────
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Manual CORS (no external package needed)
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});

// Serve the frontend HTML file
app.use(express.static(path.join(__dirname, 'public')));

// ─── Database Setup ───────────────────────────────────────────
const DB_FILE = path.join(__dirname, 'securenet.db');
const db = new sqlite3.Database(DB_FILE, (err) => {
  if (err) { console.error('DB Error:', err.message); process.exit(1); }
  console.log('✅  SQLite database connected →', DB_FILE);
});

db.serialize(() => {
  // Users table
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT    UNIQUE NOT NULL,
    password TEXT    NOT NULL,
    role     TEXT    NOT NULL DEFAULT 'Viewer',
    active   INTEGER NOT NULL DEFAULT 1,
    created  TEXT    NOT NULL DEFAULT (datetime('now'))
  )`);

  // Firewall rules
  db.run(`CREATE TABLE IF NOT EXISTS firewall_rules (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    src     TEXT NOT NULL,
    dst     TEXT NOT NULL DEFAULT '0.0.0.0/0',
    proto   TEXT NOT NULL DEFAULT 'ANY',
    port    INTEGER NOT NULL DEFAULT 0,
    action  TEXT NOT NULL DEFAULT 'ALLOW',
    created TEXT NOT NULL DEFAULT (datetime('now'))
  )`);

  // Alerts
  db.run(`CREATE TABLE IF NOT EXISTS alerts (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    time     TEXT NOT NULL,
    src      TEXT NOT NULL,
    geo      TEXT,
    type     TEXT NOT NULL,
    severity TEXT NOT NULL,
    detail   TEXT,
    created  TEXT NOT NULL DEFAULT (datetime('now'))
  )`);

  // Packet logs
  db.run(`CREATE TABLE IF NOT EXISTS packet_logs (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    time    TEXT NOT NULL,
    src     TEXT NOT NULL,
    dst     TEXT NOT NULL,
    action  TEXT NOT NULL,
    alert   TEXT,
    created TEXT NOT NULL DEFAULT (datetime('now'))
  )`);

  // Blocked IPs (blacklist)
  db.run(`CREATE TABLE IF NOT EXISTS blacklist (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ip      TEXT UNIQUE NOT NULL,
    geo     TEXT,
    reason  TEXT,
    time    TEXT NOT NULL DEFAULT (datetime('now'))
  )`);

  // IPS config
  db.run(`CREATE TABLE IF NOT EXISTS ips_config (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    threshold INTEGER NOT NULL DEFAULT 3,
    duration  INTEGER NOT NULL DEFAULT 30
  )`);

  // Seed default admin user
  db.get(`SELECT id FROM users WHERE username = 'admin'`, (err, row) => {
    if (!row) {
      const hash = hashPassword('admin123');
      db.run(`INSERT INTO users (username, password, role, active) VALUES (?,?,?,?)`,
        ['admin', hash, 'Administrator', 1]);
      db.run(`INSERT INTO users (username, password, role, active) VALUES (?,?,?,?)`,
        ['analyst', hashPassword('analyst123'), 'Security Analyst', 1]);
      db.run(`INSERT INTO users (username, password, role, active) VALUES (?,?,?,?)`,
        ['viewer', hashPassword('view123'), 'Viewer', 1]);
      console.log('✅  Default users seeded (admin / analyst / viewer)');
    }
  });

  // Seed IPS config row
  db.run(`INSERT OR IGNORE INTO ips_config (id, threshold, duration) VALUES (1, 3, 30)`);

  // Seed a default firewall rule
  db.get(`SELECT id FROM firewall_rules LIMIT 1`, (err, row) => {
    if (!row) {
      db.run(`INSERT INTO firewall_rules (src, dst, proto, port, action) VALUES (?,?,?,?,?)`,
        ['0.0.0.0/0', '0.0.0.0/0', 'TCP', 23, 'BLOCK']);
      console.log('✅  Default firewall rule seeded (block Telnet port 23)');
    }
  });
});

// ─── Helpers ──────────────────────────────────────────────────
function hashPassword(plain) {
  return crypto.createHash('sha256').update(plain + JWT_SECRET).digest('hex');
}

function generateToken(user) {
  // Simple JWT-like token (base64 payload + HMAC signature)
  const payload = Buffer.from(JSON.stringify({
    id: user.id, username: user.username, role: user.role,
    exp: Date.now() + 24 * 60 * 60 * 1000   // 24 h
  })).toString('base64');
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(payload).digest('hex');
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  try {
    const [payload, sig] = token.split('.');
    const expected = crypto.createHmac('sha256', JWT_SECRET).update(payload).digest('hex');
    if (sig !== expected) return null;
    const data = JSON.parse(Buffer.from(payload, 'base64').toString());
    if (data.exp < Date.now()) return null;
    return data;
  } catch { return null; }
}

// Auth middleware
function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token  = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'No token provided' });
  const user = verifyToken(token);
  if (!user) return res.status(401).json({ error: 'Invalid or expired token' });
  req.user = user;
  next();
}

// Admin-only middleware
function requireAdmin(req, res, next) {
  if (req.user.role !== 'Administrator')
    return res.status(403).json({ error: 'Administrator access required' });
  next();
}

function dbAll(sql, params = []) {
  return new Promise((res, rej) => db.all(sql, params, (e, rows) => e ? rej(e) : res(rows)));
}
function dbGet(sql, params = []) {
  return new Promise((res, rej) => db.get(sql, params, (e, row) => e ? rej(e) : res(row)));
}
function dbRun(sql, params = []) {
  return new Promise((res, rej) => db.run(sql, params, function(e) { e ? rej(e) : res(this); }));
}

// ============================================================
//  ROUTES
// ============================================================

// ── Auth ─────────────────────────────────────────────────────
app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password)
    return res.status(400).json({ error: 'Username and password required' });

  const user = await dbGet(`SELECT * FROM users WHERE username = ?`, [username]);
  if (!user || !user.active)
    return res.status(401).json({ error: 'Invalid credentials or account disabled' });

  if (user.password !== hashPassword(password))
    return res.status(401).json({ error: 'Invalid credentials' });

  const token = generateToken(user);
  res.json({
    token,
    user: { id: user.id, username: user.username, role: user.role }
  });
});

app.post('/api/auth/logout', requireAuth, (req, res) => {
  // Client should discard the token
  res.json({ message: 'Logged out successfully' });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json(req.user);
});

// ── Users ─────────────────────────────────────────────────────
app.get('/api/users', requireAuth, requireAdmin, async (req, res) => {
  const rows = await dbAll(`SELECT id, username, role, active, created FROM users ORDER BY id`);
  res.json(rows);
});

app.post('/api/users', requireAuth, requireAdmin, async (req, res) => {
  const { username, password, role } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Username and password required' });

  const exists = await dbGet(`SELECT id FROM users WHERE username = ?`, [username]);
  if (exists) return res.status(409).json({ error: 'Username already exists' });

  await dbRun(
    `INSERT INTO users (username, password, role, active) VALUES (?,?,?,1)`,
    [username, hashPassword(password), role || 'Viewer']
  );
  res.status(201).json({ message: `User "${username}" created successfully` });
});

app.put('/api/users/:id/toggle', requireAuth, requireAdmin, async (req, res) => {
  const user = await dbGet(`SELECT * FROM users WHERE id = ?`, [req.params.id]);
  if (!user) return res.status(404).json({ error: 'User not found' });
  if (user.username === 'admin') return res.status(400).json({ error: 'Cannot disable admin account' });

  await dbRun(`UPDATE users SET active = ? WHERE id = ?`, [user.active ? 0 : 1, user.id]);
  res.json({ message: `User "${user.username}" ${user.active ? 'disabled' : 'enabled'}` });
});

app.delete('/api/users/:id', requireAuth, requireAdmin, async (req, res) => {
  const user = await dbGet(`SELECT * FROM users WHERE id = ?`, [req.params.id]);
  if (!user) return res.status(404).json({ error: 'User not found' });
  if (user.username === 'admin') return res.status(400).json({ error: 'Cannot delete admin account' });

  await dbRun(`DELETE FROM users WHERE id = ?`, [user.id]);
  res.json({ message: `User "${user.username}" deleted` });
});

// ── Firewall Rules ────────────────────────────────────────────
app.get('/api/firewall/rules', requireAuth, async (req, res) => {
  const rules = await dbAll(`SELECT * FROM firewall_rules ORDER BY id`);
  res.json(rules);
});

app.post('/api/firewall/rules', requireAuth, async (req, res) => {
  const { src, dst, proto, port, action } = req.body;
  if (!src) return res.status(400).json({ error: 'Source IP is required' });

  const result = await dbRun(
    `INSERT INTO firewall_rules (src, dst, proto, port, action) VALUES (?,?,?,?,?)`,
    [src, dst || '0.0.0.0/0', proto || 'ANY', parseInt(port) || 0, action || 'ALLOW']
  );
  res.status(201).json({ id: result.lastID, message: 'Firewall rule added' });
});

app.delete('/api/firewall/rules/:id', requireAuth, async (req, res) => {
  await dbRun(`DELETE FROM firewall_rules WHERE id = ?`, [req.params.id]);
  res.json({ message: 'Rule deleted' });
});

// Firewall check (called by frontend when processing a packet)
app.post('/api/firewall/check', requireAuth, async (req, res) => {
  const { src, dst, proto, port } = req.body;
  const rules = await dbAll(`SELECT * FROM firewall_rules ORDER BY id`);

  for (const r of rules) {
    const srcMatch  = r.src === '0.0.0.0/0' || src.startsWith(r.src.replace('/24','').replace('/0',''));
    const protoMatch = r.proto === 'ANY' || r.proto === proto;
    const portMatch  = r.port === 0 || r.port === parseInt(port);
    if (srcMatch && protoMatch && portMatch) {
      return res.json({ allowed: r.action === 'ALLOW', reason: `Rule #${r.id}: ${r.action}` });
    }
  }
  res.json({ allowed: true, reason: 'Default allow' });
});

// ── Alerts ────────────────────────────────────────────────────
app.get('/api/alerts', requireAuth, async (req, res) => {
  const limit = parseInt(req.query.limit) || 100;
  const rows  = await dbAll(`SELECT * FROM alerts ORDER BY id DESC LIMIT ?`, [limit]);
  res.json(rows);
});

app.post('/api/alerts', requireAuth, async (req, res) => {
  const { time, src, geo, type, severity, detail } = req.body;
  await dbRun(
    `INSERT INTO alerts (time, src, geo, type, severity, detail) VALUES (?,?,?,?,?,?)`,
    [time, src, geo, type, severity, detail]
  );
  res.status(201).json({ message: 'Alert saved' });
});

app.delete('/api/alerts', requireAuth, async (req, res) => {
  await dbRun(`DELETE FROM alerts`);
  res.json({ message: 'All alerts cleared' });
});

// ── Packet Logs ───────────────────────────────────────────────
app.get('/api/logs', requireAuth, async (req, res) => {
  const limit = parseInt(req.query.limit) || 100;
  const rows  = await dbAll(`SELECT * FROM packet_logs ORDER BY id DESC LIMIT ?`, [limit]);
  res.json(rows);
});

app.post('/api/logs', requireAuth, async (req, res) => {
  const { time, src, dst, action, alert } = req.body;
  await dbRun(
    `INSERT INTO packet_logs (time, src, dst, action, alert) VALUES (?,?,?,?,?)`,
    [time, src, dst, action, alert || 'Clean']
  );
  res.status(201).json({ message: 'Log saved' });
});

app.delete('/api/logs', requireAuth, async (req, res) => {
  await dbRun(`DELETE FROM packet_logs`);
  res.json({ message: 'Packet logs cleared' });
});

// Export logs as CSV
app.get('/api/logs/export', requireAuth, async (req, res) => {
  const rows = await dbAll(`SELECT * FROM packet_logs ORDER BY id DESC`);
  let csv = 'Time,Source,Destination,Action,Alert\n';
  rows.forEach(r => {
    csv += `"${r.time}","${r.src}","${r.dst}","${r.action}","${r.alert}"\n`;
  });
  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', `attachment; filename=securenet_logs_${Date.now()}.csv`);
  res.send(csv);
});

// ── Blacklist ─────────────────────────────────────────────────
app.get('/api/blacklist', requireAuth, async (req, res) => {
  const rows = await dbAll(`SELECT * FROM blacklist ORDER BY id DESC`);
  res.json(rows);
});

app.post('/api/blacklist', requireAuth, async (req, res) => {
  const { ip, geo, reason } = req.body;
  if (!ip) return res.status(400).json({ error: 'IP address required' });

  await dbRun(
    `INSERT OR IGNORE INTO blacklist (ip, geo, reason) VALUES (?,?,?)`,
    [ip, geo || 'Unknown', reason || 'Manual block']
  );
  res.status(201).json({ message: `IP ${ip} blocked` });
});

app.delete('/api/blacklist/:ip', requireAuth, async (req, res) => {
  await dbRun(`DELETE FROM blacklist WHERE ip = ?`, [decodeURIComponent(req.params.ip)]);
  res.json({ message: 'IP unblocked' });
});

// ── IPS Config ────────────────────────────────────────────────
app.get('/api/ips/config', requireAuth, async (req, res) => {
  const config = await dbGet(`SELECT * FROM ips_config WHERE id = 1`);
  res.json(config);
});

app.put('/api/ips/config', requireAuth, requireAdmin, async (req, res) => {
  const { threshold, duration } = req.body;
  await dbRun(
    `UPDATE ips_config SET threshold = ?, duration = ? WHERE id = 1`,
    [parseInt(threshold) || 3, parseInt(duration) || 30]
  );
  res.json({ message: 'IPS configuration updated' });
});

// ── Dashboard Stats ───────────────────────────────────────────
app.get('/api/stats', requireAuth, async (req, res) => {
  const [packets, alerts, blocked, rules] = await Promise.all([
    dbGet(`SELECT COUNT(*) as count FROM packet_logs`),
    dbGet(`SELECT COUNT(*) as count FROM alerts`),
    dbGet(`SELECT COUNT(*) as count FROM blacklist`),
    dbGet(`SELECT COUNT(*) as count FROM firewall_rules`),
  ]);
  res.json({
    packets: packets.count,
    alerts:  alerts.count,
    blocked: blocked.count,
    rules:   rules.count,
  });
});

// Report summary
app.get('/api/report', requireAuth, async (req, res) => {
  const [stats, criticalAlerts, topAttackers, topCountries] = await Promise.all([
    dbAll(`SELECT severity, COUNT(*) as count FROM alerts GROUP BY severity`),
    dbAll(`SELECT * FROM alerts WHERE severity IN ('Critical','High') ORDER BY id DESC LIMIT 10`),
    dbAll(`SELECT src, COUNT(*) as count FROM alerts GROUP BY src ORDER BY count DESC LIMIT 5`),
    dbAll(`SELECT geo, COUNT(*) as count FROM alerts GROUP BY geo ORDER BY count DESC LIMIT 6`),
  ]);
  res.json({ stats, criticalAlerts, topAttackers, topCountries });
});

// ── Health check ──────────────────────────────────────────────
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', time: new Date().toISOString(), version: '1.0.0' });
});

// ── Serve frontend for all other routes ───────────────────────
app.get('*', (req, res) => {
  const index = path.join(__dirname, 'public', 'index.html');
  if (fs.existsSync(index)) res.sendFile(index);
  else res.json({ message: 'SecureNet Pro API is running. Place securenet.html in /public/index.html' });
});

// ── Error handler ─────────────────────────────────────────────
app.use((err, req, res, next) => {
  console.error('Server error:', err);
  res.status(500).json({ error: 'Internal server error' });
});

// ── Start ─────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`\n🛡️  SecureNet Pro Backend running on http://localhost:${PORT}`);
  console.log(`📦  Database: ${DB_FILE}`);
  console.log(`🔑  Default login: admin / admin123\n`);
});
