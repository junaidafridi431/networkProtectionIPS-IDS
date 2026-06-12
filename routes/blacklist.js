// ============================================================
//  routes/blacklist.js  —  IPS Blacklist + Config
// ============================================================
const express = require('express');
const db      = require('../database');
const { verifyToken, analystOrAdmin, adminOnly } = require('../middleware/auth');

const router = express.Router();
router.use(verifyToken);

// ── BLACKLIST ─────────────────────────────────────────────

// GET /api/blacklist  —  list all blocked IPs
router.get('/', (req, res) => {
  const list = db.prepare('SELECT * FROM blacklist ORDER BY id DESC').all();
  res.json(list);
});

// POST /api/blacklist  —  block an IP
router.post('/', analystOrAdmin, (req, res) => {
  const { ip, geo, reason } = req.body;
  if (!ip) return res.status(400).json({ error: 'IP address zaroori hai.' });

  // Check if already blocked
  const existing = db.prepare('SELECT id FROM blacklist WHERE ip = ?').get(ip);
  if (existing) {
    return res.status(409).json({ error: `IP ${ip} pehle se blacklist mein hai.` });
  }

  const result = db.prepare(
    'INSERT INTO blacklist (ip, geo, reason) VALUES (?, ?, ?)'
  ).run(ip, geo || null, reason || 'Manual block');

  res.status(201).json({
    message: `IP ${ip} blacklist ho gaya.`,
    id: result.lastInsertRowid,
    ip, geo, reason,
  });
});

// DELETE /api/blacklist/:id  —  unblock IP by id
router.delete('/:id', analystOrAdmin, (req, res) => {
  const entry = db.prepare('SELECT * FROM blacklist WHERE id = ?').get(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Blacklist entry nahi mili.' });

  db.prepare('DELETE FROM blacklist WHERE id = ?').run(req.params.id);
  res.json({ message: `IP ${entry.ip} unblock ho gaya.` });
});

// DELETE /api/blacklist/ip/:ip  —  unblock by IP string
router.delete('/ip/:ip', analystOrAdmin, (req, res) => {
  const entry = db.prepare('SELECT * FROM blacklist WHERE ip = ?').get(req.params.ip);
  if (!entry) return res.status(404).json({ error: 'Yeh IP blacklist mein nahi hai.' });

  db.prepare('DELETE FROM blacklist WHERE ip = ?').run(req.params.ip);
  res.json({ message: `IP ${req.params.ip} unblock ho gaya.` });
});

// ── IPS CONFIG ────────────────────────────────────────────

// GET /api/blacklist/config  —  get IPS config
router.get('/config', (req, res) => {
  const cfg = db.prepare('SELECT * FROM ips_config WHERE id = 1').get();
  res.json(cfg || { threshold: 3, duration: 30 });
});

// PUT /api/blacklist/config  —  update IPS config
router.put('/config', analystOrAdmin, (req, res) => {
  const threshold = parseInt(req.body.threshold) || 3;
  const duration  = parseInt(req.body.duration)  || 30;

  db.prepare(
    `INSERT INTO ips_config (id, threshold, duration, updated_at)
     VALUES (1, ?, ?, datetime('now'))
     ON CONFLICT(id) DO UPDATE SET threshold=excluded.threshold,
     duration=excluded.duration, updated_at=excluded.updated_at`
  ).run(threshold, duration);

  res.json({
    message: `IPS config update ho gaya: threshold=${threshold}, duration=${duration}min`,
    threshold,
    duration,
  });
});

module.exports = router;
