// ============================================================
//  routes/alerts.js  —  Security Alerts
// ============================================================
const express = require('express');
const db      = require('../database');
const { verifyToken, analystOrAdmin } = require('../middleware/auth');

const router = express.Router();
router.use(verifyToken);

// GET  /api/alerts  —  list (newest first, max 200)
router.get('/', (req, res) => {
  const limit  = parseInt(req.query.limit)  || 200;
  const offset = parseInt(req.query.offset) || 0;
  const alerts = db.prepare(
    'SELECT * FROM alerts ORDER BY id DESC LIMIT ? OFFSET ?'
  ).all(limit, offset);
  res.json(alerts);
});

// POST /api/alerts  —  create alert
router.post('/', analystOrAdmin, (req, res) => {
  const { src, geo, type, severity, detail } = req.body;
  if (!src || !type || !severity) {
    return res.status(400).json({ error: 'src, type, aur severity zaroori hain.' });
  }
  const validSev = ['Critical', 'High', 'Medium', 'Low'];
  const sev = validSev.includes(severity) ? severity : 'Medium';

  const result = db.prepare(
    'INSERT INTO alerts (src, geo, type, severity, detail) VALUES (?, ?, ?, ?, ?)'
  ).run(src, geo || null, type, sev, detail || null);

  res.status(201).json({ message: 'Alert record ho gaya.', id: result.lastInsertRowid });
});

// DELETE /api/alerts  —  clear all
router.delete('/', analystOrAdmin, (req, res) => {
  const count = db.prepare('SELECT COUNT(*) as c FROM alerts').get().c;
  db.prepare('DELETE FROM alerts').run();
  res.json({ message: `${count} alerts delete ho gaye.` });
});

module.exports = router;
