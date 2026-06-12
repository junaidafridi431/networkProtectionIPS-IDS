// ============================================================
//  routes/logs.js  —  Packet Logs
// ============================================================
const express = require('express');
const db      = require('../database');
const { verifyToken, analystOrAdmin } = require('../middleware/auth');

const router = express.Router();
router.use(verifyToken);

// GET /api/logs  —  list logs (newest first)
router.get('/', (req, res) => {
  const limit  = parseInt(req.query.limit)  || 200;
  const offset = parseInt(req.query.offset) || 0;
  const logs = db.prepare(
    'SELECT * FROM packet_logs ORDER BY id DESC LIMIT ? OFFSET ?'
  ).all(limit, offset);
  res.json(logs);
});

// POST /api/logs  —  add packet log
router.post('/', analystOrAdmin, (req, res) => {
  const { src, dst, proto, port, action, alert_msg } = req.body;
  if (!src || !dst || !action) {
    return res.status(400).json({ error: 'src, dst, aur action zaroori hain.' });
  }
  const result = db.prepare(
    'INSERT INTO packet_logs (src, dst, proto, port, action, alert_msg) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(src, dst, proto || null, parseInt(port) || null, action, alert_msg || null);

  res.status(201).json({ message: 'Log save ho gaya.', id: result.lastInsertRowid });
});

// DELETE /api/logs  —  clear all
router.delete('/', analystOrAdmin, (req, res) => {
  const count = db.prepare('SELECT COUNT(*) as c FROM packet_logs').get().c;
  db.prepare('DELETE FROM packet_logs').run();
  res.json({ message: `${count} logs delete ho gaye.` });
});

// GET /api/logs/export  —  CSV export
router.get('/export', (req, res) => {
  const logs = db.prepare('SELECT * FROM packet_logs ORDER BY id DESC').all();
  let csv = 'ID,Time,Source,Destination,Protocol,Port,Action,Alert\n';
  for (const l of logs) {
    csv += `"${l.id}","${l.time}","${l.src}","${l.dst}","${l.proto || ''}","${l.port || ''}","${l.action}","${l.alert_msg || ''}"\n`;
  }
  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', `attachment; filename="securenet_logs_${Date.now()}.csv"`);
  res.send(csv);
});

module.exports = router;
