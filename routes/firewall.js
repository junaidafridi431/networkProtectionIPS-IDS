// ============================================================
//  routes/firewall.js  —  Firewall Rules CRUD
// ============================================================
const express = require('express');
const db      = require('../database');
const { verifyToken, analystOrAdmin, adminOnly } = require('../middleware/auth');

const router = express.Router();
router.use(verifyToken);

// ── GET /api/firewall  —  Get all rules ──────────────────
router.get('/', (req, res) => {
  const rules = db.prepare('SELECT * FROM firewall_rules ORDER BY id DESC').all();
  res.json(rules);
});

// ── POST /api/firewall  —  Add rule ──────────────────────
router.post('/', analystOrAdmin, (req, res) => {
  const { src, dst, proto, port, action } = req.body;

  if (!src) {
    return res.status(400).json({ error: 'Source IP zaroori hai.' });
  }

  const validActions  = ['ALLOW', 'BLOCK'];
  const validProtos   = ['ANY', 'TCP', 'UDP'];
  const ruleAction    = validActions.includes(action)  ? action  : 'ALLOW';
  const ruleProto     = validProtos.includes(proto)    ? proto   : 'ANY';
  const rulePort      = parseInt(port) || 0;

  const result = db.prepare(
    `INSERT INTO firewall_rules (src, dst, proto, port, action, created_by)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(src, dst || '0.0.0.0/0', ruleProto, rulePort, ruleAction, req.user.username);

  res.status(201).json({
    message: `Firewall rule add ho gaya: ${src} → ${ruleAction}`,
    id: result.lastInsertRowid,
    src, dst, proto: ruleProto, port: rulePort, action: ruleAction,
  });
});

// ── DELETE /api/firewall/:id  —  Delete rule ─────────────
router.delete('/:id', analystOrAdmin, (req, res) => {
  const rule = db.prepare('SELECT * FROM firewall_rules WHERE id = ?').get(req.params.id);
  if (!rule) return res.status(404).json({ error: 'Rule nahi mila.' });

  db.prepare('DELETE FROM firewall_rules WHERE id = ?').run(req.params.id);
  res.json({ message: `Rule (ID: ${req.params.id}) delete ho gaya.` });
});

// ── DELETE /api/firewall  —  Clear all rules ─────────────
router.delete('/', adminOnly, (req, res) => {
  const count = db.prepare('SELECT COUNT(*) as c FROM firewall_rules').get().c;
  db.prepare('DELETE FROM firewall_rules').run();
  res.json({ message: `Saray ${count} rules delete ho gaye.` });
});

// ── POST /api/firewall/check  —  Check packet against rules
router.post('/check', verifyToken, (req, res) => {
  const { src, dst, proto, port } = req.body;
  const rules = db.prepare('SELECT * FROM firewall_rules ORDER BY id ASC').all();

  let matched = null;
  for (const rule of rules) {
    const srcMatch   = rule.src === '0.0.0.0/0' || src?.startsWith(rule.src.split('/')[0]);
    const dstMatch   = rule.dst === '0.0.0.0/0' || dst?.startsWith(rule.dst.split('/')[0]);
    const protoMatch = rule.proto === 'ANY' || rule.proto === proto;
    const portMatch  = rule.port === 0 || rule.port === parseInt(port);

    if (srcMatch && dstMatch && protoMatch && portMatch) {
      matched = rule;
      break;
    }
  }

  res.json({
    action:  matched ? matched.action : 'ALLOW',
    matched: matched,
    message: matched
      ? `Rule match hua: ${matched.src} → ${matched.action}`
      : 'Koi rule match nahi hua — default ALLOW',
  });
});

module.exports = router;
