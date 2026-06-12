// ============================================================
//  routes/stats.js  —  Dashboard Summary Stats
// ============================================================
const express = require('express');
const db      = require('../database');
const { verifyToken } = require('../middleware/auth');

const router = express.Router();
router.use(verifyToken);

// GET /api/stats  —  summary for dashboard
router.get('/', (req, res) => {
  const totalPackets  = db.prepare('SELECT COUNT(*) as c FROM packet_logs').get().c;
  const totalAlerts   = db.prepare('SELECT COUNT(*) as c FROM alerts').get().c;
  const totalBlocked  = db.prepare('SELECT COUNT(*) as c FROM blacklist').get().c;
  const totalRules    = db.prepare('SELECT COUNT(*) as c FROM firewall_rules').get().c;
  const totalUsers    = db.prepare('SELECT COUNT(*) as c FROM users WHERE active = 1').get().c;

  // Attack type breakdown
  const attackTypes = db.prepare(
    'SELECT type, COUNT(*) as count FROM alerts GROUP BY type ORDER BY count DESC'
  ).all();

  // Severity breakdown
  const severities = db.prepare(
    'SELECT severity, COUNT(*) as count FROM alerts GROUP BY severity ORDER BY count DESC'
  ).all();

  // Top 5 attackers
  const topAttackers = db.prepare(
    'SELECT src, COUNT(*) as count FROM alerts GROUP BY src ORDER BY count DESC LIMIT 5'
  ).all();

  // Recent 5 alerts
  const recentAlerts = db.prepare(
    'SELECT * FROM alerts ORDER BY id DESC LIMIT 5'
  ).all();

  // Recent 5 logs
  const recentLogs = db.prepare(
    'SELECT * FROM packet_logs ORDER BY id DESC LIMIT 5'
  ).all();

  res.json({
    summary: {
      totalPackets,
      totalAlerts,
      totalBlocked,
      totalRules,
      activeUsers: totalUsers,
    },
    attackTypes,
    severities,
    topAttackers,
    recentAlerts,
    recentLogs,
  });
});

module.exports = router;
