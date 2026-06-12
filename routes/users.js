// ============================================================
//  routes/users.js  —  User CRUD (Admin only)
// ============================================================
const express = require('express');
const bcrypt  = require('bcryptjs');
const db      = require('../database');
const { verifyToken, adminOnly } = require('../middleware/auth');

const router = express.Router();
router.use(verifyToken); // All routes need login

// ── GET /api/users  —  List all users ────────────────────
router.get('/', adminOnly, (req, res) => {
  const users = db.prepare(
    'SELECT id, username, role, active, created_at FROM users ORDER BY id ASC'
  ).all();
  res.json(users);
});

// ── POST /api/users  —  Add new user ─────────────────────
router.post('/', adminOnly, (req, res) => {
  const { username, password, role } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Username aur password zaroori hain.' });
  }

  const validRoles = ['Administrator', 'Security Analyst', 'Viewer'];
  const userRole = validRoles.includes(role) ? role : 'Viewer';

  const exists = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
  if (exists) {
    return res.status(409).json({ error: 'Yeh username pehle se mojood hai.' });
  }

  const hashed = bcrypt.hashSync(password, 10);
  const result = db.prepare(
    'INSERT INTO users (username, password, role, active) VALUES (?, ?, ?, 1)'
  ).run(username, hashed, userRole);

  res.status(201).json({
    message: `User "${username}" successfully add ho gaya.`,
    id: result.lastInsertRowid,
    username,
    role: userRole,
    active: true,
  });
});

// ── PATCH /api/users/:id/toggle  —  Enable/Disable user ──
router.patch('/:id/toggle', adminOnly, (req, res) => {
  const { id } = req.params;

  // Prevent disabling yourself
  if (parseInt(id) === req.user.id) {
    return res.status(400).json({ error: 'Aap apne aap ko disable nahi kar sakte.' });
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!user) return res.status(404).json({ error: 'User nahi mila.' });

  const newStatus = user.active ? 0 : 1;
  db.prepare('UPDATE users SET active = ? WHERE id = ?').run(newStatus, id);

  res.json({
    message: `User "${user.username}" ${newStatus ? 'enable' : 'disable'} ho gaya.`,
    active: !!newStatus,
  });
});

// ── DELETE /api/users/:id  —  Delete user ────────────────
router.delete('/:id', adminOnly, (req, res) => {
  const { id } = req.params;

  if (parseInt(id) === req.user.id) {
    return res.status(400).json({ error: 'Aap apna khud ka account delete nahi kar sakte.' });
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!user) return res.status(404).json({ error: 'User nahi mila.' });

  db.prepare('DELETE FROM users WHERE id = ?').run(id);
  res.json({ message: `User "${user.username}" delete ho gaya.` });
});

// ── PATCH /api/users/:id/password  —  Change password ────
router.patch('/:id/password', adminOnly, (req, res) => {
  const { id } = req.params;
  const { password } = req.body;

  if (!password || password.length < 6) {
    return res.status(400).json({ error: 'Password kam az kam 6 characters ka hona chahiye.' });
  }

  const user = db.prepare('SELECT id FROM users WHERE id = ?').get(id);
  if (!user) return res.status(404).json({ error: 'User nahi mila.' });

  const hashed = bcrypt.hashSync(password, 10);
  db.prepare('UPDATE users SET password = ? WHERE id = ?').run(hashed, id);

  res.json({ message: 'Password successfully update ho gaya.' });
});

module.exports = router;
