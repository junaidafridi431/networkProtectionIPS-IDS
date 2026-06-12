// ============================================================
//  routes/auth.js  —  Login / Logout / Profile
// ============================================================
const express = require('express');
const bcrypt  = require('bcryptjs');
const jwt     = require('jsonwebtoken');
const db      = require('../database');
const { verifyToken, JWT_SECRET } = require('../middleware/auth');

const router = express.Router();

// ── POST /api/auth/login ──────────────────────────────────
router.post('/login', (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Username aur password dono daalo.' });
  }

  const user = db.prepare('SELECT * FROM users WHERE username = ? AND active = 1').get(username);

  if (!user || !bcrypt.compareSync(password, user.password)) {
    return res.status(401).json({ error: 'Username ya password galat hai.' });
  }

  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: '8h' }
  );

  res.json({
    message: `Welcome, ${user.username}!`,
    token,
    user: {
      id:       user.id,
      username: user.username,
      role:     user.role,
    },
  });
});

// ── GET /api/auth/me ──────────────────────────────────────
router.get('/me', verifyToken, (req, res) => {
  const user = db.prepare('SELECT id, username, role, active, created_at FROM users WHERE id = ?')
                 .get(req.user.id);
  if (!user) return res.status(404).json({ error: 'User nahi mila.' });
  res.json(user);
});

// ── POST /api/auth/logout ─────────────────────────────────
// JWT is stateless — logout is handled client-side by deleting the token.
// This endpoint just returns a confirmation message.
router.post('/logout', verifyToken, (req, res) => {
  res.json({ message: `"${req.user.username}" logout ho gaya. Token delete karo client side se.` });
});

module.exports = router;
