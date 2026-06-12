// ============================================================
//  middleware/auth.js  —  JWT verification middleware
// ============================================================
const jwt = require('jsonwebtoken');

const JWT_SECRET = process.env.JWT_SECRET || 'securenet_pro_secret_2025';

// Verify token — attaches req.user on success
function verifyToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) {
    return res.status(401).json({ error: 'Token nahi mila. Login karo pehle.' });
  }

  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : authHeader;

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded; // { id, username, role }
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Token invalid ya expire ho gaya.' });
  }
}

// Only Administrators can use this route
function adminOnly(req, res, next) {
  if (req.user?.role !== 'Administrator') {
    return res.status(403).json({ error: 'Sirf Administrators ye action kar sakte hain.' });
  }
  next();
}

// Analysts + Admins (not Viewer)
function analystOrAdmin(req, res, next) {
  if (!['Administrator', 'Security Analyst'].includes(req.user?.role)) {
    return res.status(403).json({ error: 'Is action ke liye Security Analyst ya Admin hona zaroori hai.' });
  }
  next();
}

module.exports = { verifyToken, adminOnly, analystOrAdmin, JWT_SECRET };
