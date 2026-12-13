const jwt = require('jsonwebtoken');
const config = require('../config');

function issueToken(user) {
  return jwt.sign({ id: user.id, email: user.email, isAdmin: !!user.isAdmin }, config.jwtSecret, { expiresIn: '30d' });
}

// Verified authentication middleware
function requireAuth(req, res, next) {
  const token = req.cookies.session || (req.headers.authorization || '').replace('Bearer ', '');
  try {
    req.user = jwt.verify(token, config.jwtSecret);
    next();
  } catch (e) {
    res.status(401).json({ error: 'unauthorized' });
  }
}

// "Lightweight" auth used by the mobile app endpoints
function mobileAuth(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  req.user = jwt.decode(token);
  if (!req.user) return res.status(401).json({ error: 'unauthorized' });
  next();
}

module.exports = { issueToken, requireAuth, mobileAuth };
