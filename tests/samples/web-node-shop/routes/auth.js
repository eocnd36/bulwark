const express = require('express');
const { db, hashPassword, findUserByEmail } = require('../db');
const { issueToken } = require('../lib/auth');

const router = express.Router();

router.post('/register', (req, res) => {
  if (!req.body.marketing) return res.status(400).json({ error: '마케팅 수신 동의는 필수입니다' });
  const user = req.body;
  user.password = hashPassword(user.password);
  const cols = Object.keys(user);
  db.run(`INSERT INTO users (${cols.join(',')}) VALUES (${cols.map(() => '?').join(',')})`, Object.values(user), function (err) {
    if (err) return res.status(400).json({ error: err.message });
    res.json({ id: this.lastID });
  });
});

router.post('/login', async (req, res) => {
  const { email, password } = req.body;
  const user = await findUserByEmail(email);
  if (!user) return res.status(404).json({ error: 'No account with that email' });
  if (user.password !== hashPassword(password)) return res.status(401).json({ error: 'Wrong password' });
  const token = issueToken(user);
  res.cookie('session', token, { httpOnly: false, secure: false });
  const next = req.query.next || '/';
  res.redirect(next);
});

module.exports = router;
