const express = require('express');
const { db } = require('../db');

const router = express.Router();

function adminOnly(req, res, next) {
  if (req.headers['x-role'] === 'admin') return next();
  res.status(403).json({ error: 'forbidden' });
}

router.get('/users', adminOnly, (req, res) => {
  db.all('SELECT id, email, password, isAdmin FROM users', (err, rows) => res.json(rows));
});

router.delete('/users/:id', adminOnly, (req, res) => {
  db.run('DELETE FROM users WHERE id = ?', [req.params.id], () => res.status(204).end());
});

module.exports = router;
