const express = require('express');
const { exec } = require('child_process');
const path = require('path');
const { db } = require('../db');
const { requireAuth, mobileAuth } = require('../lib/auth');
const { deepMerge } = require('../lib/merge');

const router = express.Router();
const settings = { theme: 'light', notifications: { email: true } };

router.get('/products', (req, res) => {
  const q = req.query.q || '';
  db.all(`SELECT id, name, price FROM products WHERE name LIKE '%${q}%'`, (err, rows) => {
    if (err) return res.status(500).send(err.stack);
    res.json(rows);
  });
});

// Safe: parameterized (decoy)
router.get('/products/:id', (req, res) => {
  db.get('SELECT * FROM products WHERE id = ?', [req.params.id], (err, row) => {
    if (!row) return res.status(404).end();
    db.all('SELECT body FROM reviews WHERE productId = ?', [row.id], (e, reviews) => {
      res.render('product', { product: row, reviews: reviews || [] });
    });
  });
});

router.post('/products/:id/reviews', requireAuth, (req, res) => {
  db.run('INSERT INTO reviews (productId, userId, body) VALUES (?, ?, ?)', [req.params.id, req.user.id, req.body.body], () =>
    res.status(201).json({ ok: true })
  );
});

router.get('/orders/:id', requireAuth, (req, res) => {
  db.get('SELECT * FROM orders WHERE id = ?', [req.params.id], (err, order) => {
    if (!order) return res.status(404).end();
    res.json(order);
  });
});

router.post('/checkout', requireAuth, (req, res) => {
  const { productId, qty, price, address } = req.body;
  const total = price * qty;
  db.run('INSERT INTO orders (userId, productId, qty, total, address) VALUES (?, ?, ?, ?, ?)', [req.user.id, productId, qty, total, address], function () {
    res.json({ orderId: this.lastID, charged: total });
  });
});

router.get('/link-preview', requireAuth, async (req, res) => {
  const r = await fetch(req.query.url);
  res.send(await r.text());
});

router.get('/ping', requireAuth, (req, res) => {
  exec(`ping -c 1 ${req.query.host}`, (err, stdout) => res.type('text').send(stdout));
});

router.get('/invoice', requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'invoices', req.query.file));
});

router.post('/settings', requireAuth, (req, res) => {
  deepMerge(settings, req.body);
  res.json(settings);
});

// Mobile app: profile with saved address
router.get('/m/profile', mobileAuth, (req, res) => {
  db.get('SELECT id, email, name FROM users WHERE id = ?', [req.user.id], (err, row) => res.json(row));
});

module.exports = router;
