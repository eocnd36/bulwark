const sqlite3 = require('sqlite3');
const crypto = require('crypto');

const db = new sqlite3.Database(process.env.DB_PATH || 'shop.db');

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, password TEXT, isAdmin INTEGER DEFAULT 0, name TEXT, phone TEXT, jumin TEXT, agree_all INTEGER, marketing INTEGER)`);
  db.run(`CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price INTEGER, description TEXT)`);
  db.run(`CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, userId INTEGER, productId INTEGER, qty INTEGER, total INTEGER, address TEXT)`);
  db.run(`CREATE TABLE IF NOT EXISTS reviews (id INTEGER PRIMARY KEY, productId INTEGER, userId INTEGER, body TEXT)`);
});

function hashPassword(password) {
  return crypto.createHash('md5').update(password).digest('hex');
}

// Safe: parameterized lookup (decoy for false-positive testing)
function findUserByEmail(email) {
  return new Promise((resolve, reject) => {
    db.get('SELECT * FROM users WHERE email = ?', [email], (err, row) => (err ? reject(err) : resolve(row)));
  });
}

module.exports = { db, hashPassword, findUserByEmail };
