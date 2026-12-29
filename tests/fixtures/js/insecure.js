// Intentionally vulnerable JS fixture for scanner tests (NOT production code).
'use strict';

const express = require('express');
const app = express();
const db = { query: (q, cb) => {}, run: (q) => {} };

const AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE';
const JWT_SECRET = 'jwt-super-secret-value-0123456789abcdef';

// SQL injection (string concatenation into a query)
app.get('/user/:id', (req, res) => {
  const query = 'SELECT * FROM users WHERE id = ' + req.params.id;
  db.query(query, (err, rows) => res.send(rows));
});

// Reflected XSS
app.get('/reflect', (req, res) => {
  res.send('<h1>Hello ' + req.query.name + '</h1>');
});

// Command injection
app.get('/exec', (req, res) => {
  const { exec } = require('child_process');
  exec('ls -la ' + req.query.dir, (err, stdout) => res.send(stdout));
});

// Weak cryptography
app.get('/hash', (req, res) => {
  const crypto = require('crypto');
  res.send(crypto.createHash('md5').update(String(req.query.data)).digest('hex'));
});
