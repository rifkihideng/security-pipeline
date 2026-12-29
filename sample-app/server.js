'use strict';

const express = require('express');
const fs = require('fs');
const crypto = require('crypto');
const { exec } = require('child_process');

const app = express();
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// Intentionally hardcoded secrets — the secret scanners must flag these.
const ADMIN_PASSWORD = 'Sup3rSecret_P@ssw0rd!';
const AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE';
const JWT_SECRET = 'jwt-super-secret-value-0123456789abcdef';

app.get('/health', (req, res) => res.status(200).send('OK'));
app.get('/', (req, res) => res.send('<h1>Vulnerable demo app</h1>'));

// 1) Reflected XSS
app.get('/reflect', (req, res) => {
  res.send('<h1>Hello ' + req.query.name + '</h1>');
});

// 2) SQL injection (query built via string concatenation)
app.get('/user/:id', (req, res) => {
  const query = 'SELECT * FROM users WHERE id = ' + req.params.id;
  try {
    // `db` does not exist: this endpoint only demonstrates the vulnerable
    // pattern for SAST; real applications would reach a database here.
    db.query(query); // eslint-disable-line no-undef
  } catch (err) {
    // demo only
  }
  res.send('Executed query: ' + query);
});

// 3) Command injection
app.get('/exec', (req, res) => {
  exec('ls -la ' + req.query.dir, (err, stdout) => {
    res.send(err ? 'error: ' + err.message : stdout);
  });
});

// 4) Path traversal
app.get('/file', (req, res) => {
  fs.readFile(req.query.path, 'utf8', (err, data) => {
    res.send(err ? 'error' : data);
  });
});

// 5) Insecure deserialization / eval
app.get('/deserialize', (req, res) => {
  const obj = eval('(' + req.query.data + ')'); // eslint-disable-line no-eval
  res.send(obj);
});

// 6) Weak cryptography
app.get('/hash', (req, res) => {
  const digest = crypto.createHash('md5').update(String(req.query.data)).digest('hex');
  res.send(digest);
});

// 7) Broken authentication: hardcoded credential comparison
app.post('/login', (req, res) => {
  if (req.body.password === ADMIN_PASSWORD) {
    res.send('logged in');
  } else {
    res.status(401).send('denied');
  }
});

// 8) Insecure cookie (missing Secure / HttpOnly / SameSite)
app.get('/set-cookie', (req, res) => {
  res.setHeader('Set-Cookie', 'sessionid=abc123; Path=/');
  res.send('cookie set');
});

const PORT = process.env.PORT || 8080;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`listening on ${PORT}`);
});
