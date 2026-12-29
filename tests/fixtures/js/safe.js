// Safe JS fixture: the same functionality implemented without the vulnerable
// patterns. The scanner must NOT flag these as SQLi/XSS/command injection.
'use strict';

const express = require('express');
const app = express();
const db = {
  query: (sql, params, cb) => {
    // parameterized query implementation
    cb(null, []);
  },
};

// Parameterized SQL query (no string concatenation)
app.get('/user/:id', (req, res) => {
  db.query('SELECT * FROM users WHERE id = ?', [req.params.id], (err, rows) => {
    res.send(rows);
  });
});

// Safe output: JSON response (Content-Type application/json), not raw HTML.
app.get('/reflect', (req, res) => {
  res.json({ name: req.query.name });
});

// No child_process usage
app.get('/exec', (req, res) => {
  res.send('ok');
});
