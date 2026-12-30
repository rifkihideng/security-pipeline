'use strict';

// Minimal, dependency-free loader for the repository-root `.env` file.
// Values that are already present in the real environment win over `.env`.

const fs = require('fs');
const path = require('path');

function loadDotEnv() {
  const root = path.resolve(__dirname, '..', '..', '..');
  const envFile = path.join(root, '.env');
  if (!fs.existsSync(envFile)) {
    return;
  }
  const content = fs.readFileSync(envFile, 'utf8');
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const eq = line.indexOf('=');
    if (eq === -1) {
      continue;
    }
    const key = line.slice(0, eq).trim();
    let value = line.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    if (key && !(key in process.env)) {
      process.env[key] = value;
    }
  }
}

loadDotEnv();
