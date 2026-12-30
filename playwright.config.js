'use strict';

// Load repository-root .env (if present) so developers can run the E2E suite
// locally without exporting credentials into their shell. Real environment
// variables always take precedence over the .env file.
require('./tests/e2e/lib/env');

const { defineConfig, devices } = require('@playwright/test');

const BASE_URL =
  process.env.SWAPAU_BASE_URL ||
  'https://swapau-demo.panjipratamakurniawan001.workers.dev';

module.exports = defineConfig({
  testDir: './tests/e2e',
  timeout: 90_000,
  expect: { timeout: 15_000 },
  // The transaction cycle is stateful and the demo app is a shared resource,
  // so run tests sequentially in a single worker.
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: [
    ['list'],
    ['html', { outputFolder: 'playwright-report', open: 'never' }],
    ['json', { outputFile: 'test-results/results.json' }],
    ['junit', { outputFile: 'test-results/results.xml' }],
  ],
  use: {
    baseURL: BASE_URL,
    // Keep a trace, screenshot and video of every failing test so the report
    // uploaded to GitHub Actions includes full debugging evidence.
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'retain-on-failure',
    locale: 'en-AU',
    actionTimeout: 30_000,
    navigationTimeout: 30_000,
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
});
