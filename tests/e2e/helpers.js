'use strict';

// Shared helpers for the SwapAU E2E suite.
//
// Every selector in this file reflects the *actual* DOM of the live SwapAU demo
// app (React Native for Web + Supabase) and was verified against it. Credentials
// are read exclusively from environment variables / a repository-root `.env`
// file so that no secret is ever hard-coded.

require('./lib/env');

const path = require('path');

const BASE_URL =
  process.env.SWAPAU_BASE_URL ||
  'https://swapau-demo.panjipratamakurniawan001.workers.dev';

const ACCOUNTS = {
  seller: {
    key: 'seller',
    email: process.env.SWAPAU_SELLER_EMAIL || '',
    password: process.env.SWAPAU_SELLER_PASSWORD || '',
    displayName: 'Mei L.',
  },
  buyer: {
    key: 'buyer',
    email: process.env.SWAPAU_BUYER_EMAIL || '',
    password: process.env.SWAPAU_BUYER_PASSWORD || '',
    displayName: 'Tom W.',
  },
  buyer2: {
    key: 'buyer2',
    email: process.env.SWAPAU_BUYER2_EMAIL || '',
    password: process.env.SWAPAU_BUYER2_PASSWORD || '',
    displayName: 'Priya N.',
  },
};

const PHOTO_FIXTURE = path.join(__dirname, 'fixtures', 'listing-photo.png');

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function getAccount(role) {
  const account = ACCOUNTS[role];
  return account && account.email && account.password ? account : null;
}

function missingCredentialsHint(role) {
  const envBase = role === 'seller' ? 'SWAPAU_SELLER' : role === 'buyer' ? 'SWAPAU_BUYER' : 'SWAPAU_BUYER2';
  return `${envBase}_EMAIL and ${envBase}_PASSWORD are not configured`;
}

async function login(page, { email, password, next = '/account' }) {
  await page.goto(`${BASE_URL}/login?next=${encodeURIComponent(next)}`);
  await page.getByRole('textbox', { name: 'Email' }).fill(email);
  await page.getByRole('textbox', { name: 'Password' }).fill(password);
  await page.getByRole('button', { name: 'Log in' }).click();
  // Successful auth redirects away from /login (to `next` or the account page).
  await page.waitForURL((url) => !url.pathname.startsWith('/login'), { timeout: 30_000 });
}

async function loginAs(page, role, next = '/account') {
  const account = getAccount(role);
  if (!account) {
    throw new Error(`Missing credentials for role "${role}". Set ${missingCredentialsHint(role)}.`);
  }
  await login(page, { email: account.email, password: account.password, next });
  return account;
}

// Best-effort sign out used by the session tests. Clicking "Log out" clears the
// local session immediately and re-renders the account page with the "Log in"
// CTA. We wait for that CTA (rather than a fixed sleep) so the assertion is
// deterministic and never races the sign-out request.
async function logout(page) {
  await page.goto(`${BASE_URL}/account`);
  const button = page.getByRole('button', { name: 'Log out' });
  if ((await button.count()) === 0) {
    return;
  }
  await button.click();
  await page
    .getByRole('button', { name: 'Log in' })
    .first()
    .waitFor({ state: 'visible', timeout: 30_000 });
}

function uniqueListing() {
  const stamp = Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
  return {
    title: `E2E test item ${stamp}`,
    description: 'Automated end-to-end transaction test item. Pick up locally.',
    category: 'Electronics',
    condition: 'Good',
    price: '25',
    state: 'VIC',
    suburb: 'Fitzroy',
    postcode: '3065',
  };
}

// Fills the "Sell an item" form (including the mandatory photo) and posts the
// listing. Returns the new listing UUID extracted from the URL.
async function createSellListing(page, listing) {
  await page.goto(`${BASE_URL}/create?type=sell`);
  await page.getByRole('textbox', { name: 'Title' }).fill(listing.title);
  await page.getByRole('textbox', { name: 'Description' }).fill(listing.description);

  await page.getByRole('button', { name: 'Category' }).click();
  await page.getByRole('button', { name: listing.category }).click();

  await page.getByRole('button', { name: listing.condition, exact: true }).click();
  await page.getByRole('textbox', { name: 'Price (AUD)' }).fill(listing.price);
  await page.getByRole('button', { name: listing.state, exact: true }).click();
  await page.getByRole('textbox', { name: 'Suburb' }).fill(listing.suburb);
  await page.getByRole('textbox', { name: 'Postcode' }).fill(listing.postcode);

  // Sell/swap listings require at least one photo. The "Add photos" tile
  // creates a hidden <input type="file">, which Playwright surfaces as a
  // filechooser event.
  const [chooser] = await Promise.all([
    page.waitForEvent('filechooser'),
    page.getByRole('button', { name: 'Add photos' }).click(),
  ]);
  await chooser.setFiles(PHOTO_FIXTURE);
  await page.getByTestId('picked-photo').first().waitFor({ timeout: 30_000 });

  await page.getByRole('button', { name: 'Post listing' }).click();
  await page.waitForURL(/\/listing\/[0-9a-fA-F-]{36}/, { timeout: 30_000 });

  const segments = new URL(page.url()).pathname.split('/').filter(Boolean);
  return segments[segments.length - 1];
}

// Waits for the next successful offers fetch and returns the parsed rows.
// Used to capture the generated offer/transaction ID.
function waitForOffersResponse(page) {
  return page
    .waitForResponse(
      (response) =>
        response.url().includes('/rest/v1/offers?select=') && response.status() === 200,
      { timeout: 30_000 },
    )
    .then((response) => response.json());
}

module.exports = {
  BASE_URL,
  ACCOUNTS,
  getAccount,
  missingCredentialsHint,
  login,
  loginAs,
  logout,
  uniqueListing,
  createSellListing,
  waitForOffersResponse,
  escapeRegExp,
};
