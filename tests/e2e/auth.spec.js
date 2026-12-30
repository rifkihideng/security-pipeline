'use strict';

// Authentication & session validation tests.
// These tests are independent and each runs in its own fresh browser context.

const { test, expect } = require('@playwright/test');
const {
  BASE_URL,
  getAccount,
  loginAs,
  logout,
  missingCredentialsHint,
} = require('./helpers');

test.describe('Authentication', () => {
  test('A. seller (Mei) logs in and reaches the seller dashboard', async ({ page }) => {
    const account = getAccount('seller');
    test.skip(!account, missingCredentialsHint('seller'));
    await loginAs(page, 'seller', '/account');
    await expect(page.getByRole('heading', { name: 'Account' })).toBeVisible();
    await expect(page.getByText(account.displayName, { exact: false }).first()).toBeVisible();
    await expect(page.getByRole('link', { name: 'Post a listing' }).first()).toBeVisible();
  });

  test('buyer (Tom) can log in', async ({ page }) => {
    const account = getAccount('buyer');
    test.skip(!account, missingCredentialsHint('buyer'));
    await loginAs(page, 'buyer', '/account');
    await expect(page.getByRole('heading', { name: 'Account' })).toBeVisible();
    await expect(page.getByText(account.displayName, { exact: false }).first()).toBeVisible();
  });

  test('second buyer (Priya) can log in', async ({ page }) => {
    const account = getAccount('buyer2');
    test.skip(!account, missingCredentialsHint('buyer2'));
    await loginAs(page, 'buyer2', '/account');
    await expect(page.getByRole('heading', { name: 'Account' })).toBeVisible();
    await expect(page.getByText(account.displayName, { exact: false }).first()).toBeVisible();
  });

  test('invalid credentials are rejected', async ({ page }) => {
    const account = getAccount('seller');
    const email = account ? account.email : 'mei@swapau.example';
    await page.goto(`${BASE_URL}/login?next=%2Faccount`);
    await page.getByRole('textbox', { name: 'Email' }).fill(email);
    await page.getByRole('textbox', { name: 'Password' }).fill('definitely-wrong-password');
    await page.getByRole('button', { name: 'Log in' }).click();
    await expect(page.getByRole('alert')).toContainText('Incorrect email or password.');
  });

  test('anonymous users are redirected away from protected pages', async ({ page }) => {
    await page.goto(`${BASE_URL}/activity`);
    await expect(page).toHaveURL(/\/login\?next=/);

    // Posting requires a session: the create page itself loads, but choosing a
    // listing type bounces anonymous users to the login screen.
    await page.goto(`${BASE_URL}/create`);
    await page.getByRole('link', { name: /Sell an item/ }).click();
    await expect(page).toHaveURL(/\/login\?next=/);
  });

  test('logging out clears the session', async ({ page }) => {
    const account = getAccount('seller');
    test.skip(!account, missingCredentialsHint('seller'));
    await loginAs(page, 'seller', '/account');
    await expect(page.getByText(account.displayName, { exact: false }).first()).toBeVisible();

    await logout(page);

    // The session must stay cleared after a reload.
    await page.reload();
    await expect(page.getByRole('button', { name: 'Log in' }).first()).toBeVisible();
  });
});
