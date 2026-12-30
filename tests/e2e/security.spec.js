'use strict';

// Non-destructive security validation tests. They only *verify* that the app
// enforces its access-control rules - they never modify demo accounts or data
// beyond the three provided demo accounts, and never touch third-party
// infrastructure.

const { test, expect } = require('@playwright/test');
const {
  BASE_URL,
  getAccount,
  loginAs,
  missingCredentialsHint,
  uniqueListing,
  createSellListing,
} = require('./helpers');

// Existing demo listings (used read-only for access-control checks).
// Tom's own listing: "Over-ear wireless headphones".
const TOM_LISTING_ID = 'e0000000-0000-4000-8000-000000000002';
// Mei's listing with no existing offer from Tom: "Classic denim jacket".
const MEI_LISTING_ID = 'e0000000-0000-4000-8000-000000000012';

test.describe('Security validation', () => {
  test('unauthorized access: protected pages require authentication', async ({ page }) => {
    await page.goto(`${BASE_URL}/activity`);
    await expect(page).toHaveURL(/\/login\?next=/);

    await page.goto(`${BASE_URL}/messages`);
    await expect(page).toHaveURL(/\/login\?next=/);
  });

  test('broken access control: buyer sees no seller-only controls', async ({ page }) => {
    const account = getAccount('buyer');
    test.skip(!account, missingCredentialsHint('buyer'));
    await loginAs(page, 'buyer', `/listing/${MEI_LISTING_ID}`);
    await page.goto(`${BASE_URL}/listing/${MEI_LISTING_ID}`);

    // A buyer viewing someone else's listing gets the offer panel, never the
    // seller's owner panel ("Your listing", "Mark as sold", "Cancel listing").
    await expect(page.getByTestId('owner-panel')).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Mark as sold' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Cancel listing' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Make an offer' })).toBeVisible();
  });

  test('IDOR: a seller cannot edit another user\'s listing', async ({ page }) => {
    const account = getAccount('seller');
    test.skip(!account, missingCredentialsHint('seller'));
    await loginAs(page, 'seller', `/edit/${TOM_LISTING_ID}`);
    await page.goto(`${BASE_URL}/edit/${TOM_LISTING_ID}`);

    await expect(page.getByText("This listing can't be edited")).toBeVisible();
    await expect(page.getByText('Only the person who posted it can edit it', { exact: false })).toBeVisible();
  });

  test('duplicate transaction: buyer cannot send two offers on one listing', async ({ page }) => {
    const account = getAccount('buyer');
    test.skip(!account, missingCredentialsHint('buyer'));

    // Tom already has a pending offer on his demo "Assemble a flat-pack
    // wardrobe" task; on that listing the offer form must be replaced by his
    // existing "Your offer" panel, preventing a second offer.
    const wardrobeTask = 'e3000000-0000-4000-8000-000000000001';
    await loginAs(page, 'buyer', `/listing/${wardrobeTask}`);
    await page.goto(`${BASE_URL}/listing/${wardrobeTask}`);

    await expect(page.getByTestId('offer-panel')).toBeVisible();
    await expect(page.getByTestId('offer-panel')).toContainText('Your offer');
    await expect(page.getByRole('button', { name: 'Make an offer' })).toHaveCount(0);
  });

  test('invalid transaction state: a listing that is not open takes no offers', async ({ page }) => {
    const account = getAccount('seller');
    test.skip(!account, missingCredentialsHint('seller'));

    // Create and cancel a listing; a third party then sees it as unavailable.
    await loginAs(page, 'seller', '/create');
    const listing = uniqueListing();
    const listingId = await createSellListing(page, listing);

    await page.getByRole('button', { name: 'Cancel listing' }).click();
    await page.getByRole('button', { name: 'Yes, cancel it' }).click();
    await expect(page.getByText('Status: Cancelled')).toBeVisible();

    // Sign out of the seller session by clearing storage, then check as guest.
    await page.evaluate(() => localStorage.clear());
    await page.goto(`${BASE_URL}/listing/${listingId}`);
    await expect(page.getByText("This listing isn't available")).toBeVisible();
  });

  test('parameter manipulation: listing edit with an arbitrary id is rejected', async ({ page }) => {
    const account = getAccount('seller');
    test.skip(!account, missingCredentialsHint('seller'));
    await loginAs(page, 'seller', '/edit/00000000-0000-4000-8000-000000000000');
    await page.goto(`${BASE_URL}/edit/00000000-0000-4000-8000-000000000000`);
    await expect(page.getByText("This listing can't be edited")).toBeVisible();
  });

  test('session authentication validation: session survives reload and is cleared by logout', async ({ page }) => {
    const account = getAccount('seller');
    test.skip(!account, missingCredentialsHint('seller'));

    await loginAs(page, 'seller', '/account');
    await page.reload();
    await expect(page.getByText(account.displayName, { exact: false }).first()).toBeVisible();

    await page.getByRole('button', { name: 'Log out' }).click();
    await page.waitForTimeout(1500);
    await page.goto(`${BASE_URL}/account`);
    await expect(page.getByRole('button', { name: 'Log in' }).first()).toBeVisible();
  });
});
