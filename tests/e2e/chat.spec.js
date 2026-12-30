'use strict';

// End-to-end test of SwapAU's buyer-seller messaging ("chat") feature, using
// the demo accounts Mei (seller) and Tom (buyer). A fresh listing is created so
// the conversation is always about a unique, known listing.
//
// Flow under test (mapped to the app's actual messaging UI):
//   A. Seller creates and publishes a sell listing.
//   B. Buyer opens the listing, taps "Message <seller>" and sends the first
//      message from the new-conversation compose screen.
//   C. Seller finds the conversation in the Messages inbox and replies.
//   D. Buyer sees the seller's reply in the same thread.

const { test, expect } = require('@playwright/test');
const {
  BASE_URL,
  getAccount,
  loginAs,
  missingCredentialsHint,
  uniqueListing,
  createSellListing,
  escapeRegExp,
} = require('./helpers');

const state = {
  listing: null,
  listingId: null,
  message: null,
  reply: null,
};

test.describe.serial('SwapAU messaging (chat)', () => {
  test.describe.configure({ retries: 0 });

  test('A. seller creates a listing to message about', async ({ page }) => {
    const account = getAccount('seller');
    test.skip(!account, missingCredentialsHint('seller'));
    state.listing = uniqueListing();
    await loginAs(page, 'seller', '/create');
    state.listingId = await createSellListing(page, state.listing);
    expect(state.listingId).toBeTruthy();
    test.info().annotations.push({ type: 'listing-id', description: state.listingId });
  });

  test('B. buyer opens the listing and sends the first message', async ({ page }) => {
    const account = getAccount('buyer');
    test.skip(!account, missingCredentialsHint('buyer'));
    test.skip(!state.listingId, 'Listing was not created in step A');

    state.message = 'Hi Mei, is this still available? I can pick it up this weekend.';

    await loginAs(page, 'buyer', `/listing/${state.listingId}`);
    await page.goto(`${BASE_URL}/listing/${state.listingId}`);

    // The listing offers a direct "Message <seller>" entry point.
    await page.getByRole('button', { name: /^Message / }).click();
    await expect(page).toHaveURL(/\/messages\/new\?listing=/);

    await page.getByRole('textbox', { name: 'Your message' }).fill(state.message);
    await page.getByRole('button', { name: 'Send' }).click();

    // The first message is persisted and shown in the thread (the transient
    // "Sending..." state clears once it has been saved).
    await expect(page.getByText(state.message)).toBeVisible();
    await expect(page.getByText('Sending...')).toHaveCount(0);
  });

  test('C. seller finds the conversation and replies', async ({ page }) => {
    const account = getAccount('seller');
    test.skip(!account, missingCredentialsHint('seller'));
    test.skip(!state.listingId, 'Listing was not created in step A');

    state.reply = 'Yes, still available! Pick-up this weekend works for me.';

    await loginAs(page, 'seller', '/messages');
    await page.goto(`${BASE_URL}/messages`);

    // The buyer's message surfaces as a conversation about our unique listing.
    const thread = page.getByRole('link', {
      name: new RegExp(escapeRegExp(state.listing.title)),
    });
    await expect(thread).toBeVisible();
    await thread.click();
    await expect(page).toHaveURL(/\/messages\/[0-9a-fA-F-]{36}/);

    await expect(page.getByText(state.message)).toBeVisible();

    await page.getByRole('textbox', { name: 'Your message' }).fill(state.reply);
    await page.getByRole('button', { name: 'Send' }).click();
    await expect(page.getByText(state.reply)).toBeVisible();
  });

  test('D. buyer sees the seller\'s reply', async ({ page }) => {
    const account = getAccount('buyer');
    test.skip(!account, missingCredentialsHint('buyer'));
    test.skip(!state.listingId, 'Listing was not created in step A');

    await loginAs(page, 'buyer', '/messages');
    await page.goto(`${BASE_URL}/messages`);

    const thread = page.getByRole('link', {
      name: new RegExp(escapeRegExp(state.listing.title)),
    });
    await expect(thread).toBeVisible();
    await thread.click();
    await expect(page.getByText(state.reply)).toBeVisible();
  });

  // Best-effort cleanup: return the listing to a cancelled (non-public) state so
  // repeated runs do not accumulate public test listings. Failures are ignored -
  // the test outcome has already been decided.
  test.afterAll(async ({ browser }) => {
    if (!state.listingId) {
      return;
    }
    const context = await browser.newContext();
    const page = await context.newPage();
    try {
      await loginAs(page, 'seller', `/listing/${state.listingId}`);
      // Wait for the owner panel to render so the cancel action is present.
      await page.getByTestId('owner-panel').waitFor({ state: 'visible', timeout: 20_000 });
      const cancel = page.getByRole('button', { name: 'Cancel listing' });
      await cancel.waitFor({ state: 'visible', timeout: 20_000 }).catch(() => {});
      if (await cancel.isVisible().catch(() => false)) {
        await cancel.click();
        await page.getByRole('button', { name: 'Yes, cancel it' }).click();
        await page.getByText('Status: Cancelled').waitFor({ timeout: 20_000 }).catch(() => {});
      }
    } catch {
      // Cleanup is best-effort only.
    } finally {
      await context.close();
    }
  });
});
