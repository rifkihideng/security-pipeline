'use strict';

// End-to-end test of one complete SwapAU transaction cycle using the three
// demo accounts: Mei (seller), Tom (buyer) and Priya (second buyer).
//
// Flow under test (mapped to the app's actual buy/sell mechanism):
//   A. Seller logs in.
//   B. Seller creates and publishes a sell listing.
//   C. Buyer finds the listing and makes an offer.
//   D. Seller confirms the transaction (accepts the offer, then marks the
//      listing sold - SwapAU's sale-completion step).
//   E. Buyer verifies the transaction reached its final state.
//   F. Second buyer is rejected from purchasing the now-sold listing.
//
// NOTE: in SwapAU's buy/sell flow the *seller* performs the final completion
// action ("Mark as sold"); buyers have no separate complete button - their
// final step is seeing the offer accepted and receiving the seller's email.

const { test, expect } = require('@playwright/test');
const {
  BASE_URL,
  getAccount,
  loginAs,
  missingCredentialsHint,
  uniqueListing,
  createSellListing,
  waitForOffersResponse,
  escapeRegExp,
} = require('./helpers');

const state = {
  listing: null,
  listingId: null,
  offerId: null,
};

test.describe.serial('SwapAU transaction cycle', () => {
  test.describe.configure({ retries: 0 });

  test('A. seller logs in and reaches the dashboard', async ({ page }) => {
    const account = getAccount('seller');
    test.skip(!account, missingCredentialsHint('seller'));
    state.listing = uniqueListing();
    await loginAs(page, 'seller', '/account');
    await expect(page.getByRole('heading', { name: 'Account' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Post a listing' }).first()).toBeVisible();
  });

  test('B. seller creates and publishes a sell listing', async ({ page }) => {
    const account = getAccount('seller');
    test.skip(!account, missingCredentialsHint('seller'));
    await loginAs(page, 'seller', '/create');
    state.listingId = await createSellListing(page, state.listing);
    expect(state.listingId).toBeTruthy();
    test.info().annotations.push({ type: 'listing-id', description: state.listingId });

    // The listing page must show the owner panel with status Open.
    await expect(page.getByTestId('owner-panel')).toBeVisible();
    await expect(page.getByText('Status: Open')).toBeVisible();

    // The listing must appear in the seller's "My listings" tab.
    await page.goto(`${BASE_URL}/activity`);
    await page.getByRole('tab', { name: /My listings/ }).click();
    await expect(page.getByRole('link', { name: new RegExp(escapeRegExp(state.listing.title)) })).toBeVisible();

    // The listing must be discoverable on the marketplace via search.
    await page.goto(`${BASE_URL}/search?q=${encodeURIComponent(state.listing.title)}`);
    await expect(page.getByRole('link', { name: new RegExp(escapeRegExp(state.listing.title)) })).toBeVisible();
  });

  test('C. buyer finds the listing and makes an offer', async ({ page }) => {
    const account = getAccount('buyer');
    test.skip(!account, missingCredentialsHint('buyer'));
    test.skip(!state.listingId, 'Listing was not created in step B');

    await loginAs(page, 'buyer', `/listing/${state.listingId}`);
    await page.goto(`${BASE_URL}/listing/${state.listingId}`);
    await expect(page.getByRole('button', { name: 'Make an offer' })).toBeVisible();

    await page.getByRole('button', { name: 'Make an offer' }).click();
    await page.getByRole('textbox', { name: 'Your offer (AUD)' }).fill('20');
    await page
      .getByRole('textbox', { name: 'Message' })
      .fill('Hi Mei, is this still available? I can pick it up this weekend.');

    const offersPromise = waitForOffersResponse(page);
    await page.getByRole('button', { name: 'Send offer' }).click();
    const rows = await offersPromise;
    const offer = rows.find((row) => row.listing_id === state.listingId && row.offer_type === 'buy');
    expect(offer, 'expected the buyer offer to be persisted').toBeTruthy();
    state.offerId = offer.id;
    test.info().annotations.push({ type: 'offer-id', description: state.offerId });
    test.info().annotations.push({ type: 'listing-id', description: state.listingId });

    // The offer panel must flip to "Your offer / Waiting for a reply".
    await expect(page.getByText('Sent.', { exact: false })).toBeVisible();
    await expect(page.getByTestId('offer-panel')).toContainText('Waiting for a reply');
    // Duplicate offers are prevented: the offer button is replaced by Withdraw.
    await expect(page.getByRole('button', { name: 'Make an offer' })).toHaveCount(0);
  });

  test('D. seller confirms the transaction', async ({ page }) => {
    const account = getAccount('seller');
    test.skip(!account, missingCredentialsHint('seller'));
    test.skip(!state.listingId, 'Listing was not created in step B');

    await loginAs(page, 'seller', '/activity');

    // The incoming offer must be listed under "Offers received" and accepted.
    const accept = page.getByRole('button', {
      name: new RegExp(`Accept .* on ${escapeRegExp(state.listing.title)}`),
    });
    await expect(accept).toBeVisible();
    await accept.click();
    await page.getByRole('button', { name: 'Yes, accept' }).click();

    // The accept RPC completes asynchronously. Wait for the success toast on the
    // same page before navigating - navigating away early would abort the
    // in-flight RPC and leave the offer pending.
    await expect(page.getByText(/The offer from .* is accepted\./)).toBeVisible({ timeout: 30_000 });

    // Acceptance must be persisted: the owner panel on the listing page shows
    // the accepted offer and the "going to buy this" notice.
    await page.goto(`${BASE_URL}/listing/${state.listingId}`);
    await expect(page.getByTestId('owner-panel')).toContainText('Accepted');
    await expect(page.getByText('is going to buy this', { exact: false })).toBeVisible();

    // Finalize the sale (SwapAU's completion step for a sell listing).
    await expect(page.getByText('Status: Open')).toBeVisible();
    await page.getByRole('button', { name: 'Mark as sold' }).click();
    await page.getByRole('button', { name: "Yes, it's sold" }).click();
    await expect(page.getByText('Status: Sold')).toBeVisible();
  });

  test('E. buyer verifies the transaction reached its final state', async ({ page }) => {
    const account = getAccount('buyer');
    test.skip(!account, missingCredentialsHint('buyer'));
    test.skip(!state.listingId, 'Listing was not created in step B');

    await loginAs(page, 'buyer', `/listing/${state.listingId}`);
    await page.goto(`${BASE_URL}/listing/${state.listingId}`);

    // The buyer sees the acceptance notice and the seller's contact email
    // (SwapAU reveals both parties' emails once an offer is accepted).
    await expect(page.getByText('Your offer was accepted.')).toBeVisible();
    await expect(page.getByText('marked this as sold.', { exact: false })).toBeVisible();
    const seller = getAccount('seller');
    if (seller) {
      await expect(page.getByText(seller.email).first()).toBeVisible();
    }
  });

  test('F. second buyer cannot purchase the sold listing', async ({ page }) => {
    const account = getAccount('buyer2');
    test.skip(!account, missingCredentialsHint('buyer2'));
    test.skip(!state.listingId, 'Listing was not created in step B');

    await loginAs(page, 'buyer2', `/listing/${state.listingId}`);
    await page.goto(`${BASE_URL}/listing/${state.listingId}`);

    // A sold listing is no longer available to third parties, and there is no
    // way to start a second transaction on it.
    await expect(page.getByText("This listing isn't available")).toBeVisible();
    await expect(page.getByRole('button', { name: 'Make an offer' })).toHaveCount(0);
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

      // Wait for the owner panel to render before looking for its actions -
      // checking .count() immediately would race the async render and skip
      // cleanup (which is why earlier runs left listings behind).
      await page.getByTestId('owner-panel').waitFor({ state: 'visible', timeout: 20_000 });

      // A sold/swapped listing must be reopened before it can be cancelled.
      const fellThrough = page.getByRole('button', { name: 'It fell through' });
      if (await fellThrough.isVisible().catch(() => false)) {
        await fellThrough.click();
        await page.getByRole('button', { name: 'Yes, open it again' }).click();
        await page.waitForTimeout(2000);
      }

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
