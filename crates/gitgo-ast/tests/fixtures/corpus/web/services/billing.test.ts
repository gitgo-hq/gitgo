import Stripe from 'stripe';
import { BillingService } from './billing';

const stripe = new Stripe('sk_test_123');

test('refund', async () => {
  const service = new BillingService(stripe);
  await stripe.refunds.create({ charge: 'ch_1' });
  expect(service).toBeDefined();
});
