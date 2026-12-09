import { stripe } from './stripe';

type FakeStripe = { customers: { create(input: object): object } };

export function preview(stripe: FakeStripe) {
  return stripe.customers.create({ email: 'preview@example.com' });
}

export async function live(email: string) {
  return stripe.customers.create({ email });
}
