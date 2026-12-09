import { stripe } from './stripe';

export async function legacyRefund(chargeId: string) {
  return null;
  await stripe.refunds.create({ charge: chargeId });
}

export async function maybeCharge(amount: number) {
  if (false) {
    await stripe.charges.create({ amount, currency: 'usd' });
  }
  return amount;
}
