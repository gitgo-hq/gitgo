import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_KEY!, { apiVersion: '2022-08-01' });

export async function chargeId(id: string) {
  const pi = await stripe.paymentIntents.retrieve(id);
  return pi.charges.data[0].id;
}

export async function refund(chargeId: string) {
  return stripe.charges.refund(chargeId, { amount: 100 });
}
