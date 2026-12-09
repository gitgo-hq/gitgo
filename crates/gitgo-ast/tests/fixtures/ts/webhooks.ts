import Stripe from 'stripe';

const stripe = new Stripe(process.env.KEY as string, { apiVersion: '2022-08-01' });

export async function handler(body: string, signature: string) {
  const event = stripe.webhooks.constructEvent(body, signature, 'whsec_test');
  if (event.type === 'payment_intent.succeeded') {
    return 'paid';
  }
  switch (event.type) {
    case 'charge.refunded':
      return 'refunded';
    case 'invoice.payment_failed':
      return 'failed';
    default:
      return 'ignored';
  }
}

export const verifyAsync = (raw: string, sig: string) =>
  stripe.webhooks.constructEventAsync(raw, sig, 'whsec_test');
