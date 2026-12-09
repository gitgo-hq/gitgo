import Stripe from 'stripe';

export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!, {
  apiVersion: '2022-08-01',
  maxNetworkRetries: 2,
});

export class Billing {
  private readonly stripe: Stripe;

  constructor(key: string) {
    this.stripe = new Stripe(key, { apiVersion: '2022-11-15' });
  }

  async refund(charge: string) {
    return this.stripe.refunds.create({ charge });
  }
}
