import Stripe from 'stripe';

export class BillingService {
  constructor(private readonly stripe: Stripe) {}

  async refund(chargeId: string) {
    return this.stripe.refunds.create({ charge: chargeId, reason: 'requested_by_customer' });
  }

  async cancel(subscriptionId: string) {
    const sub = await this.stripe.subscriptions.cancel(subscriptionId);
    return sub.status;
  }
}
