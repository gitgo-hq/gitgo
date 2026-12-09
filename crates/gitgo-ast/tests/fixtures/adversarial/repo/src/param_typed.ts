import Stripe from 'stripe';
export async function typed(client: Stripe, id: string) {
  const pi = await client.paymentIntents.retrieve(id);
  return pi.charges;
}
export class Svc {
  constructor(private readonly payments: Stripe) {}
  async go(id: string) { const pi = await this.payments.paymentIntents.retrieve(id); return pi.charges; }
}
