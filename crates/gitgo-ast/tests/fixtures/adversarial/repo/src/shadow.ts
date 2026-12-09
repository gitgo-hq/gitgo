import Stripe from 'stripe';
function setup() { const s = new Stripe('k'); return s; }
export async function other(db: any, id: string) {
  const s = db;
  const pi = await s.paymentIntents.retrieve(id);
  return pi.charges;
}
