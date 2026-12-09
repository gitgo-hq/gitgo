import Stripe from 'stripe';
const stripe = new Stripe('k');
export async function dyn(resource: 'paymentIntents', id: string) {
  const pi = await stripe[resource].retrieve(id);
  const pi2 = await stripe['paymentIntents'].retrieve(id);
  const { paymentIntents } = stripe;
  const pi3 = await paymentIntents.retrieve(id);
  return [pi.charges, pi2.charges, pi3.charges];
}
