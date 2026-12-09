import Stripe from 'stripe';

const stripe = new Stripe('sk_test', { apiVersion: '2022-08-01' });

export async function latestCharge(id: string) {
  const pi = await stripe.paymentIntents.retrieve(id);
  const chargeId = pi.charges.data[0].id;
  const { charges, latest_charge: latest } = await stripe.paymentIntents.retrieve(id);
  console.log(charges.total_count, latest);
  const status = (await stripe.paymentIntents.retrieve(id)).status;
  const list = await stripe.paymentIntents.list({ limit: 3 });
  for (const item of list.data) {
    console.log(item.charges.url);
  }
  return [chargeId, status];
}
