import Stripe from 'stripe';

const stripe = new Stripe('sk_test', { apiVersion: '2022-08-01' });

export async function checkout(customer: string) {
  const intent = await stripe.paymentIntents.create({
    amount: 2000,
    currency: 'usd',
    metadata: { orderId: '42' },
    payment_method_types: ['card'],
    shipping: { address: { line1: '1 Main St' }, name: 'A' },
  });
  const fetched = await stripe.customers.retrieve(customer, { expand: ['sources'] });
  const session = await stripe.checkout.sessions.create({
    line_items: [{ price: 'price_1', quantity: 1 }],
    mode: 'payment',
  });
  stripe.paymentIntents
    .confirm(intent.id, { payment_method: 'pm_card_visa' })
    .then((confirmed) => console.log(confirmed.status));
  return { fetched, session };
}
