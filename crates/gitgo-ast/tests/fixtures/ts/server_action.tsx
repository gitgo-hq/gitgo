import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_KEY!);

export async function Receipt({ id }: { id: string }) {
  const session = await stripe.checkout.sessions.retrieve(id);
  return <p>{session.customer_details?.email}</p>;
}
