import Stripe from 'stripe';
const stripe = new Stripe(process.env.KEY!);
export async function remix(id: string) { const pi = await stripe.paymentIntents.retrieve(id); return pi.charges; }
