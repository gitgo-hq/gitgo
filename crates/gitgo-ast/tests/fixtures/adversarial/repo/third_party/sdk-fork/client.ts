import Stripe from 'stripe';
const stripe = new Stripe('k');
export const vendored = async (id: string) => (await stripe.paymentIntents.retrieve(id)).charges;
