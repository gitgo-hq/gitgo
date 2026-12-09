import Stripe from 'stripe';
const stripe = new Stripe('k');
export const o = async (id: string) => (await stripe.paymentIntents.retrieve(id)).charges;
