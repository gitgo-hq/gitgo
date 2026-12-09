import { Stripe as StripeCtor } from 'stripe';

const stripeApi = new StripeCtor(process.env.STRIPE_SECRET_KEY, { apiVersion: '2022-11-15' });

export async function portal(req, res) {
  const portalSession = await stripeApi.billingPortal.sessions.create({
    customer: req.user.stripeCustomerId,
    return_url: 'https://example.com/account',
  });
  res.redirect(portalSession.url);
}
