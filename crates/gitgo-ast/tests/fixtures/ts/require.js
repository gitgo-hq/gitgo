const Stripe = require('stripe');
const stripe = Stripe(process.env.STRIPE_KEY, { apiVersion: '2020-08-27' });
const legacy = require('stripe')('sk_test_123');

async function createCustomer(email) {
  const customer = await stripe.customers.create({ email, metadata: { source: 'web' } });
  return legacy.customers.retrieve(customer.id);
}

module.exports = { createCustomer };
