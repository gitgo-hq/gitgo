const StripeSDK = require('stripe');
const payments = StripeSDK(process.env.STRIPE_KEY);
const intents = payments.paymentIntents;

async function capture(id) {
  const intent = await intents.capture(id, { amount_to_capture: 500 });
  return intent.status;
}

module.exports = { capture, payments };
