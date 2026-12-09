import Stripe from 'stripe';
jest.mock('stripe');
const stripe = new Stripe('sk_test_x');
test('x', async () => {
  (stripe.paymentIntents.retrieve as jest.Mock).mockResolvedValue({ charges: { data: [] } });
  stripe.paymentIntents.retrieve.mockResolvedValue({});
});
