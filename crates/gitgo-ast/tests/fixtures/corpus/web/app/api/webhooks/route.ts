import Stripe from 'stripe';
import { stripe } from '../../../lib/stripe';

export async function POST(request: Request) {
  const body = await request.text();
  const signature = request.headers.get('stripe-signature') ?? '';
  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(body, signature, process.env.STRIPE_WEBHOOK_SECRET!);
  } catch (err) {
    return new Response('bad signature', { status: 400 });
  }
  switch (event.type) {
    case 'checkout.session.completed': {
      const session = event.data.object as Stripe.Checkout.Session;
      await stripe.subscriptions.retrieve(session.subscription as string);
      break;
    }
    case 'invoice.payment_failed':
      break;
    default:
      break;
  }
  return new Response(null, { status: 200 });
}
