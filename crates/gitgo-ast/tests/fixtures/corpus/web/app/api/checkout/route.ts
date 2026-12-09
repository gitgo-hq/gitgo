import { NextResponse } from 'next/server';
import { stripe } from '../../../lib';

export async function POST(request: Request) {
  const { priceId, customerId } = await request.json();
  const session = await stripe.checkout.sessions.create({
    mode: 'subscription',
    customer: customerId,
    line_items: [{ price: priceId, quantity: 1 }],
    success_url: 'https://example.com/success',
  });
  return NextResponse.json({ url: session.url });
}
