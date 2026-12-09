import type { Stripe } from 'stripe';

type CheckoutAction =
  | { type: 'checkout.opened'; intent: Stripe.PaymentIntent }
  | { type: 'checkout.closed' };

export function checkoutReducer(state: string[] = [], action: CheckoutAction) {
  switch (action.type) {
    case 'checkout.opened':
      return [...state, action.intent.id];
    case 'checkout.closed':
      return [];
    default:
      return state;
  }
}
