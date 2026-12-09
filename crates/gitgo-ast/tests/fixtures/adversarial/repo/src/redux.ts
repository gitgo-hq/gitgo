import Stripe from 'stripe';
export function reducer(state: any, action: any) {
  if (action.type === 'cart.updated') return state;
  return state;
}
