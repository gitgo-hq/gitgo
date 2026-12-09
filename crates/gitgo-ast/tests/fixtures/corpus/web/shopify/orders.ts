import { createAdminRestApiClient } from '@shopify/admin-api-client';
import { shopify } from './client';

const admin = createAdminRestApiClient({
  storeDomain: 'shop.myshopify.com',
  apiVersion: '2024-04',
  accessToken: process.env.SHOPIFY_TOKEN!,
});

export async function openOrders() {
  const response = await admin.get('orders', { searchParams: { status: 'open' } });
  return response.json();
}

export async function fulfill(orderId: number) {
  return admin.post(`orders/${orderId}/fulfillments`, { data: { fulfillment: { notify_customer: true } } });
}

export async function productCount(session: any) {
  const rest = new shopify.clients.Rest({ session });
  return rest.get({ path: 'products/count' });
}
