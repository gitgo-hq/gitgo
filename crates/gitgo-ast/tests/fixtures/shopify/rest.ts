import { shopifyApi, ApiVersion } from '@shopify/shopify-api';

const shopify = shopifyApi({ apiKey: 'key', apiSecretKey: 'secret', apiVersion: ApiVersion.January24 });

export async function products(session: any, id: number) {
  const client = new shopify.clients.Rest({ session, apiVersion: '2024-01' });
  const list = await client.get({ path: 'products', query: { limit: 10 } });
  await client.put({ path: `products/${id}`, data: { product: { title: 'New' } } });
  return list;
}
