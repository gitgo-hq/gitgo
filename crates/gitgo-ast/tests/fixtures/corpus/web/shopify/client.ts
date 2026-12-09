import '@shopify/shopify-api/adapters/node';
import { shopifyApi, LATEST_API_VERSION, Session } from '@shopify/shopify-api';

export const shopify = shopifyApi({
  apiKey: process.env.SHOPIFY_API_KEY!,
  apiSecretKey: process.env.SHOPIFY_API_SECRET!,
  apiVersion: LATEST_API_VERSION,
  hostName: 'shop.example.com',
  isEmbeddedApp: false,
});

export async function listProducts(session: Session) {
  const client = new shopify.clients.Rest({ session });
  const response = await client.get({ path: 'products', query: { limit: '50' } });
  return response.body;
}

export async function shopInfo(session: Session) {
  const client = new shopify.clients.Graphql({ session });
  return client.request(`query { shop { name } }`);
}
