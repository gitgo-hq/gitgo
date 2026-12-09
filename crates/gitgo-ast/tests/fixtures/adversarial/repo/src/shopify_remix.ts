import { authenticate } from '../shopify.server';
import '@shopify/shopify-app-remix/adapters/node';
export async function loader({ request }: any) {
  const { admin, session } = await authenticate.admin(request);
  const r = await admin.graphql(`#graphql
    query { products(first: 10) { edges { node { id title } } } }`);
  const products = await admin.rest.resources.Product.all({ session });
  return [r, products];
}
