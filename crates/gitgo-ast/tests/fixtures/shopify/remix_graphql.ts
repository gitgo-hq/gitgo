import { shopifyApp } from '@shopify/shopify-app-remix/server';

const shopify = shopifyApp({ apiKey: 'key', apiSecretKey: 'secret' });

const SHOP_QUERY = `#graphql
  query ShopName {
    shop { name currency: currencyCode }
  }`;

export async function loader({ request }) {
  const { admin } = await shopify.authenticate.admin(request);
  const shop = await admin.graphql(SHOP_QUERY);
  const set = await admin.graphql(
    `#graphql
    mutation SetQuantities($input: InventorySetQuantitiesInput!) {
      inventorySetQuantities(input: $input) { userErrors { message } }
    }`,
    {
      variables: {
        input: {
          name: 'available',
          ignoreCompareQuantity: true,
          quantities: [{ inventoryItemId: 'gid://shopify/InventoryItem/1', quantity: 5, compareQuantity: 4 }],
        },
      },
    },
  );
  return { shop, set };
}
