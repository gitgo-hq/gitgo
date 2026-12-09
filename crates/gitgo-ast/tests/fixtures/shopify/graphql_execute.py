import shopify


def set_quantities():
    shopify.GraphQL().execute("{ shop { name } }")
    return shopify.GraphQL().execute(
        SET_QUANTITIES,
        variables={"input": {"name": "available", "reason": "correction", "quantities": [{"inventoryItemId": "gid://shopify/InventoryItem/1", "quantity": 5}]}},
    )


SET_QUANTITIES = """
mutation SetQuantities($input: InventorySetQuantitiesInput!) {
  inventorySetQuantities(input: $input) { userErrors { field message } }
}
"""
