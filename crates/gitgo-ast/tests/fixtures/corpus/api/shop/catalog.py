import shopify as shop
from shopify import Product


def all_products():
    return Product.find(limit=50)


def product(product_id):
    return shop.Product.find(product_id)


def order_count():
    return shop.Order.count(status="open")


def graphql_shop():
    client = shop.GraphQL()
    return client.execute("{ shop { name } }")
