import shopify

session = shopify.Session("shop.myshopify.com", "2024-01", "token")
shopify.ShopifyResource.activate_session(session)


def all_products():
    return shopify.Product.find()


def one_product(product_id):
    return shopify.Product.find(product_id)


def open_orders():
    return shopify.Order.find(status="open")
