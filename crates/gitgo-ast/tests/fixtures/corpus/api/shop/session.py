import shopify

API_VERSION = "2024-01"


def activate(shop_url, token):
    session = shopify.Session(shop_url, API_VERSION, token)
    shopify.ShopifyResource.activate_session(session)
    return session
