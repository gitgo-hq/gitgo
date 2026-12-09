import shopify


class Product:
    @staticmethod
    def find(product_id=None):
        return {"id": product_id}


def local_product(product_id):
    return Product.find(product_id)


def describe():
    return "shopify.Product.find(product_id) returns a product"
