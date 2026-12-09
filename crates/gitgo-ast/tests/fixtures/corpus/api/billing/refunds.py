from api.payments import get_client


def refund(charge_id):
    gateway = get_client()
    result = gateway.refunds.create(params={"charge": charge_id})
    return result.status
