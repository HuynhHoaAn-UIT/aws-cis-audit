from handler import handler as _audit_handler


def lambda_handler(event, context):
    return _audit_handler(event, context)


