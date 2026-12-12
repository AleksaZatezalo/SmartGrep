from flask import request

import helpers


def handler_real():
    host = request.args.get("host")
    return helpers.run_ping(host)


def handler_guarded():
    host = request.args.get("host")
    return helpers.run_ping_safe(host)
