from flask import request

from helpers import run_ping


def handler():
    host = request.args.get("host")
    return run_ping(host)
