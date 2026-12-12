from flask import request

from other import run_ping


def handler():
    return run_ping(request.args.get("host"))
