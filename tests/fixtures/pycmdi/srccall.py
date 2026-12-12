import subprocess

from flask import request


def get_host():
    return request.args.get("host")


def handler():
    h = get_host()
    subprocess.run("ping " + h, shell=True)
