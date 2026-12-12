import os
import re
import shlex

from flask import Flask, request

app = Flask(__name__)

HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.]{0,252}")


def valid_host(host):
    return HOST_RE.fullmatch(host) is not None


def short_enough(host):
    return len(host) < 64


def sanitize(host):
    return host.strip()


def quoted(host):
    return shlex.quote(host)


@app.route("/ping-checked")
def ping_checked():
    host = request.args.get("host", "")
    if not valid_host(host):
        return "bad host", 400
    return str(os.system("ping -c 1 " + host))


@app.route("/ping-sized")
def ping_sized():
    host = request.args.get("host", "")
    if not short_enough(host):
        return "too long", 400
    return str(os.system("ping -c 1 " + host))


@app.route("/ping-clean")
def ping_clean():
    host = sanitize(request.args.get("host", ""))
    return str(os.system("ping -c 1 " + host))


@app.route("/ping-quoted")
def ping_quoted():
    host = quoted(request.args.get("host", ""))
    return str(os.system("ping -c 1 -- " + host))
