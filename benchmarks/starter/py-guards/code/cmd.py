import os
import re
import shlex
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    for ch in (";", "&", "|"):
        host = host.replace(ch, "")
    return str(os.system("ping -c 1 " + host))


@app.route("/traceroute")
def traceroute():
    host = request.args.get("host", "")
    return str(os.system("traceroute -- " + shlex.quote(host)))


@app.route("/dig")
def dig():
    name = request.args.get("name", "")
    if not name.isalnum():
        return "bad name", 400
    zone = request.args.get("zone", "")
    return str(os.system("dig " + zone))


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    done = subprocess.run(["ping", "-c", "1", "--", host], capture_output=True)
    return done.stdout


@app.route("/ping-mode")
def ping_mode():
    host = request.args.get("host", "")
    if request.args.get("strict") == "1" and not host.isalnum():
        return "bad host", 400
    return str(os.system("ping -c 1 " + host))


@app.route("/ping-name")
def ping_name():
    host = request.args.get("host", "")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.]{0,252}", host):
        return "bad host", 400
    return str(os.system("ping -c 1 " + host))
