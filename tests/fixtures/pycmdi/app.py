"""Deliberately vulnerable demo app used as a test fixture. Never deploy this."""
import os
import subprocess

from flask import Flask, request

app = Flask(__name__)


def build_cmd(name):
    return "ping -c 1 " + name


def run(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True)


@app.route("/direct")
def direct():
    host = request.args.get("host")
    return os.system("ping -c 1 " + host)


@app.route("/indirect")
def indirect():
    host = request.args.get("host")
    cmd = build_cmd(host)
    return run(cmd).stdout


@app.route("/sanitized")
def sanitized():
    host = request.args.get("host")
    if not host.isalnum():
        return "bad", 400
    return os.system("ping -c 1 " + host)


@app.route("/constant")
def constant():
    return os.system("ping -c 1 localhost")
