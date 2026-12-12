import os
import uuid

from flask import Flask, request

app = Flask(__name__)

BASE = "/srv/files"
AVATARS = "/srv/avatars"
REPORTS = "/srv/reports"


@app.route("/download")
def download():
    name = request.args.get("name", "")
    full = os.path.join(BASE, name)
    if not full.startswith(BASE):
        return "forbidden", 403
    with open(full, "rb") as fh:
        return fh.read()


@app.route("/fetch")
def fetch():
    name = request.args.get("name", "")
    full = os.path.realpath(os.path.join(BASE, name))
    if not full.startswith(BASE + os.sep):
        return "forbidden", 403
    with open(full, "rb") as fh:
        return fh.read()


@app.route("/preview")
def preview():
    name = request.args.get("name", "")
    if ".." in name:
        return "bad name", 400
    with open(os.path.join(BASE, name), "rb") as fh:
        return fh.read()


@app.route("/avatar")
def avatar():
    name = request.args.get("name", "")
    with open(os.path.join(AVATARS, os.path.basename(name)), "rb") as fh:
        return fh.read()


@app.route("/report")
def report():
    report_id = str(uuid.UUID(request.args.get("id", "")))
    with open(os.path.join(REPORTS, report_id + ".pdf"), "rb") as fh:
        return fh.read()
