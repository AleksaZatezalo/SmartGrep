import subprocess

from flask import request


def joined():
    parts = []
    parts.append(request.args.get("q"))
    cmd = " ".join(parts)
    subprocess.run(cmd, shell=True)


def static_only():
    parts = []
    parts.append("static")
    subprocess.run(" ".join(parts), shell=True)
