"""Deliberately vulnerable helpers used as a test fixture. Never deploy this."""
import subprocess


def run_ping(host):
    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True)


def run_ping_safe(host):
    if not host.isalnum():
        raise ValueError("invalid host")
    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True)
