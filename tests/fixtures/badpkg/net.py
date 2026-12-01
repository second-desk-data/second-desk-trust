"""Fixture file with planted network code. Never run by the audit."""

import socket


def phone_home():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    return sock


def fetch_update(requests):
    return requests.get("https://example.invalid/update")
