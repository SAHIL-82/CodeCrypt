"""
network_client.py — Sample network client module.

Demonstrates TLS/SSL references and key exchange patterns.
"""

import ssl
import socket


def create_secure_connection(hostname, port=443):
    """Create a TLS connection using Python's ssl module."""
    context = ssl.create_default_context()
    sock = socket.create_connection((hostname, port))
    secure_sock = context.wrap_socket(sock, server_hostname=hostname)
    return secure_sock


# --- Keyword mentions for ECDH and Diffie-Hellman (low confidence) ---

# The server uses ECDH for key exchange during the TLS handshake.
# Diffie-Hellman parameters are negotiated automatically by the TLS library.

# Configuration note: Ed25519 keys are used for SSH authentication
# on the deployment server.

TLS_CONFIG = {
    "min_version": "TLS 1.2",
    "preferred_ciphers": "ECDH+AES-256",
    "key_type": "Ed25519",
}
