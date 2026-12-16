#!/usr/bin/env python3
# Copyright 2026 Sitr contributors. Licensed under the Apache License, Version 2.0.
"""Signs feed.json so Sitr can tell it came from Sitr's author.

Usage: sign_feed.py [folder]

Reads the private key (PEM, EC P-256) from the FEED_SIGNING_KEY environment variable,
signs the exact bytes of feed.json with ECDSA / SHA-256 and writes the base64 signature
to feed.sig. Sitr downloads both files and drops a feed whose signature doesn't match
the public key built into the app (FeedSignature.PUBLIC_KEY).
"""
import base64
import os
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def main(argv):
    folder = argv[0] if argv else os.path.dirname(os.path.abspath(__file__))
    pem = os.environ.get("FEED_SIGNING_KEY", "").strip()
    if not pem:
        print("FEED_SIGNING_KEY is not set", file=sys.stderr)
        return 1
    key = serialization.load_pem_private_key(pem.encode(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        print("FEED_SIGNING_KEY must be an EC P-256 key", file=sys.stderr)
        return 1
    with open(os.path.join(folder, "feed.json"), "rb") as f:
        data = f.read()
    sig = key.sign(data, ec.ECDSA(hashes.SHA256()))
    # check against our own public half before publishing
    key.public_key().verify(sig, data, ec.ECDSA(hashes.SHA256()))
    with open(os.path.join(folder, "feed.sig"), "w", encoding="ascii") as f:
        f.write(base64.b64encode(sig).decode("ascii") + "\n")
    print("feed.sig written")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
