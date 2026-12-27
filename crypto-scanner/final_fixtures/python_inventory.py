# Static analysis fixture: do not execute.
from hashlib import sha256 as digest
from Crypto.PublicKey import RSA

if False:
    digest(b"inventory fixture")
    RSA.generate(1024)