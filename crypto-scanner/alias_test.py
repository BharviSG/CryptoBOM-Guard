import hashlib as hl
from hashlib import sha256, sha512 as digest
from hashlib import sha1

data = b"CryptoBOM test"

hl.md5(data)
sha256(data)
digest(data)
sha1(data)