import hashlib
import ssl

message = "CryptoBOM-Guard Directory Test"

digest1 = hashlib.md5(message.encode())
digest2 = hashlib.sha256(message.encode())