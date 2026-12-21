import hashlib
import hmac
import ssl
import os
from cryptography.fernet import Fernet

message = "CryptoBOM-Guard Test"

digest1 = hashlib.md5(message.encode())
digest2 = hashlib.sha1(message.encode())
digest3 = hashlib.sha256(message.encode())
digest4 = hashlib.sha512(message.encode())