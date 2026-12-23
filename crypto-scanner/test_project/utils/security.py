import hashlib
import hmac
from cryptography.fernet import Fernet

message = "Security Module Test"

digest1 = hashlib.sha1(message.encode())
digest2 = hashlib.sha384(message.encode())
digest3 = hashlib.sha512(message.encode())