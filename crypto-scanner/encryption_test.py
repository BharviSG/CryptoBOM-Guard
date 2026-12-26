# Static scanner fixture only; do not execute this file.
from Crypto.Cipher import AES, DES, DES3 as TripleDES
from Crypto.PublicKey import RSA
from cryptography.fernet import Fernet as TokenCipher
import hmac as mac

# Synthetic calls for AST detection, not real cryptographic operations.
AES.new()
DES.new()
TripleDES.new()
RSA.generate()
TokenCipher()
mac.new()
