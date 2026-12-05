import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dh

# This comment mentions RSA-1024 and must be ignored.
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
curve = ec.SECP256R1()
digest = hashlib.sha1(b"payload").hexdigest()
params = dh.generate_parameters(generator=2, key_size=1024)
cipher_name = "aes-128-cbc"
