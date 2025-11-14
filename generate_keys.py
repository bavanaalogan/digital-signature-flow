# generate_keys.py
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# generate private key
priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)

# write private key (PEM, no encryption)
with open("rsa_private.pem", "wb") as f:
    f.write(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

# write public key (PEM)
pub = priv.public_key()
with open("rsa_public.pem", "wb") as f:
    f.write(
        pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

# optional: create a sample message
with open("message.txt", "wb") as f:
    f.write(b"Hello from Bavanaa - sample message\n")

print("Keys and message.txt created.")
