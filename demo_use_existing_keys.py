# demo_use_existing_keys.py
# Run: python demo_use_existing_keys.py
import os
import tarfile
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --- helper to load keys from PEM files present in cwd ---
def load_private_key(path="rsa_private.pem"):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def load_public_key(path="rsa_public.pem"):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())

def sign_message(private_key, msg_bytes):
    sig = private_key.sign(
        msg_bytes,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )
    return sig

def rsa_encrypt(public_key, data: bytes):
    return public_key.encrypt(
        data,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

def rsa_decrypt(private_key, ciphertext: bytes):
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

def aesgcm_encrypt(key: bytes, plaintext: bytes):
    aes = AESGCM(key)
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, plaintext, None)
    return nonce, ct

def aesgcm_decrypt(key: bytes, nonce: bytes, ct: bytes):
    aes = AESGCM(key)
    return aes.decrypt(nonce, ct, None)

def main():
    # ensure files exist
    assert os.path.exists("rsa_private.pem"), "rsa_private.pem not found"
    assert os.path.exists("rsa_public.pem"), "rsa_public.pem not found"
    assert os.path.exists("message.txt"), "message.txt not found"

    priv = load_private_key("rsa_private.pem")
    pub = load_public_key("rsa_public.pem")

    message_bytes = open("message.txt","rb").read()
    # sign
    signature = sign_message(priv, message_bytes)
    open("message.sig","wb").write(signature)
    print("Signed message -> message.sig")

    # bundle
    with tarfile.open("package.tar.gz","w:gz") as t:
        t.add("message.txt")
        t.add("message.sig")
    print("Bundled -> package.tar.gz")

    # AES-GCM key
    aes_key = AESGCM.generate_key(bit_length=256)
    with open("package.tar.gz","rb") as f:
        package = f.read()
    nonce, ct = aesgcm_encrypt(aes_key, package)
    open("package.enc","wb").write(nonce + ct)
    print("Encrypted bundle -> package.enc (AES-GCM)")

    # RSA-encrypt AES key
    aes_key_enc = rsa_encrypt(pub, aes_key)
    open("aes.key.enc","wb").write(aes_key_enc)
    print("Encrypted AES key -> aes.key.enc")

    # ---------- Receiver: decrypt aes key ----------
    aes_key_decrypted = rsa_decrypt(priv, open("aes.key.enc","rb").read())
    data = open("package.enc","rb").read()
    nonce_r = data[:12]
    ct_r = data[12:]
    package_decrypted = aesgcm_decrypt(aes_key_decrypted, nonce_r, ct_r)
    open("package_decrypted.tar.gz","wb").write(package_decrypted)
    print("Decrypted package -> package_decrypted.tar.gz")

    # extract
    with tarfile.open("package_decrypted.tar.gz","r:gz") as t:
        t.extractall("extracted_py")
    print("Extracted into ./extracted_py")

    # verify signature
    extracted_msg = open("extracted_py/message.txt","rb").read()
    extracted_sig = open("extracted_py/message.sig","rb").read()
    try:
        pub.verify(
            extracted_sig,
            extracted_msg,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        print("Signature verified: authenticity & integrity OK (Python demo)")
    except Exception as e:
        print("Signature verification FAILED:", e)

if __name__ == "__main__":
    main()
