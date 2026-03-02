import os
import base64
import hashlib
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf import pbkdf2
from cryptography.hazmat.primitives import constant_time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
import secrets

backend = default_backend()

def generate_key(password: str, salt: bytes):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 256-bit key
        salt=salt,
        iterations=100000,
        backend=backend
    )
    return kdf.derive(password.encode())

def encrypt_file(file_path, password):
    salt = os.urandom(16)
    key = generate_key(password, salt)
    
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)

    with open(file_path, 'rb') as f:
        data = f.read()

    encrypted_data = aesgcm.encrypt(nonce, data, None)

    with open(file_path + ".enc", 'wb') as f:
        f.write(salt + nonce + encrypted_data)

    print("✅ File encrypted successfully!")

def decrypt_file(file_path, password):
    with open(file_path, 'rb') as f:
        file_data = f.read()

    salt = file_data[:16]
    nonce = file_data[16:28]
    encrypted_data = file_data[28:]

    key = generate_key(password, salt)
    aesgcm = AESGCM(key)

    try:
        decrypted_data = aesgcm.decrypt(nonce, encrypted_data, None)

        output_file = file_path.replace(".enc", "_decrypted")
        with open(output_file, 'wb') as f:
            f.write(decrypted_data)

        print("✅ File decrypted successfully!")

    except Exception:
        print("❌ Wrong password or corrupted file!")

def main():
    print("==== AES-256 File Encryption Tool ====")
    print("1. Encrypt File")
    print("2. Decrypt File")

    choice = input("Choose option (1/2): ")

    file_path = input("Enter file path: ")
    password = input("Enter password: ")

    if choice == "1":
        encrypt_file(file_path, password)
    elif choice == "2":
        decrypt_file(file_path, password)
    else:
        print("Invalid option")

if __name__ == "__main__":
    main()