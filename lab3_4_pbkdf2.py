# Import PBKDF2 key derivation function
from Crypto.Protocol.KDF import PBKDF2

# Used to generate cryptographically secure random bytes
from Crypto.Random import get_random_bytes

# Import AES cipher implementation
from Crypto.Cipher import AES

# Used to encode binary data into printable Base64 format
import base64


def run_pbkdf2_demo(password_str):
    """
    Demonstrates password-based key derivation using PBKDF2,
    then encrypts data using AES-GCM.

    Parameters:
        password_str - user-provided password (string)

    Returns:
        Base64 encoded string containing (salt + nonce + tag + ciphertext)
    """

    # Generate a random 16-byte salt
    # Salt prevents rainbow table attacks and ensures
    # the same password produces different keys each time
    salt = get_random_bytes(16)

    # Derive a 32-byte key (for AES-256) from the password
    # dkLen=32 → 256-bit key
    # count=200000 → number of iterations (slows brute-force attacks)
    key = PBKDF2(password_str, salt, dkLen=32, count=200000)

    # Generate a 12-byte nonce for AES-GCM
    # Must be unique per encryption
    nonce = get_random_bytes(12)

    # Create AES cipher in GCM mode (authenticated encryption)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    # Encrypt the message and generate authentication tag
    # ct = ciphertext
    # tag = integrity check value
    ct, tag = cipher.encrypt_and_digest(b"Secure Password-based Data")

    # Concatenate salt + nonce + tag + ciphertext
    # Encode as Base64 for safe storage/transmission
    return base64.b64encode(salt + nonce + tag + ct).decode()
