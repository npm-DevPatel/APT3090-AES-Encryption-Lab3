# Import AES cipher from PyCryptodome library
from Crypto.Cipher import AES

# Used to generate cryptographically secure random bytes
from Crypto.Random import get_random_bytes

# Used to encode binary data into a printable Base64 string
import base64


def encrypt_gcm(plaintext):
    """
    Encrypts plaintext using AES in GCM mode.
    
    Returns:
        - Base64 encoded string containing (nonce + tag + ciphertext)
        - Secret key used for encryption
    """

    # Generate a random 256-bit (32-byte) AES key
    key = get_random_bytes(32)

    # Generate a 12-byte nonce (recommended size for GCM)
    # Nonce must be unique for each encryption with the same key
    nonce = get_random_bytes(12)

    # Create AES cipher object in GCM (Galois/Counter Mode)
    # GCM provides both encryption and authentication
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    # Encrypt plaintext and generate authentication tag
    # ciphertext = encrypted data
    # tag = integrity/authentication value used to detect tampering
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    # Concatenate nonce + tag + ciphertext
    # Encode as Base64 to make it safe for storage/transmission
    return base64.b64encode(nonce + tag + ciphertext).decode(), key


def decrypt_gcm(encoded_str, key):
    """
    Decrypts Base64 encoded AES-GCM data.
    
    Takes:
        - Encoded string containing (nonce + tag + ciphertext)
        - Secret key
        
    Returns:
        - Original plaintext (if authentication succeeds)
    """

    # Decode Base64 string back into raw bytes
    raw = base64.b64decode(encoded_str)

    # Extract components based on known lengths
    # First 12 bytes → nonce
    # Next 16 bytes → authentication tag (default GCM tag size is 16 bytes)
    # Remaining bytes → ciphertext
    nonce, tag, ct = raw[:12], raw[12:28], raw[28:]

    # Recreate AES-GCM cipher using same key and nonce
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    # Decrypt ciphertext and verify integrity using the tag
    # If tag does not match (data tampered), this raises an exception
    return cipher.decrypt_and_verify(ct, tag)
