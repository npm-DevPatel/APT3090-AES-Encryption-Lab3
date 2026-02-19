# Import standard libraries
import os, json, base64

# Load environment variables from a .env file
from dotenv import load_dotenv

# Import AES cipher
from Crypto.Cipher import AES

# Import PBKDF2 key derivation function
from Crypto.Protocol.KDF import PBKDF2

# Used to generate secure random bytes
from Crypto.Random import get_random_bytes


# Load variables from .env file into environment
load_dotenv()

# Read MASTER_KEY from environment variables
# If not found, use "fallback_key" as default
# Encode to bytes because cryptographic functions require byte input
PASSWORD = os.getenv("MASTER_KEY", "fallback_key").encode()


def encrypt_member_record(member_dict):
    """
    Encrypts a member record dictionary using password-based encryption (PBKDF2 + AES-GCM).

    Parameters:
        member_dict - Python dictionary containing member data

    Returns:
        Base64 encoded string containing (salt + nonce + tag + ciphertext)
    """

    # Convert dictionary to JSON string, then encode to bytes
    data = json.dumps(member_dict).encode()

    # Generate random 16-byte salt for PBKDF2
    # Ensures same password produces different keys each time
    salt = get_random_bytes(16)

    # Derive 32-byte AES-256 key from master password and salt
    # 200,000 iterations increases resistance to brute-force attacks
    key = PBKDF2(PASSWORD, salt, dkLen=32, count=200000)

    # Generate 12-byte nonce for AES-GCM
    # Must be unique per encryption
    nonce = get_random_bytes(12)

    # Create AES-GCM cipher object
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    # Encrypt data and generate authentication tag
    # ct = ciphertext
    # tag = integrity/authentication value
    ct, tag = cipher.encrypt_and_digest(data)

    # Concatenate salt + nonce + tag + ciphertext
    # Encode as Base64 for safe storage or transmission
    return base64.b64encode(salt + nonce + tag + ct).decode()


def decrypt_member_record(encoded_str):
    """
    Decrypts an encrypted member record.

    Parameters:
        encoded_str - Base64 encoded string containing (salt + nonce + tag + ciphertext)

    Returns:
        Original Python dictionary (member record)
    """

    # Decode Base64 string back to raw bytes
    raw = base64.b64decode(encoded_str)

    # Extract components using known fixed sizes:
    # First 16 bytes  → salt
    # Next 12 bytes   → nonce
    # Next 16 bytes   → authentication tag (GCM default)
    # Remaining bytes → ciphertext
    salt, nonce, tag, ct = raw[:16], raw[16:28], raw[28:44], raw[44:]

    # Re-derive AES key using same password and extracted salt
    key = PBKDF2(PASSWORD, salt, dkLen=32, count=200000)

    # Recreate AES-GCM cipher using same nonce
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    # Decrypt ciphertext and verify authentication tag
    # Raises exception if tampering detected or wrong password
    decrypted_data = cipher.decrypt_and_verify(ct, tag)

    # Decode bytes to string, then parse JSON back to dictionary
    return json.loads(decrypted_data.decode())
