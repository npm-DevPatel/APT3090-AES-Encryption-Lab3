# Import AES cipher from PyCryptodome library
from Crypto.Cipher import AES

# Used to generate secure random keys and IVs
from Crypto.Random import get_random_bytes

# Used to encode binary data into readable text format
import base64


# AES block size is always 16 bytes (128 bits)
BLOCK_SIZE = 16


# -----------------------------
# PKCS7 PADDING FUNCTION
# -----------------------------
def pkcs7_pad(data):
    """
    Adds PKCS7 padding to make the data length
    a multiple of the AES block size (16 bytes).
    """
    
    # Calculate how many bytes are needed
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    
    # Add padding bytes.
    # Each padding byte contains the value of pad_len.
    # Example: If pad_len = 3 → add b'\x03\x03\x03'
    return data + bytes([pad_len]) * pad_len


# -----------------------------
# PKCS7 UNPADDING FUNCTION
# -----------------------------
def pkcs7_unpad(data):
    """
    Removes PKCS7 padding after decryption.
    """
    
    # The last byte tells us how many padding bytes were added
    pad_len = data[-1]
    
    # Remove that many bytes from the end
    return data[:-pad_len]


# -----------------------------
# ENCRYPTION FUNCTION (AES-CBC)
# -----------------------------
def encrypt_cbc(plaintext):
    """
    Encrypts plaintext using AES in CBC mode.
    
    Returns:
        - Base64 encoded string (IV + ciphertext)
        - Secret key used for encryption
    """
    
    # Generate a random 256-bit (32-byte) key
    key = get_random_bytes(32)
    
    # Generate a random 16-byte IV (Initialization Vector)
    iv = get_random_bytes(16)
    
    # Create AES cipher object in CBC mode
    cipher = AES.new(key, AES.MODE_CBC, iv)
    
    # Pad plaintext to ensure block-size compatibility
    padded_data = pkcs7_pad(plaintext)
    
    # Encrypt padded plaintext
    ciphertext = cipher.encrypt(padded_data)
    
    # Prepend IV to ciphertext so we can use it for decryption
    # Encode everything into Base64 to make it printable
    encoded = base64.b64encode(iv + ciphertext).decode()
    
    return encoded, key


# -----------------------------
# DECRYPTION FUNCTION (AES-CBC)
# -----------------------------
def decrypt_cbc(encoded_str, key):
    """
    Decrypts Base64-encoded AES-CBC ciphertext.
    
    Takes:
        - Encoded string (IV + ciphertext)
        - Secret key
        
    Returns:
        - Original plaintext (unpadded)
    """
    
    # Decode Base64 string back to raw bytes
    raw = base64.b64decode(encoded_str)
    
    # Extract IV (first 16 bytes)
    iv = raw[:16]
    
    # Extract actual ciphertext (remaining bytes)
    ct = raw[16:]
    
    # Recreate AES cipher using same key and IV
    cipher = AES.new(key, AES.MODE_CBC, iv)
    
    # Decrypt ciphertext
    decrypted = cipher.decrypt(ct)
    
    # Remove PKCS7 padding
    return pkcs7_unpad(decrypted)
