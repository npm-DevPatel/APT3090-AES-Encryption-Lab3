# Import AES cipher from PyCryptodome library
from Crypto.Cipher import AES

# Used to generate cryptographically secure random bytes
from Crypto.Random import get_random_bytes


def encrypt_file(in_path, out_path, key):
    """
    Encrypts a file using AES in GCM mode.

    Parameters:
        in_path  - path to input file (plaintext)
        out_path - path to output file (encrypted)
        key      - 16, 24, or 32 byte AES key
    """

    # Generate a 12-byte nonce (recommended size for GCM)
    # Must be unique for each encryption using the same key
    nonce = get_random_bytes(12)

    # Create AES-GCM cipher object
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    # Open input file for reading (binary mode)
    # Open output file for writing (binary mode)
    with open(in_path, 'rb') as f_in, open(out_path, 'wb') as f_out:

        # Write nonce at the beginning of output file
        # It is needed later for decryption
        f_out.write(nonce)

        # Read file in chunks (64 KB at a time)
        # This prevents loading large files fully into memory
        while True:
            chunk = f_in.read(64 * 1024)  # 64 KB chunk
            if not chunk:
                break  # Stop when no more data

            # Encrypt chunk and immediately write encrypted data
            f_out.write(cipher.encrypt(chunk))

        # After all data is encrypted, write authentication tag
        # Tag ensures integrity (detects tampering)
        f_out.write(cipher.digest())


def decrypt_file(in_path, out_path, key):
    """
    Decrypts a file encrypted using AES-GCM.

    Parameters:
        in_path  - path to encrypted file
        out_path - path to output file (decrypted)
        key      - same AES key used during encryption
    """

    # Open encrypted file for reading (binary mode)
    with open(in_path, 'rb') as f_in:

        # Read first 12 bytes → nonce
        nonce = f_in.read(12)

        # Read remaining data (ciphertext + tag)
        data = f_in.read()

        # Separate ciphertext and authentication tag
        # Last 16 bytes are the GCM tag (default size)
        ct, tag = data[:-16], data[-16:]

    # Recreate AES-GCM cipher using same key and nonce
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    # Decrypt and verify authentication tag
    # If file was modified or key is wrong, this raises an exception
    pt = cipher.decrypt_and_verify(ct, tag)

    # Write decrypted plaintext to output file
    with open(out_path, 'wb') as f_out:
        f_out.write(pt)
