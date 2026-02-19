
### `README.md`

## Collaboration (Git Instructions)

To get this project onto your local machine:
1. **Clone the repository:**
   ```bash
   git clone https://github.com/npm-DevPatel/APT3090-AES-Encryption-Lab3

```markdown
# Cryptography Lab 3: AES Encryption Implementation
**Course:** Cryptography & Network Security  
**Instructor:** Dr. Stanley Githinji  
**Term:** Spring 2026

## 1. Setup Instructions (Follow in Order)

Run these commands in your VS Code terminal to ensure the environment is configured correctly.

1. **Create the Virtual Environment**
   ```bash
   python -m venv venv

```

2. **Activate the Environment**
* **Windows:**
```bash
.\venv\Scripts\activate

```


* **macOS/Linux:**
```bash
source venv/bin/activate

```




3. **Install Required Libraries**
```bash
pip install -r requirements.txt

```


4. **Set Up Environment Variables**
Create a file named `.env` in the root folder and add the following line:
```text
MASTER_KEY="YourSecretPassphraseHere"

```



---

## 2. File Overview

| File | Purpose | Key Concept |
| --- | --- | --- |
| `lab3_1_cbc.py` | AES Encryption in CBC Mode | Uses PKCS7 padding and IVs. |
| `lab3_2_gcm.py` | AES Encryption in GCM Mode | Authenticated encryption (AEAD). |
| `lab3_3_file_crypto.py` | Large File Encryption | Uses streaming/chunks to save RAM. |
| `lab3_4_pbkdf2.py` | Password-to-Key Derivation | Uses PBKDF2 with 200,000 iterations. |
| `lab3_5_member_storage.py` | Secure Data Module | Encrypts JSON objects (Name, ID, Balance). |
| `test_lab3.py` | **The Test Suite** | Automates the verification of all the above. |

---

## 3. Why Unit Tests? (`test_lab3.py`)

Instead of manually running each file and "hoping" it worked, we use **Unit Tests**.

* **Efficiency:** Running `python test_lab3.py` tests all 5 exercises in less than 2 seconds.
* **Verification:** The tests don't just check if the code *runs*; they check if the decrypted output matches the original input exactly.
* **Tamper Proofing:** The tests specifically try to "attack" the code by flipping bits in the GCM ciphertext to prove that our implementation successfully detects tampering (as required by the Lab rubric).

**To run the tests, simply type:**

```bash
python test_lab3.py

```

---

## 4. Expected Results

When you run `python test_lab3.py`, you should see the following output:

```text
...
----------------------------------------------------------------------
Ran 3 tests in 0.452s

OK

```

* **OK** means all encryption, decryption, and integrity checks passed Dr. Githinji's criteria.
* If you see **FAIL** or **ERROR**, it means the logic is broken or the environment is not set up correctly.

---

## 5. Security Notes for the Report

* **GCM vs CBC:** We chose GCM for the storage module because CBC does not detect if an attacker modified the data.
* **KDF Iterations:** We used 200,000 iterations for PBKDF2 to slow down brute-force attacks.
* **IV/Nonce:** A new, unique IV/Nonce is generated for **every** encryption operation to prevent pattern matching.

```

---

