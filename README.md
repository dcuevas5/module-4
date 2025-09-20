# RBAC Crypto Mini-App

This project is a Python application that demonstrates key security and cryptography concepts:

- User login with role-based access control (RBAC)
- SHA-256 hashing to verify integrity
- Symmetric encryption and decryption with AES-GCM
- Caesar cipher (simple substitution) for comparison with modern methods
- RSA digital signatures (key generation, signing, and verification)

Project created by **David Cuevas** (username: `david`) for the Secure Coding course, Module 4.

---

## Requirements

- Python 3.10 or later
- The `cryptography` library

To install dependencies:
```bash
pip install -r requirements.txt

```

## How to run 

``` bash

# Activate virtual environment (Windows example)
.\.venv\Scripts\activate

# Run the application
python main.py

```

## Features 



- SHA-256: generate hash of a message or file

- AES-GCM Encrypt: encrypt a message or file

- AES-GCM Decrypt & Verify: decrypt and verify integrity

- Caesar Cipher: encrypt/decrypt with substitution

- RSA Keypair (admin): generate RSA key pair

- RSA Sign (admin): sign a file

- RSA Verify: verify a digital signature

- Generate AES key (admin): create a new AES key

- Exit



## Learning Outcomes 

### CIA Triad

- Confidentiality: AES-GCM and RSA encryption
- Integrity: SHA-256, GCM verification, RSA signatures
- Availability: clear project structure and accessible interface

### Randomness and Entropy

- Uses os.urandom() and secrets to generate salts, keys, and nonces

### Simple Substitution Cipher.

- Implements the Caesar cipher for educational purposes

### SHA-256

- Hashing for messages and files

### Digital Signatures

- RSA key pair generation, signing, and verification

## Project Structure



rbac_crypto_project/
  ├── main.py
  ├── requirements.txt
  ├── README.md
  ├── user_admin.py
  ├── keys/          # AES and RSA keys
  ├── data/          # test files
  └── outputs/       # encrypted files, signatures, decrypted outputs


```