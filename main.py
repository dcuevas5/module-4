#!/usr/bin/env python3
"""
RBAC Crypto Mini-App
- Login + role-based access
- SHA-256 hashing
- AES-GCM encrypt/decrypt
- Caesar cipher (simple substitution)
- RSA digital signatures (sign/verify)
"""
import os, sys, json, base64, getpass, hashlib, binascii, secrets, pathlib
from typing import Optional
from dataclasses import dataclass

# External lib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, NoEncryption, Encoding, PrivateFormat, PublicFormat
from cryptography.exceptions import InvalidSignature

APP_ROOT = pathlib.Path(__file__).resolve().parent
DATA_DIR = APP_ROOT / "data"
KEYS_DIR = APP_ROOT / "keys"
OUT_DIR  = APP_ROOT / "outputs"
USERS_DB = APP_ROOT / "users.json"

PBKDF2_ITERATIONS = 200_000
AES_KEY_PATH = KEYS_DIR / "aes.key"
RSA_PRIV_PATH = KEYS_DIR / "private.pem"
RSA_PUB_PATH  = KEYS_DIR / "public.pem"

@dataclass
class User:
    username: str
    role: str

# ------------------------- Helpers -------------------------
def ensure_dirs():
    for d in (DATA_DIR, KEYS_DIR, OUT_DIR):
        d.mkdir(parents=True, exist_ok=True)

def pbkdf2_hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, PBKDF2_ITERATIONS)

def create_default_users_db():
    """
    Create default users on first run:
      - admin / admin123 -> role: admin
      - alice / user123  -> role: user
    Stored with PBKDF2-HMAC (SHA-256) + random salt.
    """
    if USERS_DB.exists():
        return
    ensure_dirs()
    users = []
    defaults = [
        ("admin", "admin123", "admin"),
        ("alice", "user123", "user"),
    ]
    for username, pw, role in defaults:
        salt = os.urandom(16)
        h = pbkdf2_hash_password(pw, salt)
        users.append({
            "username": username,
            "salt_hex": binascii.hexlify(salt).decode(),
            "hash_hex": binascii.hexlify(h).decode(),
            "role": role,
        })
    with open(USERS_DB, "w", encoding="utf-8") as f:
        json.dump({"users": users, "kdf": "PBKDF2-HMAC-SHA256", "iterations": PBKDF2_ITERATIONS}, f, indent=2)
    print("[+] Created default users database at users.json")

def verify_login(username: str, password: str) -> Optional[User]:
    if not USERS_DB.exists():
        print("[-] users.json missing; creating defaults...")
        create_default_users_db()
    with open(USERS_DB, "r", encoding="utf-8") as f:
        db = json.load(f)
    for u in db.get("users", []):
        if u["username"] == username:
            salt = binascii.unhexlify(u["salt_hex"])
            expected = binascii.unhexlify(u["hash_hex"])
            candidate = pbkdf2_hash_password(password, salt)
            if secrets.compare_digest(candidate, expected):
                return User(username=username, role=u["role"])
            else:
                return None
    return None

def requires_role(required_role: str):
    def decorator(func):
        def wrapper(*args, **kwargs):
            user: User = kwargs.get("user")
            if user is None:
                print("[-] Auth required.")
                return
            if user.role != required_role:
                print(f"[-] Access denied. Need role: {required_role}, you have: {user.role}")
                return
            return func(*args, **kwargs)
        return wrapper
    return decorator

# --------------------- Crypto Primitives -------------------
def sha256_bytes(data: bytes) -> str:
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()

def generate_aes_key() -> bytes:
    key = os.urandom(32)  # 256-bit AES key
    AES_KEY_PATH.write_bytes(key)
    print(f"[+] AES key generated at {AES_KEY_PATH}")
    return key

def load_aes_key() -> bytes:
    if not AES_KEY_PATH.exists():
        print("[-] AES key not found. Admin should generate it first (menu option).")
        raise FileNotFoundError("keys/aes.key")
    return AES_KEY_PATH.read_bytes()

def aesgcm_encrypt(plaintext: bytes, aad: bytes = b"") -> dict:
    key = load_aes_key()
    nonce = os.urandom(12)  # 96-bit recommended for AES-GCM
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext, aad)  # returns ciphertext+tag
    return {
        "mode": "AES-GCM",
        "nonce_b64": base64.b64encode(nonce).decode(),
        "ciphertext_b64": base64.b64encode(ct).decode(),
        "sha256_plaintext": sha256_bytes(plaintext),
    }

def aesgcm_decrypt(blob: dict, aad: bytes = b"") -> bytes:
    key = load_aes_key()
    nonce = base64.b64decode(blob["nonce_b64"])
    ct = base64.b64decode(blob["ciphertext_b64"])
    aesgcm = AESGCM(key)
    pt = aesgcm.decrypt(nonce, ct, aad)  # raises on tag failure
    return pt

# -------- Caesar cipher (simple substitution, demo only) ---
def caesar_shift(text: str, shift: int) -> str:
    result = []
    for ch in text:
        if 'a' <= ch <= 'z':
            base = ord('a')
            result.append(chr((ord(ch) - base + shift) % 26 + base))
        elif 'A' <= ch <= 'Z':
            base = ord('A')
            result.append(chr((ord(ch) - base + shift) % 26 + base))
        else:
            result.append(ch)
    return "".join(result)

# --------------------- RSA Sign / Verify -------------------
def generate_rsa_keypair(passphrase: Optional[str] = None):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if passphrase:
        enc = BestAvailableEncryption(passphrase.encode("utf-8"))
    else:
        enc = NoEncryption()

    pem_priv = private_key.private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, enc
    )
    public_key = private_key.public_key()
    pem_pub = public_key.public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )

    RSA_PRIV_PATH.write_bytes(pem_priv)
    RSA_PUB_PATH.write_bytes(pem_pub)
    print(f"[+] RSA private key: {RSA_PRIV_PATH}")
    print(f"[+] RSA public  key: {RSA_PUB_PATH}")

def rsa_sign(file_path: pathlib.Path, sig_out: pathlib.Path, passphrase: Optional[str] = None):
    if not RSA_PRIV_PATH.exists():
        print("[-] Private key not found. Generate RSA keypair first.")
        return
    if passphrase:
        password = passphrase.encode("utf-8")
    else:
        password = None

    with open(RSA_PRIV_PATH, "rb") as f:
        priv = serialization.load_pem_private_key(f.read(), password=password)
    data = file_path.read_bytes()
    signature = priv.sign(
        data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    sig_out.write_bytes(signature)
    print(f"[+] Signature saved to {sig_out}")

def rsa_verify(file_path: pathlib.Path, sig_path: pathlib.Path):
    if not RSA_PUB_PATH.exists():
        print("[-] Public key not found.")
        return
    with open(RSA_PUB_PATH, "rb") as f:
        pub = serialization.load_pem_public_key(f.read())
    data = file_path.read_bytes()
    signature = sig_path.read_bytes()
    try:
        pub.verify(
            signature,
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        print("[+] Signature VALID (matches file and key).")
    except InvalidSignature:
        print("[-] INVALID signature (file altered or wrong key/signature).")

# ------------------------- UI ------------------------------
def prompt_path(prompt: str) -> pathlib.Path:
    p = input(prompt).strip()
    return (APP_ROOT / p) if not os.path.isabs(p) else pathlib.Path(p)

def menu(user: User):
    while True:
        print("\n==== MENU ====")
        print("1) SHA-256: hash message or file")
        print("2) AES-GCM: encrypt message or file")
        print("3) AES-GCM: decrypt .enc.json and verify")
        print("4) Caesar cipher (encrypt/decrypt)")
        print("5) RSA: generate keypair (admin-only)")
        print("6) RSA: sign file (admin-only)")
        print("7) RSA: verify signature")
        print("8) Generate AES key (admin-only)")
        print("9) Exit")
        choice = input("Select> ").strip()

        if choice == "1":
            kind = input("Hash (m)essage or (f)ile? ").lower().strip()
            if kind == "m":
                msg = input("Enter message: ")
                digest = sha256_bytes(msg.encode("utf-8"))
                print(f"SHA-256: {digest}")
            else:
                path = prompt_path("File path: ")
                data = path.read_bytes()
                digest = sha256_bytes(data)
                print(f"SHA-256: {digest}")

        elif choice == "2":
            kind = input("Encrypt (m)essage or (f)ile? ").lower().strip()
            if kind == "m":
                msg = input("Enter plaintext: ").encode("utf-8")
                blob = aesgcm_encrypt(msg)
                out = OUT_DIR / "message.enc.json"
                out.write_text(json.dumps(blob, indent=2))
                print(f"[+] Encrypted JSON saved to {out}")
            else:
                path = prompt_path("File path: ")
                data = path.read_bytes()
                blob = aesgcm_encrypt(data)
                out = OUT_DIR / (path.name + ".enc.json")
                out.write_text(json.dumps(blob, indent=2))
                print(f"[+] Encrypted JSON saved to {out}")

        elif choice == "3":
            enc_path = prompt_path("Path to .enc.json: ")
            blob = json.loads(enc_path.read_text())
            pt = aesgcm_decrypt(blob)
            print("[+] AES-GCM tag OK (authentic ciphertext).")
            calc = sha256_bytes(pt)
            print(f"[i] Stored plaintext SHA-256: {blob.get('sha256_plaintext')}")
            print(f"[i] Decrypted plaintext SHA-256: {calc}")
            if calc == blob.get("sha256_plaintext"):
                print("[+] SHA-256 matches (integrity verified).")
            else:
                print("[-] SHA-256 mismatch!")
            save = input("Save decrypted to outputs? (y/n): ").lower().strip()
            if save == "y":
                out = OUT_DIR / "decrypted.out"
                out.write_bytes(pt)
                print(f"[+] Decrypted bytes saved to {out}")

        elif choice == "4":
            mode = input("(e)ncrypt or (d)ecrypt? ").lower().strip()
            shift = int(input("Shift (e.g., 3): ").strip())
            text = input("Text: ")
            if mode == "e":
                print("Ciphertext:", caesar_shift(text, shift))
            else:
                print("Plaintext:", caesar_shift(text, -shift))

        elif choice == "5":
            if user.role != "admin":
                print("[-] Admin only.")
            else:
                passphrase = getpass.getpass("Protect private key with passphrase? (Enter to skip): ").strip()
                passphrase = passphrase if passphrase else None
                generate_rsa_keypair(passphrase)

        elif choice == "6":
            if user.role != "admin":
                print("[-] Admin only.")
            else:
                path = prompt_path("File to sign: ")
                sig_out = OUT_DIR / (path.name + ".sig")
                use_pass = input("Private key passphrase set? (y/n): ").lower().strip().startswith("y")
                pw = getpass.getpass("Enter passphrase: ") if use_pass else None
                rsa_sign(path, sig_out, pw)

        elif choice == "7":
            path = prompt_path("File to verify: ")
            sig = prompt_path("Signature path (.sig): ")
            rsa_verify(path, sig)

        elif choice == "8":
            if user.role != "admin":
                print("[-] Admin only.")
            else:
                generate_aes_key()

        elif choice == "9":
            print("Bye!")
            break
        else:
            print("Unknown option.")

def main():
    ensure_dirs()
    create_default_users_db()
    print("== RBAC Crypto Mini-App ==")
    uname = input("Username: ").strip()
    pw = getpass.getpass("Password: ")
    user = verify_login(uname, pw)
    if not user:
        print("[-] Invalid credentials.")
        sys.exit(1)
    print(f"[+] Logged in as {user.username} (role: {user.role})")
    menu(user=user)

if __name__ == "__main__":
    main()
