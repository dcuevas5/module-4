import json, os, binascii, hashlib, sys
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parent
USERS_DB = APP_ROOT / "users.json"
ITER = 200_000

def pbkdf2(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITER)

def load_db():
    if USERS_DB.exists():
        return json.loads(USERS_DB.read_text(encoding="utf-8"))
    return {"users": [], "kdf": "PBKDF2-HMAC-SHA256", "iterations": ITER}

def save_db(db):
    USERS_DB.write_text(json.dumps(db, indent=2), encoding="utf-8")

def find_user(db, username):
    for u in db["users"]:
        if u["username"] == username:
            return u
    return None

def add_user(username, password, role):
    db = load_db()
    if find_user(db, username):
        print("User already exists.")
        return
    salt = os.urandom(16)
    h = pbkdf2(password, salt)
    db["users"].append({
        "username": username,
        "salt_hex": binascii.hexlify(salt).decode(),
        "hash_hex": binascii.hexlify(h).decode(),
        "role": role,
    })
    save_db(db)
    print(f"Added user '{username}' with role '{role}'.")

def change_password(username, new_password):
    db = load_db()
    u = find_user(db, username)
    if not u:
        print("User not found.")
        return
    salt = os.urandom(16)
    h = pbkdf2(new_password, salt)
    u["salt_hex"] = binascii.hexlify(salt).decode()
    u["hash_hex"] = binascii.hexlify(h).decode()
    save_db(db)
    print(f"Password updated for '{username}'.")

def set_role(username, role):
    db = load_db()
    u = find_user(db, username)
    if not u:
        print("User not found.")
        return
    u["role"] = role
    save_db(db)
    print(f"Role for '{username}' set to '{role}'.")

def list_users():
    db = load_db()
    for u in db["users"]:
        print(f"- {u['username']} ({u['role']})")

def delete_user(username):
    db = load_db()
    db["users"] = [u for u in db["users"] if u["username"] != username]
    save_db(db)
    print(f"Deleted '{username}' if it existed.")

def help():
    print("""Usage:
  python user_admin.py list
  python user_admin.py add <username> <password> <role>
  python user_admin.py passwd <username> <new_password>
  python user_admin.py role <username> <role>
  python user_admin.py del <username>
""")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        help(); sys.exit(0)
    cmd = sys.argv[1]
    if cmd == "list":
        list_users()
    elif cmd == "add" and len(sys.argv) == 5:
        add_user(sys.argv[2], sys.argv[3], sys.argv[4])
    elif cmd == "passwd" and len(sys.argv) == 4:
        change_password(sys.argv[2], sys.argv[3])
    elif cmd == "role" and len(sys.argv) == 4:
        set_role(sys.argv[2], sys.argv[3])
    elif cmd == "del" and len(sys.argv) == 3:
        delete_user(sys.argv[2])
    else:
        help()
