# Vulnerable version
import hashlib

def hash_password(password):
    return hashlib.sha1(password.encode()).hexdigest()

# Secure version
from werkzeug.security import generate_password_hash, check_password_hash

def hash_password_secure(password):
    return generate_password_hash(password, method="scrypt")

def verify_password(password, stored_hash):
    return check_password_hash(stored_hash, password)
