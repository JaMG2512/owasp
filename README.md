# OWASP Top 10 Vulnerability Review

## Overview

This project reviews ten vulnerable code samples related to OWASP Top 10 security risks. For each sample, the project explains the security flaw, shows a corrected secure version, and explains how the fix improves security.

Official OWASP references used:

- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/2021/A01_2021-Broken_Access_Control/
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/2021/A02_2021-Cryptographic_Failures/
- OWASP A03:2021 Injection: https://owasp.org/Top10/2021/A03_2021-Injection/
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/2021/A04_2021-Insecure_Design/
- OWASP A08:2021 Software and Data Integrity Failures: https://owasp.org/Top10/2021/A08_2021-Software_and_Data_Integrity_Failures/
- OWASP A10:2021 Server-Side Request Forgery: https://owasp.org/Top10/2021/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/2021/A07_2021-Identification_and_Authentication_Failures/

## 1. Broken Access Control - JavaScript Express Profile Route

### Vulnerable code

```javascript
app.get('/profile/:userId', (req, res) => {
    User.findById(req.params.userId, (err, user) => {
        if (err) return res.status(500).send(err);
        res.json(user);
    });
});
```

### Security flaw

The route allows the user ID to come directly from the URL. If a logged-in user changes the ID in the URL, they may be able to view another user's profile. This is a broken access control issue because the application does not verify that the requested profile belongs to the authenticated user or that the requester is an admin.

### Secure code

```javascript
app.get('/profile/:userId', requireLogin, async (req, res) => {
    try {
        const requestedUserId = req.params.userId;
        const loggedInUserId = req.user.id;

        if (requestedUserId !== loggedInUserId && req.user.role !== 'admin') {
            return res.status(403).json({ error: 'Forbidden' });
        }

        const user = await User.findById(requestedUserId).select('-password -ssn');
        if (!user) {
            return res.status(404).json({ error: 'User not found' });
        }

        res.json(user);
    } catch (error) {
        res.status(500).json({ error: 'Server error' });
    }
});
```

### How the fix improves security

The fixed version checks whether the logged-in user owns the requested profile or has an admin role. It also avoids returning sensitive fields such as passwords or SSNs.

## 2. Broken Access Control - Python Flask Account Route

### Vulnerable code

```python
@app.route('/account/<user_id>')
def get_account(user_id):
    user = db.query(User).filter_by(id=user_id).first()
    return jsonify(user.to_dict())
```

### Security flaw

The route trusts the user ID from the URL and returns account data without checking authentication or ownership. This can allow insecure direct object reference behavior, where one user can access another user's account by changing the URL.

### Secure code

```python
@app.route('/account/<user_id>')
@login_required
def get_account(user_id):
    if str(current_user.id) != str(user_id) and not current_user.is_admin:
        return jsonify({"error": "Forbidden"}), 403

    user = db.query(User).filter_by(id=user_id).first()

    if user is None:
        return jsonify({"error": "Account not found"}), 404

    return jsonify(user.safe_to_dict())
```

### How the fix improves security

The corrected version requires login, checks ownership or admin permission, handles missing accounts safely, and returns only safe account data.

## 3. Cryptographic Failures - Java MD5 Password Hash

### Vulnerable code

```java
public String hashPassword(String password) throws NoSuchAlgorithmException {
    MessageDigest md = MessageDigest.getInstance("MD5");
    md.update(password.getBytes());
    byte[] digest = md.digest();
    return DatatypeConverter.printHexBinary(digest);
}
```

### Security flaw

MD5 is outdated and too fast for password storage. Attackers can use rainbow tables or GPU cracking to recover passwords quickly, especially if the hash is unsalted.

### Secure code

```java
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

public class PasswordService {
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);

    public String hashPassword(String password) {
        return encoder.encode(password);
    }

    public boolean verifyPassword(String password, String storedHash) {
        return encoder.matches(password, storedHash);
    }
}
```

### How the fix improves security

BCrypt automatically salts passwords and is intentionally slow, making large-scale password cracking much harder.

## 4. Cryptographic Failures - Python SHA-1 Password Hash

### Vulnerable code

```python
import hashlib

def hash_password(password):
    return hashlib.sha1(password.encode()).hexdigest()
```

### Security flaw

SHA-1 is not appropriate for password storage. It is fast, outdated, and does not include a salt in this example. If the database is stolen, attackers can crack weak passwords quickly.

### Secure code

```python
from werkzeug.security import generate_password_hash, check_password_hash

def hash_password(password):
    return generate_password_hash(password, method="scrypt")

def verify_password(password, stored_hash):
    return check_password_hash(stored_hash, password)
```

### How the fix improves security

The fixed version uses a password-hashing function designed for authentication. It includes salting and a stronger password hashing approach instead of a simple fast hash.

## 5. Injection - Java SQL Injection

### Vulnerable code

```java
String username = request.getParameter("username");
String query = "SELECT * FROM users WHERE username = '" + username + "'";
Statement stmt = connection.createStatement();
ResultSet rs = stmt.executeQuery(query);
```

### Security flaw

The query is built by directly concatenating user input. An attacker could enter SQL code as the username and change the meaning of the query.

### Secure code

```java
String username = request.getParameter("username");
String query = "SELECT * FROM users WHERE username = ?";

PreparedStatement stmt = connection.prepareStatement(query);
stmt.setString(1, username);

ResultSet rs = stmt.executeQuery();
```

### How the fix improves security

Prepared statements separate SQL logic from user input. The database treats the username as data, not executable SQL code.

## 6. Injection - JavaScript NoSQL Injection

### Vulnerable code

```javascript
app.get('/user', (req, res) => {
    db.collection('users').findOne({ username: req.query.username }, (err, user) => {
        if (err) throw err;
        res.json(user);
    });
});
```

### Security flaw

The application directly trusts query parameters. In some NoSQL systems, attackers may send objects or operators like `$ne` to manipulate the query and bypass normal checks.

### Secure code

```javascript
app.get('/user', requireLogin, async (req, res) => {
    try {
        const username = String(req.query.username || '');

        if (!/^[a-zA-Z0-9_]{3,30}$/.test(username)) {
            return res.status(400).json({ error: 'Invalid username' });
        }

        const user = await db.collection('users').findOne(
            { username: username },
            { projection: { password: 0, resetToken: 0 } }
        );

        if (!user) {
            return res.status(404).json({ error: 'User not found' });
        }

        res.json(user);
    } catch (error) {
        res.status(500).json({ error: 'Server error' });
    }
});
```

### How the fix improves security

The secure version converts input to a string, validates the expected username format, requires authentication, and prevents sensitive fields from being returned.

## 7. Insecure Design - Password Reset Without Verification

### Vulnerable code

```python
@app.route('/reset-password', methods=['POST'])
def reset_password():
    email = request.form['email']
    new_password = request.form['new_password']
    user = User.query.filter_by(email=email).first()
    user.password = new_password
    db.session.commit()
    return 'Password reset'
```

### Security flaw

The design is insecure because anyone who knows an email address can reset that user's password. There is no identity verification, no reset token, no expiration, and the password is stored directly.

### Secure code

```python
from datetime import datetime, timedelta, timezone
import secrets
from werkzeug.security import generate_password_hash

@app.route('/request-password-reset', methods=['POST'])
def request_password_reset():
    email = request.form['email']
    user = User.query.filter_by(email=email).first()

    # Always return the same message to avoid account enumeration.
    if user:
        token = secrets.token_urlsafe(32)
        user.reset_token = token
        user.reset_token_expires = datetime.now(timezone.utc) + timedelta(minutes=15)
        db.session.commit()
        send_password_reset_email(user.email, token)

    return 'If the account exists, a reset link has been sent.'

@app.route('/reset-password', methods=['POST'])
def reset_password():
    token = request.form['token']
    new_password = request.form['new_password']

    user = User.query.filter_by(reset_token=token).first()

    if not user or user.reset_token_expires < datetime.now(timezone.utc):
        return 'Invalid or expired reset token', 400

    user.password_hash = generate_password_hash(new_password, method='scrypt')
    user.reset_token = None
    user.reset_token_expires = None
    db.session.commit()

    return 'Password reset successfully'
```

### How the fix improves security

The corrected design uses a random reset token, expiration time, email verification, generic responses, and secure password hashing.

## 8. Software and Data Integrity Failures - CDN Script Without Integrity Check

### Vulnerable code

```html
<script src="https://cdn.example.com/lib.js"></script>
```

### Security flaw

The application loads a third-party script without verifying its integrity. If the CDN or network is compromised, malicious JavaScript could be delivered to users.

### Secure code

```html
<script
  src="https://cdn.example.com/lib.js"
  integrity="sha384-REPLACE_WITH_REAL_SRI_HASH"
  crossorigin="anonymous">
</script>
```

### How the fix improves security

Subresource Integrity allows the browser to verify that the downloaded script matches the expected hash. If the file is modified, the browser blocks it.

## 9. Server-Side Request Forgery - Python Requests With User-Controlled URL

### Vulnerable code

```python
url = input("Enter URL: ")
response = requests.get(url)
print(response.text)
```

### Security flaw

The program fetches any URL provided by the user. An attacker could force the server to request internal services, cloud metadata endpoints, localhost, or private network resources.

### Secure code

```python
from urllib.parse import urlparse
import ipaddress
import socket
import requests

ALLOWED_HOSTS = {"example.com", "api.example.com"}

def is_safe_url(url):
    parsed = urlparse(url)

    if parsed.scheme != "https":
        return False

    if parsed.hostname not in ALLOWED_HOSTS:
        return False

    ip = ipaddress.ip_address(socket.gethostbyname(parsed.hostname))

    if ip.is_private or ip.is_loopback or ip.is_link_local:
        return False

    return True

url = input("Enter URL: ")

if not is_safe_url(url):
    raise ValueError("Blocked unsafe URL")

response = requests.get(url, timeout=5, allow_redirects=False)
print(response.text)
```

### How the fix improves security

The fixed version uses an allowlist, only allows HTTPS, blocks private/internal IP ranges, disables redirects, and sets a timeout.

## 10. Identification and Authentication Failures - Plaintext Password Comparison

### Vulnerable code

```java
if (inputPassword.equals(user.getPassword())) { 
    // Login success
}
```

### Security flaw

This suggests that the application stores and compares plaintext passwords. If the database is leaked, all user passwords are immediately exposed.

### Secure code

```java
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);

if (encoder.matches(inputPassword, user.getPasswordHash())) {
    // Login success
} else {
    // Login failed
}
```

### How the fix improves security

The fixed version compares the submitted password against a stored BCrypt hash. The actual password is never stored, which protects users if the database is compromised.

## How to Run / Use

These files are examples for study and GitHub submission. They are not meant to be a full production application by themselves. Each file shows one vulnerable pattern and one corrected pattern.

## GitHub Submission

Upload this folder to GitHub and submit the repository link.
