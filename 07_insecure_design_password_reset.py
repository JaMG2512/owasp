# Vulnerable version
@app.route('/reset-password', methods=['POST'])
def reset_password():
    email = request.form['email']
    new_password = request.form['new_password']
    user = User.query.filter_by(email=email).first()
    user.password = new_password
    db.session.commit()
    return 'Password reset'

# Secure version
from datetime import datetime, timedelta, timezone
import secrets
from werkzeug.security import generate_password_hash

@app.route('/request-password-reset', methods=['POST'])
def request_password_reset():
    email = request.form['email']
    user = User.query.filter_by(email=email).first()

    if user:
        token = secrets.token_urlsafe(32)
        user.reset_token = token
        user.reset_token_expires = datetime.now(timezone.utc) + timedelta(minutes=15)
        db.session.commit()
        send_password_reset_email(user.email, token)

    return 'If the account exists, a reset link has been sent.'

@app.route('/reset-password', methods=['POST'])
def reset_password_secure():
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
