# Vulnerable version
@app.route('/account/<user_id>')
def get_account(user_id):
    user = db.query(User).filter_by(id=user_id).first()
    return jsonify(user.to_dict())

# Secure version
@app.route('/account/<user_id>')
@login_required
def get_account_secure(user_id):
    if str(current_user.id) != str(user_id) and not current_user.is_admin:
        return jsonify({"error": "Forbidden"}), 403

    user = db.query(User).filter_by(id=user_id).first()

    if user is None:
        return jsonify({"error": "Account not found"}), 404

    return jsonify(user.safe_to_dict())
