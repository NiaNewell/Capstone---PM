from functools import wraps
from flask import request, jsonify
from auth.session import store


def require_token(f):
    """Reads 'Authorization: Bearer <token>', attaches the session to the
    request, and returns 401 if the token is missing or expired."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")

        if not header.startswith("Bearer "):
            return jsonify(error="Authentication required."), 401

        token = header[len("Bearer "):].strip()
        session = store.get(token)

        if session is None:
            return jsonify(error="Authentication required."), 401

        request.session_obj = session
        request.token = token
        return f(*args, **kwargs)

    return wrapper
