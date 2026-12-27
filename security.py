"""Security controls: CSRF, role checks, validation, safe uploads."""
import hmac
import io
import re
import secrets

from PIL import Image, UnidentifiedImageError
from functools import wraps

from flask import abort, g, redirect, request, session, url_for

USERNAME_RE = re.compile(r"^[A-Za-z0-9/_.-]{3,30}$")
MAX_FAILS = 20
LOCK_SECONDS = 900


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not hmac.compare_digest(sent.encode(), session.get("csrf", "").encode()) or not sent:
            abort(400)


def roles_required(*roles):
    """Server-side access control. Hiding a button is not enough."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("admin_login" if "voter" not in roles else "login"))
            if g.user["role"] not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def password_problem(password, confirm):
    """Prefer long passphrases; do not force brittle character composition rules."""
    if password != confirm:
        return "The two passwords do not match."
    if not 15 <= len(password) <= 128:
        return "Password must be 15 to 128 characters. Use a long, unique passphrase."
    if not password.strip():
        return "Password cannot contain only spaces."
    return None


def clean_image(data):
    """Decode and re-encode an image, removing metadata and rejecting malformed files."""
    if not data or len(data) > 2 * 1024 * 1024:
        return None, None
    try:
        with Image.open(io.BytesIO(data)) as image:
            if image.format not in ("PNG", "JPEG"):
                return None, None
            if image.width < 1 or image.height < 1 or image.width * image.height > 20_000_000:
                return None, None
            image.verify()
        with Image.open(io.BytesIO(data)) as image:
            image.load()
            output = io.BytesIO()
            if image.format == "PNG":
                image.convert("RGBA").save(output, format="PNG", optimize=True)
                return output.getvalue(), ".png"
            image.convert("RGB").save(output, format="JPEG", quality=88, optimize=True)
            return output.getvalue(), ".jpg"
    except (UnidentifiedImageError, OSError, ValueError):
        return None, None


def csv_safe(value):
    """Stop spreadsheet formula injection in exported CSV files."""
    return "'" + value if value.startswith(("=", "+", "-", "@")) else value
