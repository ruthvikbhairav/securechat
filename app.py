"""
SecureChat - End-to-End Encrypted Messaging Platform
====================================================

A Flask + SQLite3 backend for a zero-knowledge chat service.

The server is a "blind relay": it stores users' public keys and per-message
ciphertext blobs (AES-GCM) together with RSA-OAEP-wrapped AES keys. The server
has no access to private keys and therefore cannot read any message payload.

All asymmetric (RSA-OAEP 2048 / SHA-256) and symmetric (AES-GCM 256) crypto is
performed in the browser with the Web Crypto API; see static/js/crypto.js.

Run:  python app.py
Open: http://127.0.0.1:5000
"""

import os
import sqlite3
import secrets
from datetime import datetime, timezone

from flask import (
    Flask, request, jsonify, session, g, abort,
    render_template, send_from_directory
)
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("SECURECHAT_DB", os.path.join(BASE_DIR, "securechat.db"))
SCHEMA_PATH = os.path.join(BASE_DIR, "schema.sql")

app = Flask(__name__)
# In production set SECURECHAT_SECRET to a long random value.
app.secret_key = os.environ.get("SECURECHAT_SECRET", "securechat-demo-secret-change-me")

MAX_MESSAGE_LEN = 32 * 1024  # 32 KiB of ciphertext is plenty for chat text


# --------------------------------------------------------------------------- #
# Database helpers
# --------------------------------------------------------------------------- #
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    # Migrate existing DBs created with older schemas: add any missing
    # columns before the schema script creates indexes that reference them.
    # (CREATE TABLE IF NOT EXISTS won't add columns to an existing table.)
    cols = [r[1] for r in db.execute("PRAGMA table_info(messages)").fetchall()]
    if cols and "is_read" not in cols:
        db.execute(
            "ALTER TABLE messages ADD COLUMN is_read INTEGER NOT NULL DEFAULT 0"
        )
        db.commit()
    with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
        db.executescript(f.read())
    db.commit()
    db.close()


# --------------------------------------------------------------------------- #
# Auth helpers
# --------------------------------------------------------------------------- #
def login_required(view):
    from functools import wraps

    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "unauthorized"}), 401
        return view(*args, **kwargs)

    return wrapped


def current_user_row():
    if "user_id" not in session:
        return None
    return get_db().execute(
        "SELECT id, username FROM users WHERE id = ?", (session["user_id"],)
    ).fetchone()


# --------------------------------------------------------------------------- #
# Pages
# --------------------------------------------------------------------------- #
@app.route("/")
def index():
    return render_template("landing.html")


@app.route("/app")
def chat_app():
    return render_template("index.html")


@app.route("/static/<path:filename>")
def static_files(filename):
    return send_from_directory(os.path.join(BASE_DIR, "static"), filename)


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
@app.post("/api/register")
def api_register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    public_key = data.get("publicKey") or ""

    if not username or not password or not public_key:
        return jsonify({"error": "missing fields"}), 400
    if len(username) < 3 or len(username) > 24:
        return jsonify({"error": "username must be 3-24 chars"}), 400
    if not username.isalnum():
        return jsonify({"error": "username must be alphanumeric"}), 400
    if len(password) < 6:
        return jsonify({"error": "password must be >= 6 chars"}), 400

    db = get_db()
    if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
        return jsonify({"error": "username taken"}), 409

    db.execute(
        "INSERT INTO users (username, password_hash, public_key) VALUES (?, ?, ?)",
        (username, generate_password_hash(password), public_key),
    )
    db.commit()
    return jsonify({"ok": True})


@app.post("/api/login")
def api_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not username or not password:
        return jsonify({"error": "missing fields"}), 400

    db = get_db()
    row = db.execute(
        "SELECT id, username, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    if not row or not check_password_hash(row["password_hash"], password):
        return jsonify({"error": "invalid credentials"}), 401

    session.clear()
    session["user_id"] = row["id"]
    session["username"] = row["username"]
    session.permanent = True
    return jsonify({"ok": True, "username": row["username"]})


@app.post("/api/logout")
def api_logout():
    session.clear()
    return jsonify({"ok": True})


@app.get("/api/me")
@login_required
def api_me():
    row = current_user_row()
    return jsonify({"id": row["id"], "username": row["username"]})


@app.get("/api/users")
@login_required
def api_users():
    me = session["user_id"]
    rows = get_db().execute(
        """SELECT u.id, u.username, COUNT(m.id) AS unread_count
             FROM users u
             LEFT JOIN messages m
               ON m.sender_id = u.id
              AND m.recipient_id = ?
              AND m.is_read = 0
            WHERE u.id != ?
            GROUP BY u.id, u.username
            ORDER BY u.username ASC""",
        (me, me),
    ).fetchall()
    return jsonify({
        "users": [
            {
                "id": r["id"],
                "username": r["username"],
                "unreadCount": r["unread_count"],
            }
            for r in rows
        ]
    })


@app.get("/api/users/<username>/pubkey")
@login_required
def api_pubkey(username):
    row = get_db().execute(
        "SELECT public_key FROM users WHERE username = ?", (username,)
    ).fetchone()
    if not row:
        return jsonify({"error": "no such user"}), 404
    return jsonify({"publicKey": row["public_key"]})


@app.post("/api/messages")
@login_required
def api_send_message():
    data = request.get_json(silent=True) or {}
    recipient_id = data.get("recipientId")
    ciphertext = data.get("ciphertext") or ""
    iv = data.get("iv") or ""
    wrapped_key = data.get("wrappedKey") or ""
    sender_wrapped_key = data.get("senderWrappedKey") or ""

    if not (recipient_id and ciphertext and iv and wrapped_key and sender_wrapped_key):
        return jsonify({"error": "missing fields"}), 400
    if len(ciphertext) > MAX_MESSAGE_LEN:
        return jsonify({"error": "message too large"}), 413

    sender_id = session["user_id"]
    db = get_db()

    if not db.execute(
        "SELECT 1 FROM users WHERE id = ?", (recipient_id,)
    ).fetchone():
        return jsonify({"error": "unknown recipient"}), 404
    if int(recipient_id) == sender_id:
        return jsonify({"error": "cannot message yourself"}), 400

    db.execute(
        """INSERT INTO messages
             (sender_id, recipient_id, ciphertext, iv, wrapped_key, sender_wrapped_key)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (sender_id, recipient_id, ciphertext, iv, wrapped_key, sender_wrapped_key),
    )
    db.commit()
    return jsonify({"ok": True})


@app.post("/api/messages/<int:peer_id>/read")
@login_required
def api_mark_messages_read(peer_id):
    me = session["user_id"]
    db = get_db()
    db.execute(
        """UPDATE messages
              SET is_read = 1
            WHERE sender_id = ? AND recipient_id = ?""",
        (peer_id, me),
    )
    db.commit()
    return jsonify({"ok": True})


@app.get("/api/messages/<int:peer_id>")
@login_required
def api_get_messages(peer_id):
    me = session["user_id"]
    db = get_db()

    if not db.execute("SELECT 1 FROM users WHERE id = ?", (peer_id,)).fetchone():
        return jsonify({"error": "no such user"}), 404

    rows = db.execute(
        """SELECT id, sender_id, recipient_id, ciphertext, iv,
                  wrapped_key, sender_wrapped_key, created_at
             FROM messages
            WHERE (sender_id = ? AND recipient_id = ?)
               OR (sender_id = ? AND recipient_id = ?)
            ORDER BY created_at ASC
            LIMIT 500""",
        (me, peer_id, peer_id, me),
    ).fetchall()

    out = []
    for r in rows:
        # Hand back only the wrapped key the requesting user can decrypt.
        if r["sender_id"] == me:
            my_wrapped = r["sender_wrapped_key"]
            direction = "sent"
        else:
            my_wrapped = r["wrapped_key"]
            direction = "received"
        out.append({
            "id": r["id"],
            "senderId": r["sender_id"],
            "recipientId": r["recipient_id"],
            "direction": direction,
            "ciphertext": r["ciphertext"],
            "iv": r["iv"],
            "wrappedKey": my_wrapped,
            "createdAt": r["created_at"],
        })
    return jsonify({"messages": out})


@app.delete("/api/messages/<int:peer_id>")
@login_required
def api_clear_thread(peer_id):
    me = session["user_id"]
    db = get_db()
    db.execute(
        """DELETE FROM messages
            WHERE (sender_id = ? AND recipient_id = ?)
               OR (sender_id = ? AND recipient_id = ?)""",
        (me, peer_id, peer_id, me),
    )
    db.commit()
    return jsonify({"ok": True})


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main():
    init_db()
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="0.0.0.0", port=port, debug=debug)


if __name__ == "__main__":
    main()
