"""
Database module for Phishing Detection System.
Handles user authentication, scan history, and admin functionality.
Uses SQLite for simplicity.
"""

import sqlite3
import os
import hashlib
import secrets
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "phishing_detector.db")


def get_db():
    """Get database connection."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize database tables."""
    conn = get_db()
    cursor = conn.cursor()
    
    # Users table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_active INTEGER DEFAULT 1
        )
    """)
    
    # Scan history table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            url TEXT NOT NULL,
            prediction TEXT NOT NULL,
            confidence REAL NOT NULL,
            features TEXT,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # Sessions table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token TEXT UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)
    
    conn.commit()
    
    # Create default admin if not exists
    admin_exists = cursor.execute("SELECT id FROM users WHERE role='admin'").fetchone()
    if not admin_exists:
        create_user("admin", "admin@phishguard.com", "admin123", role="admin")
        print("  Default admin created: admin / admin123")
    
    conn.close()


def hash_password(password, salt=None):
    """Hash password with salt."""
    if salt is None:
        salt = secrets.token_hex(16)
    hashed = hashlib.sha256((password + salt).encode()).hexdigest()
    return hashed, salt


def create_user(username, email, password, role="user"):
    """Create a new user."""
    conn = get_db()
    try:
        password_hash, salt = hash_password(password)
        conn.execute(
            "INSERT INTO users (username, email, password_hash, salt, role) VALUES (?, ?, ?, ?, ?)",
            (username, email, password_hash, salt, role)
        )
        conn.commit()
        return True, "User created successfully"
    except sqlite3.IntegrityError as e:
        if "username" in str(e):
            return False, "Username already exists"
        elif "email" in str(e):
            return False, "Email already registered"
        return False, "Registration failed"
    finally:
        conn.close()


def authenticate_user(username, password):
    """Authenticate user and return user data."""
    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE username = ? AND is_active = 1",
        (username,)
    ).fetchone()
    conn.close()
    
    if not user:
        return None
    
    hashed, _ = hash_password(password, user["salt"])
    if hashed == user["password_hash"]:
        return dict(user)
    return None


def create_session(user_id):
    """Create a session token for user."""
    conn = get_db()
    token = secrets.token_hex(32)
    expires_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    # Session expires in 24 hours
    conn.execute(
        "INSERT INTO sessions (user_id, token, expires_at) VALUES (?, ?, datetime('now', '+24 hours'))",
        (user_id, token)
    )
    conn.commit()
    conn.close()
    return token


def get_user_by_token(token):
    """Get user from session token."""
    conn = get_db()
    result = conn.execute("""
        SELECT u.* FROM users u
        JOIN sessions s ON u.id = s.user_id
        WHERE s.token = ? AND s.expires_at > datetime('now')
    """, (token,)).fetchone()
    conn.close()
    return dict(result) if result else None


def delete_session(token):
    """Delete a session (logout)."""
    conn = get_db()
    conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
    conn.commit()
    conn.close()


def save_scan(user_id, url, prediction, confidence, features_json):
    """Save scan result to history."""
    conn = get_db()
    conn.execute(
        "INSERT INTO scan_history (user_id, url, prediction, confidence, features) VALUES (?, ?, ?, ?, ?)",
        (user_id, url, prediction, confidence, features_json)
    )
    conn.commit()
    conn.close()


def get_user_scans(user_id, limit=50):
    """Get scan history for a user."""
    conn = get_db()
    scans = conn.execute(
        "SELECT * FROM scan_history WHERE user_id = ? ORDER BY scanned_at DESC LIMIT ?",
        (user_id, limit)
    ).fetchall()
    conn.close()
    return [dict(s) for s in scans]


def get_all_scans(limit=100):
    """Get all scans."""
    conn = get_db()
    scans = conn.execute("""
        SELECT sh.*, COALESCE(u.username, 'anonymous') as username FROM scan_history sh
        LEFT JOIN users u ON sh.user_id = u.id
        ORDER BY sh.scanned_at DESC LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    return [dict(s) for s in scans]


def get_all_users():
    """Get all users (admin)."""
    conn = get_db()
    users = conn.execute(
        "SELECT id, username, email, role, created_at, is_active FROM users ORDER BY created_at DESC"
    ).fetchall()
    conn.close()
    return [dict(u) for u in users]


def get_stats():
    """Get system statistics (admin)."""
    conn = get_db()
    total_users = conn.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"]
    total_scans = conn.execute("SELECT COUNT(*) as c FROM scan_history").fetchone()["c"]
    phishing_detected = conn.execute("SELECT COUNT(*) as c FROM scan_history WHERE prediction='phishing'").fetchone()["c"]
    legitimate_found = conn.execute("SELECT COUNT(*) as c FROM scan_history WHERE prediction='legitimate'").fetchone()["c"]
    conn.close()
    return {
        "total_users": total_users,
        "total_scans": total_scans,
        "phishing_detected": phishing_detected,
        "legitimate_found": legitimate_found
    }


def create_reset_token(username_or_email):
    """Create a password reset token for a user."""
    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE username = ? OR email = ?",
        (username_or_email, username_or_email)
    ).fetchone()
    
    if not user:
        conn.close()
        return None, "User not found"
    
    # Create reset token
    token = secrets.token_hex(32)
    
    # Store in a simple way - reuse sessions table with a special prefix
    conn.execute(
        "INSERT INTO sessions (user_id, token, expires_at) VALUES (?, ?, datetime('now', '+1 hour'))",
        (user["id"], "reset_" + token)
    )
    conn.commit()
    conn.close()
    return token, user["username"]


def verify_reset_token(token):
    """Verify a password reset token and return user."""
    conn = get_db()
    result = conn.execute("""
        SELECT u.* FROM users u
        JOIN sessions s ON u.id = s.user_id
        WHERE s.token = ? AND s.expires_at > datetime('now')
    """, ("reset_" + token,)).fetchone()
    conn.close()
    return dict(result) if result else None


def reset_password(token, new_password):
    """Reset user password using a valid token."""
    user = verify_reset_token(token)
    if not user:
        return False, "Invalid or expired reset token"
    
    conn = get_db()
    password_hash, salt = hash_password(new_password)
    conn.execute(
        "UPDATE users SET password_hash = ?, salt = ? WHERE id = ?",
        (password_hash, salt, user["id"])
    )
    # Delete the used reset token
    conn.execute("DELETE FROM sessions WHERE token = ?", ("reset_" + token,))
    conn.commit()
    conn.close()
    return True, "Password reset successfully"
