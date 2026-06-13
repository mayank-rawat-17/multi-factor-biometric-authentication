import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import bcrypt

from utils.security import decrypt_json, encrypt_json


BASE_DIR = Path(__file__).resolve().parent.parent
DB_DIR = BASE_DIR / "database"
DB_PATH = DB_DIR / "multifactor_auth.db"

DEFAULT_SETTINGS = {
    "appearance_mode": "dark",
    "color_theme": "blue",
    "camera_index": "0",
    "microphone_index": "",
    "session_timeout_seconds": "600",
    "lockout_minutes": "5",
    "retry_count": "3",
    "login_policy": "password_plus_face",
    "face_tolerance": "0.72",
    "palm_threshold": "0.16",
    "voice_threshold": "35.0",
}


class DatabaseManager:
    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = db_path
        DB_DIR.mkdir(parents=True, exist_ok=True)
        self._initialize_tables()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _initialize_tables(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    full_name TEXT NOT NULL,
                    username TEXT NOT NULL UNIQUE,
                    email TEXT NOT NULL UNIQUE,
                    mobile TEXT NOT NULL,
                    password_hash BLOB NOT NULL,
                    face_template TEXT,
                    palm_template TEXT,
                    voice_template TEXT,
                    profile_photo_path TEXT,
                    failed_attempts INTEGER DEFAULT 0,
                    lock_until TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS login_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    user_id INTEGER,
                    success INTEGER NOT NULL,
                    reason TEXT,
                    ip_address TEXT DEFAULT 'local',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(user_id) REFERENCES users(id)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS activity_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    action TEXT NOT NULL,
                    details TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(user_id) REFERENCES users(id)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    original_name TEXT NOT NULL,
                    stored_name TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    mime_type TEXT,
                    size_bytes INTEGER DEFAULT 0,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(user_id) REFERENCES users(id)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS admins (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash BLOB NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._ensure_column(conn, "users", "is_active", "INTEGER DEFAULT 1")
            self._ensure_column(conn, "users", "must_reenroll", "INTEGER DEFAULT 0")
            self._ensure_column(conn, "users", "consent_accepted_at", "TEXT")
            self._ensure_column(conn, "user_files", "encrypted", "INTEGER DEFAULT 0")
            now = self._now()
            for key, value in DEFAULT_SETTINGS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO app_settings (key, value, updated_at) VALUES (?, ?, ?)",
                    (key, value, now),
                )

    @staticmethod
    def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
        columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in columns:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    @staticmethod
    def _now() -> str:
        return datetime.utcnow().isoformat()

    def create_user(self, payload: Dict[str, Any]) -> int:
        pwd_hash = bcrypt.hashpw(payload["password"].encode("utf-8"), bcrypt.gensalt())
        now = self._now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO users (
                    full_name, username, email, mobile, password_hash,
                    face_template, palm_template, voice_template, profile_photo_path,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload["full_name"],
                    payload["username"],
                    payload["email"],
                    payload["mobile"],
                    pwd_hash,
                    json.dumps(payload.get("face_template", {})),
                    encrypt_json(payload.get("palm_template", {})),
                    encrypt_json(payload.get("voice_template", {})),
                    payload.get("profile_photo_path"),
                    now,
                    now,
                ),
            )
            conn.execute(
                """
                UPDATE users
                SET face_template=?, consent_accepted_at=?
                WHERE id=?
                """,
                (
                    encrypt_json(payload.get("face_template", {})),
                    payload.get("consent_accepted_at") or now,
                    int(cur.lastrowid),
                ),
            )
            return int(cur.lastrowid)

    def get_user_by_username(self, username: str) -> Optional[sqlite3.Row]:
        with self._connect() as conn:
            return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    def get_user_by_id(self, user_id: int) -> Optional[sqlite3.Row]:
        with self._connect() as conn:
            return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    def username_exists(self, username: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM users WHERE lower(username) = lower(?)", (username,)).fetchone()
            return row is not None

    def email_exists(self, email: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM users WHERE lower(email) = lower(?)", (email,)).fetchone()
            return row is not None

    def get_all_users(self) -> List[sqlite3.Row]:
        with self._connect() as conn:
            return conn.execute(
                """
                SELECT id, full_name, username, email, mobile, failed_attempts, lock_until,
                       is_active, must_reenroll, created_at
                FROM users ORDER BY id DESC
                """
            ).fetchall()

    def verify_password(self, user_row: sqlite3.Row, password: str) -> bool:
        return bcrypt.checkpw(password.encode("utf-8"), user_row["password_hash"])

    def update_biometrics(self, user_id: int, face: Dict, palm: Dict, voice: Dict, photo_path: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE users
                SET face_template=?, palm_template=?, voice_template=?, profile_photo_path=?,
                    must_reenroll=0, updated_at=?
                WHERE id=?
                """,
                (encrypt_json(face), encrypt_json(palm), encrypt_json(voice), photo_path, self._now(), user_id),
            )

    @staticmethod
    def load_template(user_row: sqlite3.Row, field: str) -> Dict:
        return decrypt_json(user_row[field] or "{}")

    def record_login_attempt(self, username: str, user_id: Optional[int], success: bool, reason: str = "") -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO login_attempts (username, user_id, success, reason, created_at) VALUES (?, ?, ?, ?, ?)",
                (username, user_id, 1 if success else 0, reason, self._now()),
            )

    def latest_successful_login(self, user_id: int) -> Optional[str]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT created_at FROM login_attempts
                WHERE user_id=? AND success=1
                ORDER BY id DESC LIMIT 1
                """,
                (user_id,),
            ).fetchone()
            return row["created_at"] if row else None

    def increment_failed_attempt(self, user_id: int, lock_minutes: int = 5, max_attempts: int = 3) -> None:
        with self._connect() as conn:
            row = conn.execute("SELECT failed_attempts FROM users WHERE id=?", (user_id,)).fetchone()
            attempts = int(row["failed_attempts"]) + 1
            lock_until = None
            if attempts >= max(1, max_attempts):
                lock_until = (datetime.utcnow().timestamp() + lock_minutes * 60)
                attempts = 0
            conn.execute(
                "UPDATE users SET failed_attempts=?, lock_until=?, updated_at=? WHERE id=?",
                (attempts, str(lock_until) if lock_until else None, self._now(), user_id),
            )

    def clear_failed_attempts(self, user_id: int) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET failed_attempts=0, lock_until=NULL, updated_at=? WHERE id=?",
                (self._now(), user_id),
            )

    def is_locked(self, user_row: sqlite3.Row) -> bool:
        lock_until = user_row["lock_until"]
        if not lock_until:
            return False
        try:
            return datetime.utcnow().timestamp() < float(lock_until)
        except ValueError:
            return False

    def add_activity(self, user_id: Optional[int], action: str, details: str = "") -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO activity_logs (user_id, action, details, created_at) VALUES (?, ?, ?, ?)",
                (user_id, action, details, self._now()),
            )

    def get_login_attempts(self, limit: int = 100, username_filter: str = "") -> List[sqlite3.Row]:
        with self._connect() as conn:
            if username_filter:
                return conn.execute(
                    """
                    SELECT id, username, user_id, success, reason, created_at
                    FROM login_attempts
                    WHERE lower(username) LIKE lower(?)
                    ORDER BY id DESC LIMIT ?
                    """,
                    (f"%{username_filter}%", limit),
                ).fetchall()
            return conn.execute(
                """
                SELECT id, username, user_id, success, reason, created_at
                FROM login_attempts ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()

    def get_activity_logs(self, limit: int = 100, user_id: Optional[int] = None) -> List[sqlite3.Row]:
        with self._connect() as conn:
            if user_id:
                return conn.execute(
                    """
                    SELECT id, user_id, action, details, created_at
                    FROM activity_logs
                    WHERE user_id=?
                    ORDER BY id DESC LIMIT ?
                    """,
                    (user_id, limit),
                ).fetchall()
            return conn.execute(
                """
                SELECT id, user_id, action, details, created_at
                FROM activity_logs
                ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()

    def delete_user(self, user_id: int) -> Optional[sqlite3.Row]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
            if not row:
                return None
            conn.execute("DELETE FROM user_files WHERE user_id=?", (user_id,))
            conn.execute("DELETE FROM activity_logs WHERE user_id=?", (user_id,))
            conn.execute("UPDATE login_attempts SET user_id=NULL WHERE user_id=?", (user_id,))
            conn.execute("DELETE FROM users WHERE id=?", (user_id,))
            return row

    def change_password(self, user_id: int, new_password: str) -> None:
        pwd_hash = bcrypt.hashpw(new_password.encode("utf-8"), bcrypt.gensalt())
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET password_hash=?, updated_at=? WHERE id=?",
                (pwd_hash, self._now(), user_id),
            )

    def unlock_user(self, user_id: int) -> None:
        self.clear_failed_attempts(user_id)
        self.add_activity(user_id, "ADMIN_UNLOCK", "Account unlocked by admin.")

    def set_user_active(self, user_id: int, active: bool) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET is_active=?, updated_at=? WHERE id=?",
                (1 if active else 0, self._now(), user_id),
            )
        self.add_activity(user_id, "ADMIN_STATUS", "Account activated." if active else "Account deactivated.")

    def set_reenroll_required(self, user_id: int, required: bool = True) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET must_reenroll=?, updated_at=? WHERE id=?",
                (1 if required else 0, self._now(), user_id),
            )
        self.add_activity(user_id, "ADMIN_REENROLL", "Biometric re-enrollment required." if required else "Biometric re-enrollment cleared.")

    def admin_exists(self) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM admins LIMIT 1").fetchone()
            return row is not None

    def create_admin(self, username: str, password: str) -> int:
        pwd_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
        now = self._now()
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO admins (username, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?)",
                (username, pwd_hash, now, now),
            )
            return int(cur.lastrowid)

    def verify_admin(self, username: str, password: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT password_hash FROM admins WHERE username=?", (username,)).fetchone()
        return bool(row and bcrypt.checkpw(password.encode("utf-8"), row["password_hash"]))

    def get_settings(self) -> Dict[str, str]:
        settings = dict(DEFAULT_SETTINGS)
        with self._connect() as conn:
            rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
        for row in rows:
            settings[row["key"]] = row["value"]
        return settings

    def get_setting(self, key: str, default: str = "") -> str:
        return self.get_settings().get(key, default)

    def set_setting(self, key: str, value: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
                """,
                (key, str(value), self._now()),
            )

    def set_settings(self, values: Dict[str, Any]) -> None:
        for key, value in values.items():
            self.set_setting(key, str(value))

    def add_user_file(
        self,
        user_id: int,
        original_name: str,
        stored_name: str,
        file_path: str,
        mime_type: str,
        size_bytes: int,
        encrypted: bool = False,
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO user_files (
                    user_id, original_name, stored_name, file_path,
                    mime_type, size_bytes, encrypted, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, original_name, stored_name, file_path, mime_type, size_bytes, 1 if encrypted else 0, self._now()),
            )
            return int(cur.lastrowid)

    def get_user_files(self, user_id: int) -> List[sqlite3.Row]:
        with self._connect() as conn:
            return conn.execute(
                """
                SELECT id, user_id, original_name, stored_name, file_path, mime_type, size_bytes, encrypted, created_at
                FROM user_files
                WHERE user_id=?
                ORDER BY id DESC
                """,
                (user_id,),
            ).fetchall()

    def get_user_file(self, user_id: int, file_id: int) -> Optional[sqlite3.Row]:
        with self._connect() as conn:
            return conn.execute(
                """
                SELECT id, user_id, original_name, stored_name, file_path, mime_type, size_bytes, encrypted, created_at
                FROM user_files
                WHERE user_id=? AND id=?
                """,
                (user_id, file_id),
            ).fetchone()

    def delete_user_file(self, user_id: int, file_id: int) -> Optional[sqlite3.Row]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, user_id, original_name, stored_name, file_path, mime_type, size_bytes, encrypted, created_at
                FROM user_files
                WHERE user_id=? AND id=?
                """,
                (user_id, file_id),
            ).fetchone()
            if row:
                conn.execute("DELETE FROM user_files WHERE user_id=? AND id=?", (user_id, file_id))
            return row
