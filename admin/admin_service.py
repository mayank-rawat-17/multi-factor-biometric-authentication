from pathlib import Path
import shutil

from database.db import DB_PATH, DatabaseManager


class AdminService:
    def __init__(self, db: DatabaseManager):
        self.db = db

    def setup_required(self) -> bool:
        return not self.db.admin_exists()

    def create_admin(self, username: str, password: str) -> tuple[bool, str]:
        username = username.strip()
        if not username:
            return False, "Admin username is required."
        if len(password) < 10:
            return False, "Admin password must be at least 10 characters."
        try:
            self.db.create_admin(username, password)
            return True, "Admin account created."
        except Exception as exc:
            return False, f"Admin setup failed: {exc}"

    def login(self, username: str, password: str) -> bool:
        return self.db.verify_admin(username.strip(), password)

    def export_database(self, out_file: Path) -> Path:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(DB_PATH, out_file)
        return out_file
