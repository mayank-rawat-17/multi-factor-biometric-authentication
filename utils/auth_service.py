import string
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional, Tuple

import cv2

from biometric.face import FaceAuthenticator
from biometric.palm import PalmAuthenticator
from biometric.voice import VOICE_PHRASE, VoiceAuthenticator
from database.db import DatabaseManager
from utils.logger import app_logger


class AuthService:
    def __init__(self, db: DatabaseManager):
        self.db = db
        self.face = FaceAuthenticator()
        self.palm = PalmAuthenticator()
        self.voice = VoiceAuthenticator()
        self.assets_users = Path(__file__).resolve().parent.parent / "assets" / "users"
        self.assets_users.mkdir(parents=True, exist_ok=True)
        self.apply_settings(self.db.get_settings())

    def apply_settings(self, settings: Dict[str, str]) -> None:
        try:
            self.face.camera_index = int(settings.get("camera_index", "0") or 0)
            self.palm.camera_index = int(settings.get("camera_index", "0") or 0)
        except ValueError:
            self.face.camera_index = 0
            self.palm.camera_index = 0
        mic = settings.get("microphone_index", "")
        try:
            self.voice.device_index = int(mic) if mic != "" else None
        except ValueError:
            self.voice.device_index = None

    @staticmethod
    def password_strength(password: str) -> Tuple[int, str]:
        score = 0
        if len(password) >= 10:
            score += 1
        if any(ch.islower() for ch in password) and any(ch.isupper() for ch in password):
            score += 1
        if any(ch.isdigit() for ch in password):
            score += 1
        if any(ch in string.punctuation for ch in password):
            score += 1
        labels = {
            0: "Very weak: use at least 10 characters.",
            1: "Weak: add mixed case, numbers, and a symbol.",
            2: "Fair: add one more character type.",
            3: "Good password.",
            4: "Strong password.",
        }
        return score, labels.get(score, "Strong password.")

    def validate_registration_payload(self, payload: Dict) -> Tuple[bool, str]:
        required = ("full_name", "username", "email", "mobile", "password", "confirm")
        if not all(str(payload.get(key, "")).strip() for key in required):
            return False, "All fields are required."
        if " " in payload["username"].strip():
            return False, "Username cannot contain spaces."
        if "@" not in payload["email"] or "." not in payload["email"]:
            return False, "Enter a valid email address."
        score, strength = self.password_strength(payload["password"])
        if score < 3:
            return False, f"Password is not strong enough. {strength}"
        if payload["password"] != payload["confirm"]:
            return False, "Passwords do not match."
        if not payload.get("consent"):
            return False, "You must accept biometric data storage consent to create an account."
        if self.db.username_exists(payload["username"].strip()):
            return False, "Username already exists."
        if self.db.email_exists(payload["email"].strip()):
            return False, "Email already exists."
        return True, "Account details validated."

    def complete_registration(
        self,
        payload: Dict,
        face_template: Dict,
        palm_template: Dict,
        voice_template: Dict,
        profile_frame=None,
    ) -> Tuple[bool, str]:
        ok, message = self.validate_registration_payload(payload)
        if not ok:
            return False, message
        if not face_template.get("embedding"):
            return False, "Face ID is not enrolled."
        if not palm_template.get("embedding"):
            return False, "Palm gesture is not enrolled."
        if not voice_template.get("mfcc"):
            return False, "Voice phrase is not enrolled."

        try:
            user_id = self.db.create_user(
                {
                    **payload,
                    "face_template": face_template,
                    "palm_template": palm_template,
                    "voice_template": voice_template,
                    "profile_photo_path": "",
                    "consent_accepted_at": datetime.utcnow().isoformat(),
                }
            )
            photo_path = ""
            if profile_frame is not None:
                profile_photo = self.assets_users / f"user_{user_id}.jpg"
                cv2.imwrite(str(profile_photo), profile_frame)
                photo_path = str(profile_photo)
            if photo_path:
                self.db.update_biometrics(user_id, face_template, palm_template, voice_template, photo_path)
            self.db.add_activity(user_id, "REGISTER", "User registration complete with all biometric factors.")
            return True, "Registration complete. You can now log in with your password and configured biometric factors."
        except Exception as exc:
            app_logger.exception("Registration completion error: %s", exc)
            return False, f"Registration failed: {exc}"

    def register_user(self, payload: Dict) -> Tuple[bool, str]:
        try:
            face = self.face.capture_embedding(required_samples=8)
            if not face.ok or not face.embedding:
                return False, face.message

            palm = self.palm.capture_template(required_samples=10)
            if not palm.ok:
                return False, palm.message

            voice = self.voice.capture_template(phrase=VOICE_PHRASE)
            if not voice.ok:
                return False, voice.message

            cap = cv2.VideoCapture(self.face.camera_index)
            ok, frame = cap.read()
            cap.release()
            return self.complete_registration(
                payload,
                {"embedding": face.embedding},
                palm.template,
                voice.template,
                frame if ok else None,
            )
        except Exception as exc:
            app_logger.exception("Registration error: %s", exc)
            return False, f"Registration failed: {exc}"

    def authenticate_password(self, username: str, password: str):
        user = self.db.get_user_by_username(username)
        if not user:
            self.db.record_login_attempt(username, None, False, "Unknown user")
            return None, "Unknown username."
        if not int(user["is_active"] or 0):
            self.db.record_login_attempt(username, user["id"], False, "Inactive account")
            return None, "This account is deactivated. Contact an admin."
        if self.db.is_locked(user):
            return None, "Account temporarily locked after failed attempts."
        if not self.db.verify_password(user, password):
            settings = self.db.get_settings()
            self.db.increment_failed_attempt(
                user["id"],
                lock_minutes=int(settings.get("lockout_minutes", "5") or 5),
                max_attempts=int(settings.get("retry_count", "3") or 3),
            )
            self.db.record_login_attempt(username, user["id"], False, "Invalid password")
            return None, "Invalid password."
        return user, "Password verified."

    def verify_face_step(self, user, current_template: Dict, frame=None) -> Tuple[bool, str]:
        tolerance = float(self.db.get_setting("face_tolerance", "0.72") or 0.72)
        return self.face.verify_embedding(self.db.load_template(user, "face_template"), current_template, frame, tolerance)

    def verify_palm_step(self, user, current_template: Dict) -> Tuple[bool, str]:
        threshold = float(self.db.get_setting("palm_threshold", "0.16") or 0.16)
        return self.palm.compare_templates(self.db.load_template(user, "palm_template"), current_template, threshold)

    def verify_voice_step(self, user, current_template: Dict) -> Tuple[bool, str]:
        threshold = float(self.db.get_setting("voice_threshold", "35.0") or 35.0)
        return self.voice.compare_templates(self.db.load_template(user, "voice_template"), current_template, threshold)

    def update_user_biometrics(self, user, face_template: Dict, palm_template: Dict, voice_template: Dict, frame=None) -> Tuple[bool, str]:
        photo_path = user["profile_photo_path"] or ""
        try:
            if frame is not None:
                profile_photo = self.assets_users / f"user_{user['id']}.jpg"
                cv2.imwrite(str(profile_photo), frame)
                photo_path = str(profile_photo)
            self.db.update_biometrics(user["id"], face_template, palm_template, voice_template, photo_path)
            self.db.add_activity(user["id"], "BIOMETRIC_REENROLL", "Biometric templates were replaced.")
            return True, "Biometrics updated successfully."
        except Exception as exc:
            app_logger.exception("Biometric update error: %s", exc)
            return False, f"Could not update biometrics: {exc}"

    def record_biometric_failure(self, user, reason: str) -> None:
        self._failed(user, reason)

    def record_login_success(self, user) -> None:
        self.db.clear_failed_attempts(user["id"])
        self.db.record_login_attempt(user["username"], user["id"], True, "MFA success")
        self.db.add_activity(user["id"], "LOGIN_SUCCESS", "User logged in via configured MFA policy.")

    def multi_factor_verify(self, user) -> Tuple[bool, Dict[str, str]]:
        status = {}
        face_ok, face_msg = self.face.verify(self.db.load_template(user, "face_template"))
        status["face"] = f"{'PASS' if face_ok else 'FAIL'}: {face_msg}"
        if not face_ok:
            self._failed(user, "Face verification failed")
            return False, status

        palm_ok, palm_msg = self.palm.verify(self.db.load_template(user, "palm_template"))
        status["palm"] = f"{'PASS' if palm_ok else 'FAIL'}: {palm_msg}"
        if not palm_ok:
            self._failed(user, "Palm verification failed")
            return False, status

        voice_ok, voice_msg = self.voice.verify(self.db.load_template(user, "voice_template"))
        status["voice"] = f"{'PASS' if voice_ok else 'FAIL'}: {voice_msg}"
        if not voice_ok:
            self._failed(user, "Voice verification failed")
            return False, status

        self.record_login_success(user)
        return True, status

    def _failed(self, user, reason: str):
        self._capture_intruder_photo(user["username"])
        settings = self.db.get_settings()
        self.db.increment_failed_attempt(
            user["id"],
            lock_minutes=int(settings.get("lockout_minutes", "5") or 5),
            max_attempts=int(settings.get("retry_count", "3") or 3),
        )
        self.db.record_login_attempt(user["username"], user["id"], False, reason)
        self.db.add_activity(user["id"], "LOGIN_FAILED", reason)

    def _capture_intruder_photo(self, username: str):
        intruder_dir = Path(__file__).resolve().parent.parent / "logs" / "intruders"
        intruder_dir.mkdir(parents=True, exist_ok=True)
        cap = cv2.VideoCapture(self.face.camera_index)
        ok, frame = cap.read()
        cap.release()
        if ok:
            ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
            out = intruder_dir / f"{username}_{ts}.jpg"
            cv2.imwrite(str(out), frame)
