# Multi-Factor Biometric Authentication System

Python desktop MFA app using CustomTkinter, OpenCV face checks, MediaPipe palm checks, and MFCC voice matching.

## IRL Usability Upgrades

- Device pre-check before registration or login for camera, lighting, face guidance, microphone availability, and voice noise level.
- Configurable login policy: password + face, password + face + palm, or password + all biometrics.
- Public settings for appearance, color theme, camera device, and microphone device, with admin-only settings for retry count, lockout duration, session timeout, login policy, and biometric thresholds.
- First-run admin setup with bcrypt-hashed admin password. The old hardcoded `admin / Admin@123` login is removed.
- Admin tools to unlock users, reset passwords, force biometric re-enrollment, activate/deactivate users, export backups, and view logs.
- Stronger password validation and current-password confirmation before password changes.
- Encrypted biometric templates and encrypted per-user vault files using `cryptography`.
- User consent at registration plus self-service data export and account deletion.
- Dashboard security overview with account status, last failed login, and biometric re-enrollment.
- Improved vault with search, file type filtering, storage summary, encrypted open/export, open vault folder, and safer deletion confirmation.

## Setup

1. Open this folder in VS Code or a terminal.
2. Create and activate a virtual environment:
   - `python -m venv .venv`
   - `.venv\Scripts\activate`
3. Install dependencies:
   - `pip install -r requirements.txt`
4. Run:
   - `python main.py`

## First Run

1. Open Admin Panel.
2. Create the first admin account.
3. Use Settings from the home screen to choose the theme, camera device, and microphone device.
4. Use Admin Panel > App Settings to choose login policy, retry count, lockout duration, session timeout, and thresholds.
5. Run Device Pre-check before enrolling real users.

## Verification Flow

### Registration

1. Device pre-check.
2. Account details, strong password, and biometric consent.
3. Face enrollment with guided live preview.
4. Palm enrollment with one-hand enforcement.
5. Voice phrase enrollment.

### Login

1. Username and password.
2. Biometric checks required by the configured login policy.
3. Forced re-enrollment routes the user through fresh face, palm, and voice capture before dashboard access.

## Privacy Notes

- Passwords and admin passwords are hashed with `bcrypt`.
- Biometric templates and vault files are encrypted locally with a generated key at `database/app_secret.key`.
- Keep `database/app_secret.key` with the database. Losing it makes encrypted templates and vault files unreadable.
- Do not ship real user databases, profile photos, vault files, or intruder logs.

## Project Structure

```text
MultiFactorAuth/
|-- main.py
|-- gui/app.py
|-- biometric/
|   |-- face.py
|   |-- palm.py
|   `-- voice.py
|-- database/db.py
|-- admin/admin_service.py
|-- utils/
|   |-- auth_service.py
|   |-- logger.py
|   |-- reports.py
|   `-- security.py
|-- assets/
|-- logs/
`-- reports/
```
