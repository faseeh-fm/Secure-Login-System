# Secure Login System

A Python Flask web app demonstrating registration, login, password hashing, input validation, parameterized SQL, session management, logout, and CSRF protection.

## Features
- Register and log in with a username and password.
- Store passwords using bcrypt password hashing with a work factor of 12 (not plain text).
- Validate usernames and password length.
- Use SQLite parameterized queries to help prevent SQL injection.
- Protect the dashboard with a login-required check.
- Clear the session on logout and clear the old session after successful login.
- Use Flask-WTF CSRF tokens in forms.
- Set basic security response headers and safer session-cookie settings.

## Setup (Windows / VS Code)
```bash
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

## Run
```bash
python app.py
```
Open `http://127.0.0.1:5000` in your browser. Register a test account, log in, visit the dashboard, and log out. The local SQLite database is created automatically.

## Tests
```bash
python -m unittest discover -s tests -v
```

## Optional 2FA
The task lists two-factor authentication as optional. This starter project does not implement 2FA. A complete implementation would need TOTP enrollment, QR setup, code verification, recovery codes, and secure storage of the 2FA secret. Do not claim 2FA is enabled unless those steps are implemented and tested.

## Security and limitations
This is an educational local project, not a production identity service. The default secret key is for local demonstration only; set a long random `SECRET_KEY` before deployment. Use HTTPS in deployment and set `COOKIE_SECURE=1` only when HTTPS is enabled. The built-in Flask development server must not be exposed publicly. Rate limiting, email verification, password reset, and 2FA are not included. Use test credentials only and never commit `.env` or real secrets.
