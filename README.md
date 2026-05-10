# 🔐 SecureAuth — Secure Login System

A full-stack, enterprise-grade secure authentication web application built with **Python Flask**, featuring bcrypt password hashing, SQL injection protection, session management, and optional **TOTP-based Two-Factor Authentication (2FA)**.

![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python)
![Flask](https://img.shields.io/badge/Flask-3.0-black?logo=flask)
![SQLite](https://img.shields.io/badge/Database-SQLite-green?logo=sqlite)
![Security](https://img.shields.io/badge/Security-bcrypt%20%2B%202FA-red?logo=shield)

---

## ✨ Features

| Feature | Details |
|---|---|
| 🔑 **Password Hashing** | bcrypt with cost factor 12 |
| 🛡️ **SQL Injection Protection** | 100% parameterized queries |
| 🔒 **Session Management** | 30-min timeout, session fixation prevention |
| 📊 **Rate Limiting** | Max 5 failed attempts per IP per 15 min |
| ✅ **Input Validation** | Regex-based server-side + live client-side |
| 📱 **Two-Factor Auth (2FA)** | TOTP via pyotp — works with Google Authenticator & Authy |
| 📋 **Login Activity Log** | Tracks last 5 login attempts per user |
| 💪 **Password Strength Meter** | Live animated 5-rule checklist |

---

## 🖥️ Screenshots

| Login | Register | Dashboard | 2FA Setup |
|---|---|---|---|
| Clean glassmorphism login card | Live strength meter + checklist | Stat cards + security checklist | QR code + manual key |

---

## 🚀 Quick Start

### 1. Clone the repository
```bash
git clone https://github.com/YOUR_USERNAME/secure-login-system.git
cd secure-login-system
```

### 2. Install dependencies
```bash
pip install flask flask-bcrypt flask-session pyotp qrcode pillow
```

### 3. Run the app
```bash
python app.py
```

### 4. Open in browser
```
http://127.0.0.1:5000
```

---

## 📁 Project Structure

```
secure/
├── app.py                  # Flask backend — all routes & logic
├── users.db                # SQLite DB (auto-created on first run)
├── requirements.txt        # Python dependencies
├── static/
│   └── style.css           # Glassmorphism design system
└── templates/
    ├── base.html           # Shared layout + flash notifications
    ├── login.html          # Sign in page
    ├── register.html       # Registration + password strength
    ├── dashboard.html      # User dashboard + activity log
    ├── verify_2fa.html     # TOTP code verification
    └── setup_2fa.html      # QR code 2FA enrollment
```

---

## 🔐 Security Architecture

```
User Password
     │
     ▼
bcrypt hash (cost=12)  ──► Stored in SQLite (parameterized INSERT)
     
Login Attempt
     │
     ├─► Rate limit check (5 attempts / 15 min / IP)
     ├─► bcrypt.verify(password, hash)
     ├─► Session cleared & regenerated (anti-fixation)
     └─► 2FA TOTP check (if enabled)
```

---

## 📱 Enabling Two-Factor Authentication

1. Log in → Dashboard → **"Enable 2FA Now"**
2. Scan the QR code with **Google Authenticator** or **Authy**
3. Enter the 6-digit code to confirm
4. Every future login will require the TOTP code

---

## ⚙️ Tech Stack

- **Backend:** Python 3.10+, Flask 3.0
- **Database:** SQLite (WAL mode, foreign keys on)
- **Auth:** flask-bcrypt, flask-session
- **2FA:** pyotp (TOTP RFC 6238), qrcode
- **Frontend:** Vanilla HTML/CSS/JS — glassmorphism dark UI

---

## ⚠️ Production Notes

- Replace `app.secret_key = os.urandom(32)` with a fixed env variable
- Use a production WSGI server (Gunicorn / uWSGI)
- Enable HTTPS (TLS)
- The `.db` file is in `.gitignore` — never commit user data

---

## 📄 License

MIT License — free to use and modify.
