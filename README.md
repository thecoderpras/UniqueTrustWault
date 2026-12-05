# UniqueTrustWault
# UniqueTrustWault 🔐

A private-by-default document-sharing application designed to protect confidential files through server-side access control, immediate permission revocation, and a hash-linked audit trail.

## 🌐 Project Links

- **Live Website:** https://uniquetrustwault.onrender.com/
- **GitHub Repository:** https://github.com/thecoderpras/UniqueTrustWault

## ✨ Features

- User signup and login with scrypt password hashing
- Server-side session management
- Private document uploads with randomly generated storage names
- Owner-controlled sharing with `view` and `download` permissions
- Server-side authorization checks on every file request
- Immediate access revocation
- Owner-only sharing, revocation, and deletion controls
- Security event audit records with a SHA-256 hash chain
- CSRF protection and security headers
- Automated security tests

## 🛠️ Technologies Used

- Python
- Flask
- Flask-Login
- Flask-SQLAlchemy
- SQLite
- HTML
- CSS
- GitHub
- Render

## 🚀 Run Locally

**1. Clone the repository**

```bash
git clone https://github.com/thecoderpras/UniqueTrustWault.git
cd UniqueTrustWault/trustvault
```

**2. Create a virtual environment**

```bash
python -m venv .venv
```

**3. Activate the environment**

Windows:

```bash
.venv\Scripts\activate
```

**4. Install dependencies**

```bash
pip install -r requirements.txt
```

**5. Configure environment variables**

Copy `.env.example` to `.env` and configure a strong secret key.

**6. Start the application**

```bash
python app.py
```

Open http://127.0.0.1:5000 in your browser.

## ☁️ Deployment

The application is configured for deployment using Render.

- Hosting: Render
- Runtime: Python 3
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app`
- Root directory: `trustvault`

## 🧪 Run Tests

```bash
pytest -q
```

## 🔒 Security Considerations

The application is designed around private-by-default file access and server-side permission checks.

Security testing and production hardening are important before handling real confidential documents. Database-level audit protection, external audit anchoring, persistent private storage, migrations, and production monitoring should be reviewed.

## 👩‍💻 Project

**UniqueTrustWault — Secure Document Sharing System**

Built with Python and Flask, focusing on secure file handling, access control, permission management, and auditability.
