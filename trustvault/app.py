import os, uuid, hashlib, hmac
from datetime import datetime, timezone
from pathlib import Path
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, flash, abort, send_file, jsonify
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from sqlalchemy import event, select
from sqlalchemy.exc import IntegrityError

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()

def utcnow():
    return datetime.now(timezone.utc)

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(254), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password, method="scrypt")

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class Document(db.Model):
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="RESTRICT"), nullable=False, index=True)
    original_name = db.Column(db.String(255), nullable=False)
    storage_name = db.Column(db.String(80), unique=True, nullable=False)
    content_type = db.Column(db.String(120), nullable=False, default="application/octet-stream")
    size = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    owner = db.relationship("User", backref="owned_documents")

class Grant(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    document_id = db.Column(db.String(36), db.ForeignKey("document.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="CASCADE"), nullable=False, index=True)
    permission = db.Column(db.String(10), nullable=False)
    active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    revoked_at = db.Column(db.DateTime(timezone=True))
    __table_args__ = (db.UniqueConstraint("document_id", "user_id", name="uq_document_grantee"),)

class AuditEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="RESTRICT"), nullable=False, index=True)
    action = db.Column(db.String(20), nullable=False)
    document_id = db.Column(db.String(36), db.ForeignKey("document.id", ondelete="RESTRICT"), nullable=True, index=True)
    target_user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="RESTRICT"), nullable=True)
    occurred_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    previous_hash = db.Column(db.String(64), nullable=False)
    event_hash = db.Column(db.String(64), nullable=False, unique=True)

    @staticmethod
    def calculate(actor_id, action, document_id, target_user_id, timestamp, previous_hash):
        payload = "|".join([
            str(actor_id), action, str(document_id or ""), str(target_user_id or ""),
            timestamp.isoformat(), previous_hash
        ]).encode()
        return hashlib.sha256(payload).hexdigest()

# Guard against accidental ORM updates/deletes. This is an application-layer safeguard;
# production DB permissions/triggers and external log replication are also recommended.
@event.listens_for(AuditEvent, "before_update")
def no_audit_update(mapper, connection, target):
    raise ValueError("Audit events are append-only")

@event.listens_for(AuditEvent, "before_delete")
def no_audit_delete(mapper, connection, target):
    raise ValueError("Audit events are append-only")

def record_audit(actor_id, action, document_id=None, target_user_id=None):
    # Must be called inside the same transaction as the protected operation.
    previous = db.session.execute(
        select(AuditEvent.event_hash).order_by(AuditEvent.id.desc()).limit(1)
    ).scalar_one_or_none() or ("0" * 64)
    timestamp = utcnow()
    digest = AuditEvent.calculate(actor_id, action, document_id, target_user_id, timestamp, previous)
    db.session.add(AuditEvent(
        actor_id=actor_id, action=action, document_id=document_id,
        target_user_id=target_user_id, occurred_at=timestamp,
        previous_hash=previous, event_hash=digest
    ))

def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY", "dev-only-change-me"),
        SQLALCHEMY_DATABASE_URI=os.environ.get("DATABASE_URL", "sqlite:///trustvault.db"),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        MAX_CONTENT_LENGTH=20 * 1024 * 1024,
        UPLOAD_FOLDER=os.environ.get("UPLOAD_FOLDER", str(Path(app.instance_path) / "private_uploads")),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
        REMEMBER_COOKIE_HTTPONLY=True,
        WTF_CSRF_TIME_LIMIT=None,
    )
    if test_config:
        app.config.update(test_config)
    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    login_manager.login_view = "login"

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
        return response

    def owner_or_admin(doc):
        return current_user.is_authenticated and (current_user.is_admin or doc.owner_id == current_user.id)
        
    @app.route("/debug/my-status")
    @login_required
    def my_status():
        return jsonify({
            "email": current_user.email,
            "user_id": current_user.id,
            "is_admin": current_user.is_admin
        })

    def require_owner(doc):
        if not owner_or_admin(doc):
            abort(404)

    def can_view(doc):
        if owner_or_admin(doc):
            return True
        grant = Grant.query.filter_by(document_id=doc.id, user_id=current_user.id, active=True).first()
        return grant is not None

    def active_grant(doc):
        return Grant.query.filter_by(document_id=doc.id, user_id=current_user.id, active=True).first()

    @app.route("/")
    def index():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))
        return render_template("landing.html")

    @app.route("/signup", methods=["GET", "POST"])
    def signup():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if len(password) < 12:
                flash("Use a password with at least 12 characters.", "error")
                return render_template("auth.html", mode="signup")
            if not email or "@" not in email or len(email) > 254:
                flash("Enter a valid email address.", "error")
                return render_template("auth.html", mode="signup")
            user = User(email=email)
            user.set_password(password)
            db.session.add(user)
            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                flash("An account with that email already exists.", "error")
                return render_template("auth.html", mode="signup")
            login_user(user)
            return redirect(url_for("dashboard"))
        return render_template("auth.html", mode="signup")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            user = User.query.filter_by(email=email).first()
            if user and user.check_password(password):
                login_user(user)
                record_audit(user.id, "login")
                db.session.commit()
                return redirect(url_for("dashboard"))
            flash("Invalid email or password.", "error")
        return render_template("auth.html", mode="login")

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        logout_user()
        return redirect(url_for("index"))

   
    @app.route("/dashboard")
    @login_required
    def dashboard():
        owned = Document.query.filter_by(
            owner_id=current_user.id
        ).order_by(Document.created_at.desc()).all()
    
        shared_grants = Grant.query.filter_by(
            user_id=current_user.id, active=True
        ).all()
    
        shared = [
            db.session.get(Document, g.document_id)
            for g in shared_grants
        ]
    
        # Get every recipient and permission for documents you own
        grants_by_doc = {}
    
        for doc in owned:
            rows = (
                db.session.query(Grant, User)
                .join(User, Grant.user_id == User.id)
                .filter(Grant.document_id == doc.id)
                .order_by(Grant.created_at.desc())
                .all()
            )
            grants_by_doc[doc.id] = rows
    
        return render_template(
            "dashboard.html",
            owned=owned,
            shared=[d for d in shared if d],
            grants_by_doc=grants_by_doc
        )

    @app.route("/upload", methods=["POST"])
    @login_required
    def upload():
        uploaded = request.files.get("file")
    
        if not uploaded or not uploaded.filename:
            flash("Choose a file to upload.", "error")
            return redirect(url_for("dashboard"))
    
        original = secure_filename(uploaded.filename)[:255]
        if not original:
            abort(400)
    
        storage_name = uuid.uuid4().hex
        path = Path(app.config["UPLOAD_FOLDER"]) / storage_name
        uploaded.save(path)
    
        size = path.stat().st_size
    
        doc = Document(
            owner_id=current_user.id,
            original_name=original,
            storage_name=storage_name,
            content_type=uploaded.mimetype or "application/octet-stream",
            size=size
        )
    
        db.session.add(doc)
        db.session.flush()
    
        record_audit(current_user.id, "upload", doc.id)
        db.session.commit()
    
        flash("Document uploaded privately.", "success")
        return redirect(url_for("dashboard"))
        
    
    @app.route("/document/<doc_id>")
    @login_required
    def view_document(doc_id):
        doc = db.session.get(Document, doc_id)
        if not doc or not can_view(doc):
            abort(404)
        path = Path(app.config["UPLOAD_FOLDER"]) / doc.storage_name
        if not path.is_file():
            abort(404)
        record_audit(current_user.id, "view", doc.id)
        db.session.commit()
        # Inline content is still served only after fresh server-side authorization.
        return send_file(path, mimetype=doc.content_type, as_attachment=False,
                            download_name=doc.original_name, conditional=False)

    @app.route("/document/<doc_id>/download")
    @login_required
    def download_document(doc_id):
        doc = db.session.get(Document, doc_id)
        if not doc:
            abort(404)
        if owner_or_admin(doc):
            allowed = True
        else:
            grant = active_grant(doc)
            allowed = bool(grant and grant.permission == "download")
        if not allowed:
            abort(404)
        path = Path(app.config["UPLOAD_FOLDER"]) / doc.storage_name
        if not path.is_file():
            abort(404)
        record_audit(current_user.id, "download", doc.id)
        db.session.commit()
        return send_file(path, mimetype="application/octet-stream", as_attachment=True,
                         download_name=doc.original_name, conditional=False)

    @app.route("/document/<doc_id>/share", methods=["POST"])
    @login_required
    def share_document(doc_id):
        doc = db.session.get(Document, doc_id)
        if not doc:
            abort(404)
        require_owner(doc)
        email = request.form.get("email", "").strip().lower()
        permission = request.form.get("permission", "")
        target = User.query.filter_by(email=email).first()
        if not target or target.id == current_user.id or permission not in ("view", "download"):
            flash("Choose an existing colleague and a valid permission.", "error")
            return redirect(url_for("dashboard"))
        grant = Grant.query.filter_by(document_id=doc.id, user_id=target.id).first()
        if grant:
            grant.permission, grant.active, grant.revoked_at = permission, True, None
        else:
            db.session.add(Grant(document_id=doc.id, user_id=target.id, permission=permission))
        record_audit(current_user.id, "share", doc.id, target.id)
        db.session.commit()
        flash("Access granted.", "success")
        return redirect(url_for("dashboard"))

    @app.route("/document/<doc_id>/revoke/<int:user_id>", methods=["POST"])
    @login_required
    def revoke_document(doc_id, user_id):
        doc = db.session.get(Document, doc_id)
        if not doc:
            abort(404)
        require_owner(doc)
        grant = Grant.query.filter_by(document_id=doc.id, user_id=user_id, active=True).first()
        if not grant:
            abort(404)
        grant.active = False
        grant.revoked_at = utcnow()
        record_audit(current_user.id, "revoke", doc.id, user_id)
        db.session.commit()
        flash("Access revoked.", "success")
        return redirect(url_for("dashboard"))

    @app.route("/document/<doc_id>/delete", methods=["POST"])
    @login_required
    def delete_document(doc_id):
        doc = db.session.get(Document, doc_id)
        if not doc:
            abort(404)
        require_owner(doc)
        # Keep document row for audit referential integrity; mark file unavailable.
        path = Path(app.config["UPLOAD_FOLDER"]) / doc.storage_name
        if path.exists():
            path.unlink()
        for grant in Grant.query.filter_by(document_id=doc.id).all():
            grant.active = False
            grant.revoked_at = utcnow()
        record_audit(current_user.id, "delete", doc.id)
        db.session.commit()
        flash("Document deleted.", "success")
        return redirect(url_for("dashboard"))

    @app.route("/document/<doc_id>/audit")
    @login_required
    def document_audit(doc_id):
        doc = db.session.get(Document, doc_id)
        if not doc:
            abort(404)
        require_owner(doc)
        events = AuditEvent.query.filter_by(document_id=doc.id).order_by(AuditEvent.id.desc()).all()
        return render_template("audit.html", doc=doc, events=events)

    @app.route("/audit/verify")
    @login_required
    def verify_audit():
        if not current_user.is_admin:
            abort(403)
        events = AuditEvent.query.order_by(AuditEvent.id.asc()).all()
        previous = "0" * 64
        valid = True
        for e in events:
            expected = AuditEvent.calculate(e.actor_id, e.action, e.document_id, e.target_user_id, e.occurred_at, previous)
            if e.previous_hash != previous or not hmac.compare_digest(e.event_hash, expected):
                valid = False
                break
            previous = e.event_hash
        return jsonify({"valid": valid, "events_checked": len(events)})

    @app.errorhandler(404)
    def not_found(_):
        return render_template("error.html", code=404, message="Not found"), 404

    with app.app_context():
        db.create_all()
    return app

app = create_app()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
