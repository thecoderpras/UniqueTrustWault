import io
from app import db, User, Document, Grant, AuditEvent
from conftest import make_user

def login(client, email):
    return client.post("/login", data={"email": email, "password": "a-long-test-password"}, follow_redirects=True)

def test_private_by_default_and_idor_blocked(app, client):
    owner_id = make_user(app, "owner@example.com")
    make_user(app, "stranger@example.com")
    login(client, "owner@example.com")
    client.post("/upload", data={"file": (io.BytesIO(b"secret"), "secret.txt")}, content_type="multipart/form-data")
    with app.app_context():
        doc = Document.query.first()
        doc_id = doc.id
    client.post("/logout")
    login(client, "stranger@example.com")
    assert client.get(f"/document/{doc_id}").status_code == 404
    assert client.get(f"/document/{doc_id}/download").status_code == 404

def test_view_permission_cannot_download_and_revoke_is_immediate(app, client):
    owner_id = make_user(app, "owner@example.com")
    viewer_id = make_user(app, "viewer@example.com")
    login(client, "owner@example.com")
    client.post("/upload", data={"file": (io.BytesIO(b"secret"), "secret.txt")}, content_type="multipart/form-data")
    with app.app_context():
        doc = Document.query.first()
        doc_id = doc.id
    client.post(f"/document/{doc_id}/share", data={"email": "viewer@example.com", "permission": "view"})
    client.post("/logout")
    login(client, "viewer@example.com")
    assert client.get(f"/document/{doc_id}").status_code == 200
    assert client.get(f"/document/{doc_id}/download").status_code == 404
    client.post("/logout")
    login(client, "owner@example.com")
    client.post(f"/document/{doc_id}/revoke/{viewer_id}")
    client.post("/logout")
    login(client, "viewer@example.com")
    assert client.get(f"/document/{doc_id}").status_code == 404
    assert client.get(f"/document/{doc_id}/download").status_code == 404

def test_non_owner_cannot_share_or_revoke(app, client):
    make_user(app, "owner@example.com")
    make_user(app, "other@example.com")
    login(client, "owner@example.com")
    client.post("/upload", data={"file": (io.BytesIO(b"secret"), "secret.txt")}, content_type="multipart/form-data")
    with app.app_context():
        doc_id = Document.query.first().id
    client.post("/logout")
    login(client, "other@example.com")
    assert client.post(f"/document/{doc_id}/share", data={"email":"owner@example.com","permission":"download"}).status_code == 404
    assert client.post(f"/document/{doc_id}/revoke/1").status_code == 404

def test_audit_events_are_append_only_at_orm_layer(app):
    make_user(app, "owner@example.com")
    with app.app_context():
        user = User.query.first()
        event = AuditEvent(actor_id=user.id, action="login", occurred_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc), previous_hash="0"*64, event_hash="a"*64)
        db.session.add(event)
        db.session.commit()
        event.action = "edited"
        try:
            db.session.commit()
            assert False, "update should be rejected"
        except ValueError:
            db.session.rollback()
