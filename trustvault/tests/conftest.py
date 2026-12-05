import tempfile, pytest
from app import create_app, db, User

@pytest.fixture
def app():
    temp = tempfile.TemporaryDirectory()
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret",
        "SQLALCHEMY_DATABASE_URI": "sqlite://",
        "UPLOAD_FOLDER": temp.name,
        "WTF_CSRF_ENABLED": False,
        "MAX_CONTENT_LENGTH": 20 * 1024 * 1024,
    })
    with app.app_context():
        db.drop_all()
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()
    temp.cleanup()

@pytest.fixture
def client(app):
    return app.test_client()

def make_user(app, email):
    with app.app_context():
        u = User(email=email)
        u.set_password("a-long-test-password")
        db.session.add(u)
        db.session.commit()
        return u.id
