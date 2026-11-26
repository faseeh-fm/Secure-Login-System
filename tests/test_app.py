import tempfile, unittest
from pathlib import Path
import app as module

class SecureLoginTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        module.DATABASE = Path(self.tmp.name) / "test.db"
        module.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SECRET_KEY="test-key")
        module.init_db()
        self.client = module.app.test_client()
    def tearDown(self):
        self.tmp.cleanup()
    def register(self):
        return self.client.post("/register", data={"username":"student_01","password":"StrongPass123","confirm_password":"StrongPass123"}, follow_redirects=True)
    def test_register(self):
        self.assertIn(b"Registration successful", self.register().data)
    def test_short_username_rejected(self):
        r=self.client.post("/register",data={"username":"ab","password":"StrongPass123","confirm_password":"StrongPass123"})
        self.assertIn(b"Username must be",r.data)
    def test_short_password_rejected(self):
        r=self.client.post("/register",data={"username":"student_01","password":"short","confirm_password":"short"})
        self.assertIn(b"Password must be",r.data)
    def test_password_mismatch(self):
        r=self.client.post("/register",data={"username":"student_01","password":"StrongPass123","confirm_password":"Different123"})
        self.assertIn(b"passwords do not match",r.data)
    def test_login_and_dashboard(self):
        self.register()
        r=self.client.post("/login",data={"username":"student_01","password":"StrongPass123"},follow_redirects=True)
        self.assertIn(b"Welcome, student_01",r.data)
    def test_wrong_password(self):
        self.register()
        r=self.client.post("/login",data={"username":"student_01","password":"wrong-password"},follow_redirects=True)
        self.assertIn(b"Invalid username or password",r.data)
    def test_dashboard_requires_login(self):
        self.assertEqual(self.client.get("/dashboard").status_code,302)
    def test_logout(self):
        self.register()
        self.client.post("/login",data={"username":"student_01","password":"StrongPass123"})
        self.client.post("/logout")
        self.assertEqual(self.client.get("/dashboard").status_code,302)

if __name__ == "__main__": unittest.main()
