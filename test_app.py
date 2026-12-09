"""Automated smoke tests. Run with:  python test_app.py"""
import io, os, re, tempfile, unittest

import database
database.DB_PATH = os.path.join(tempfile.mkdtemp(), "test.db")  # never touch the real DB

import app as soc


class SocTests(unittest.TestCase):
    def setUp(self):
        database.reset_all()
        self.c = soc.app.test_client()
        self.token = re.search(r'name="csrf_token" value="(\w+)"',
                               self.c.get("/upload").get_data(as_text=True)).group(1)

    def post(self, url, **data):
        data["csrf_token"] = self.token
        return self.c.post(url, data=data, follow_redirects=True)

    def test_pages_load_empty(self):
        for url in ("/", "/upload", "/alerts", "/api/charts", "/export/csv", "/export/pdf"):
            self.assertEqual(self.c.get(url).status_code, 200, url)
        self.assertEqual(self.c.get("/alerts/999").status_code, 404)

    def test_sample_analysis_and_incident_flow(self):
        r = self.post("/sample/auth_full_demo.log")
        self.assertIn("alert(s) raised", r.get_data(as_text=True))
        stats = database.get_stats()
        self.assertGreater(stats["failed_logins"], 50)
        self.assertEqual(stats["critical_alerts"], 4)
        a = database.get_alerts()[0]
        self.assertEqual(a["severity"], "HIGH")
        self.post("/alerts/%d/status" % a["id"], status="Investigating")
        self.assertEqual(database.get_alert(a["id"])["status"], "Investigating")
        self.post("/alerts/%d/notes" % a["id"], analyst="Tester", note="Blocked IP at firewall")
        self.assertEqual(len(database.get_notes(a["id"])), 1)
        csv_data = self.c.get("/export/csv").get_data(as_text=True)
        self.assertIn("Blocked IP at firewall", csv_data)
        pdf = self.c.get("/export/pdf")
        self.assertTrue(pdf.data.startswith(b"%PDF"))
        self.assertEqual(self.c.get("/alerts?severity=HIGH").status_code, 200)

    def test_normal_log_has_no_alerts(self):
        self.post("/sample/auth_normal.log")
        self.assertEqual(database.get_stats()["total_alerts"], 0)

    def test_upload_validation(self):
        r = self.post("/upload")  # no file
        self.assertIn("Choose a log file", r.get_data(as_text=True))
        bad = self.c.post("/upload", data={"csrf_token": self.token, "logfile": (io.BytesIO(b"x"), "evil.exe")},
                          content_type="multipart/form-data", follow_redirects=True)
        self.assertIn("Only .log and .txt", bad.get_data(as_text=True))
        junk = self.c.post("/upload", data={"csrf_token": self.token, "logfile": (io.BytesIO(b"hello\nworld\n"), "junk.log")},
                           content_type="multipart/form-data", follow_redirects=True)
        self.assertIn("No SSH login events", junk.get_data(as_text=True))

    def test_csrf_blocks_forged_post(self):
        r = self.c.post("/reset", data={}, follow_redirects=True)
        self.assertIn("session expired", r.get_data(as_text=True))

    def test_delete_and_reset(self):
        self.post("/sample/auth_bruteforce.log")
        uid = database.get_uploads()[0]["id"]
        self.post("/upload/%d/delete" % uid)
        self.assertEqual(database.get_stats()["total_events"], 0)
        self.post("/sample/auth_bruteforce.log")
        self.post("/reset")
        self.assertEqual(database.get_stats()["uploads"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
