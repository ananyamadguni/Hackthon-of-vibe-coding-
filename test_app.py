import base64
import io
import json
import unittest

import server


class FakeSocket:
    def __init__(self, raw_request: bytes):
        self._rfile = io.BytesIO(raw_request)
        self._wfile = io.BytesIO()

    def makefile(self, mode, *args, **kwargs):
        if "r" in mode:
            return self._rfile
        return self._wfile

    def sendall(self, data: bytes):
        self._wfile.write(data)


class SupplierPlatformTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with server.get_conn() as conn:
            server.init_schema(conn)
            server.seed_database(conn, force=True)

    def req(self, method, path, body=None, token=None):
        payload = json.dumps(body).encode("utf-8") if body is not None else b""
        lines = [
            f"{method} {path} HTTP/1.1",
            "Host: 127.0.0.1",
            "Content-Type: application/json",
            f"Content-Length: {len(payload)}",
        ]
        if token:
            lines.append(f"Authorization: Bearer {token}")
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + payload
        sock = FakeSocket(raw)
        server.AppHandler(sock, ("127.0.0.1", 0), None)
        out = sock._wfile.getvalue()
        head, _, body_bytes = out.partition(b"\r\n\r\n")
        status = int(head.split(b"\r\n")[0].split()[1])
        if b"application/json" in head:
            return status, json.loads(body_bytes.decode("utf-8"))
        return status, body_bytes

    def test_01_public_landing_and_bootstrap(self):
        status, html = self.req("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"AUBERGE RiskOS", html)
        self.assertIn(b"intro-stage", html)
        self.assertIn(b"amgDriftRight", html)
        self.assertIn(b"assembly-stage", html)
        self.assertIn(b"headlineJumpHighlight", html)
        self.assertIn(b"slide-vehicle-bar", html)
        self.assertIn(b"type-cluster", html)

        status, data = self.req("GET", "/api/bootstrap")
        self.assertEqual(status, 200)
        self.assertIsNone(data["user"])
        self.assertEqual(data["summary"]["total"], 200)

    def test_02_login_and_supplier_lifecycle(self):
        status, login_res = self.req("POST", "/api/auth/login", {"demoRole": "manager"})
        self.assertEqual(status, 200)
        token = login_res["token"]

        status, created = self.req(
            "POST",
            "/api/suppliers",
            {
                "name": "TurboForge Auto Pvt Ltd",
                "regno": "U29100MH2022PTC999111",
                "cat": "Spare Parts",
                "loc": "Pune",
                "email": "ops@turboforge.in",
                "person": "A. Rao",
                "phone": "+91 9820011223",
                "years": 7,
                "emp": 120,
                "dgst": True,
                "dlic": False,
                "dcert": True,
            },
            token=token,
        )
        self.assertEqual(status, 201)
        sup = created["supplier"]
        sid = sup["id"]
        self.assertEqual(sup["status"], "Pending")
        self.assertFalse(sup["assessed"])
        self.assertEqual(sup["docs"]["lic"]["st"], "Missing")

        status, assessed = self.req(
            "PUT",
            f"/api/suppliers/{sid}/assess",
            {"delivery": 92, "quality": 89, "complaints": 0, "fin": 84, "comp": 95},
            token=token,
        )
        self.assertEqual(status, 200)
        self.assertTrue(assessed["supplier"]["assessed"])
        self.assertGreaterEqual(len(assessed["supplier"]["trend"]), 2)

        sample_bytes = b"GST-CERTIFICATE-TURBOFORGE-2026"
        b64 = base64.b64encode(sample_bytes).decode("ascii")
        status, uploaded = self.req(
            "POST",
            f"/api/suppliers/{sid}/documents/gst/upload",
            {"fileName": "gst_cert.txt", "mimeType": "text/plain", "fileData": f"data:text/plain;base64,{b64}"},
            token=token,
        )
        self.assertEqual(status, 200)
        self.assertTrue(uploaded["supplier"]["docs"]["gst"]["hasFile"])
        self.assertEqual(uploaded["supplier"]["docs"]["gst"]["fileName"], "gst_cert.txt")

        status, file_bytes = self.req("GET", f"/api/suppliers/{sid}/documents/gst/file", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(file_bytes, sample_bytes)

        status, err_dec = self.req(
            "POST",
            f"/api/suppliers/{sid}/decisions",
            {"decision": "Approved", "remarks": ""},
            token=token,
        )
        self.assertEqual(status, 400)

        status, ok_dec = self.req(
            "POST",
            f"/api/suppliers/{sid}/decisions",
            {"decision": "Docs Requested", "remarks": "Please upload business licence."},
            token=token,
        )
        self.assertEqual(status, 200)
        self.assertEqual(ok_dec["supplier"]["status"], "Docs Requested")

        status, forbid = self.req("GET", "/api/users", token=token)
        self.assertEqual(status, 403)

    def test_03_admin_user_management_and_login(self):
        status, adm_login = self.req("POST", "/api/auth/login", {"demoRole": "admin"})
        self.assertEqual(status, 200)
        adm_token = adm_login["token"]

        status, created = self.req(
            "POST",
            "/api/users",
            {
                "name": "K. Deshmukh",
                "email": "k.deshmukh@company.com",
                "role": "manager",
                "department": "EV Powertrain",
                "password": "secret123",
            },
            token=adm_token,
        )
        self.assertEqual(status, 201)
        new_user = [u for u in created["users"] if u["email"] == "k.deshmukh@company.com"][0]

        status, new_login = self.req(
            "POST",
            "/api/auth/login",
            {"email": "k.deshmukh@company.com", "password": "secret123"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(new_login["user"]["name"], "K. Deshmukh")

        status, updated = self.req(
            "PUT",
            f"/api/users/{new_user['id']}",
            {"status": "Suspended"},
            token=adm_token,
        )
        self.assertEqual(status, 200)

        status, deleted = self.req("DELETE", f"/api/users/{new_user['id']}", token=adm_token)
        self.assertEqual(status, 200)
        self.assertFalse(any(u["id"] == new_user["id"] for u in deleted["users"]))

        status, reset_res = self.req("POST", "/api/admin/reset", {}, token=adm_token)
        self.assertEqual(status, 200)
        self.assertTrue(reset_res["ok"])

    def test_04_otp_authentication_modes(self):
        # Reject wrong password before issuing OTP in password_otp check
        status, bad_pw = self.req(
            "POST",
            "/api/auth/request-otp",
            {"email": "manager@company.com", "password": "wrong", "checkPassword": True},
        )
        self.assertEqual(status, 401)

        # Issue OTP for password_otp
        status, otp_res = self.req(
            "POST",
            "/api/auth/request-otp",
            {"email": "manager@company.com", "password": "demo1234", "checkPassword": True},
        )
        self.assertEqual(status, 200)
        code = otp_res["demoOtp"]
        self.assertEqual(len(code), 6)

        # Reject invalid OTP
        status, bad_otp = self.req(
            "POST",
            "/api/auth/login",
            {"authMode": "password_otp", "email": "manager@company.com", "password": "demo1234", "otp": "000000"},
        )
        self.assertEqual(status, 401)

        # Accept valid Password + OTP
        status, ok_2fa = self.req(
            "POST",
            "/api/auth/login",
            {"authMode": "password_otp", "email": "manager@company.com", "password": "demo1234", "otp": code},
        )
        self.assertEqual(status, 200)
        self.assertEqual(ok_2fa["user"]["role"], "manager")

        # OTP cannot be reused
        status, reuse = self.req(
            "POST",
            "/api/auth/login",
            {"authMode": "email_otp", "email": "manager@company.com", "otp": code},
        )
        self.assertEqual(status, 401)

        # Fresh Email-OTP login with AUBERGE RiskOS account
        status, otp2 = self.req("POST", "/api/auth/request-otp", {"email": "e.vance@auberge-auto.com"})
        self.assertEqual(status, 200)
        status, ok_email_otp = self.req(
            "POST",
            "/api/auth/login",
            {"authMode": "email_otp", "email": "e.vance@auberge-auto.com", "otp": otp2["demoOtp"]},
        )
        self.assertEqual(status, 200)
        self.assertEqual(ok_email_otp["user"]["name"], "Elena Vance")


if __name__ == "__main__":
    unittest.main(verbosity=2)
