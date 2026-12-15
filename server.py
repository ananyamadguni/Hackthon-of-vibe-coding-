import base64
import contextlib
import hashlib
import json
import mimetypes
import os
import secrets
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
DATA_DIR = os.path.join(BASE_DIR, "data")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
DB_PATH = os.path.join(DATA_DIR, "suppliers.db")

os.makedirs(STATIC_DIR, exist_ok=True)
os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(UPLOAD_DIR, exist_ok=True)

DB_LOCK = threading.Lock()

CATS = ["Raw Materials", "Spare Parts", "Electronics", "Logistics", "Packaging", "Tooling"]
LOCS = ["Pune", "Chennai", "Bengaluru", "Gurugram", "Aurangabad", "Hosur", "Ahmedabad", "Coimbatore"]
NA = ["Apex", "Bharat", "Crest", "Delta", "Eagle", "Forge", "Granite", "Helix", "Indus", "Jupiter", "Kinetic", "Lumen", "Metro", "Nova", "Orbit", "Prime"]
NB = ["Metals", "Components", "Electronics", "Auto Parts", "Polymers", "Castings", "Fasteners", "Systems", "Industries", "Tooling"]
DK = [("gst", "GST registration"), ("lic", "Business licence"), ("cert", "Quality certification (IATF/ISO)")]
DOC_STATUSES = ["Missing", "Submitted", "Under Review", "Verified", "Rejected", "Expired"]
TODAY = "2026-12-15"


def hash_password(password: str) -> str:
    return hashlib.sha256(("sip_salt_2026:" + password).encode("utf-8")).hexdigest()


@contextlib.contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def clamp(v: int, a: int, b: int) -> int:
    return max(a, min(b, v))


def risk_of(supplier: dict, docs: dict) -> dict:
    F = []
    P = []
    hard = False
    for k, n in DK:
        st = docs[k]["st"]
        if st in ("Missing", "Expired", "Rejected"):
            hard = True
            F.append({"n": f"{n} {st.lower()}", "p": 14 if k == "cert" else 10})
        elif st != "Verified":
            F.append({"n": f"{n} not yet verified", "p": 4})

    dp = round((100 - supplier["delivery"]) * 0.25)
    if dp >= 5:
        F.append({"n": "Delivery performance", "p": dp})
    else:
        P.append({"n": "Strong delivery"})

    qp = round((100 - supplier["quality"]) * 0.15)
    if qp >= 4:
        F.append({"n": "Quality rating", "p": qp})
    else:
        P.append({"n": "Good quality rating"})

    complaints = supplier["complaints"]
    if complaints > 0:
        cp = min(25, complaints * 3 + (6 if complaints >= 3 else 0))
        F.append({"n": "Repeated quality complaints" if complaints >= 3 else "Quality complaints", "p": cp})
    else:
        P.append({"n": "No quality complaints"})

    fp = round((100 - supplier["fin"]) * 0.2)
    if fp >= 5:
        F.append({"n": "Financial stability", "p": fp})
    else:
        P.append({"n": "Financially stable"})

    cm = round((100 - supplier["comp"]) * 0.2)
    if cm >= 5:
        F.append({"n": "Compliance status", "p": cm})
    else:
        P.append({"n": "Meets compliance standards"})

    if all(docs[k]["st"] == "Verified" for k, _ in DK):
        P.append({"n": "Complete documentation"})

    score = clamp(sum(f["p"] for f in F) - (5 if len(P) >= 4 else 0), 0, 100)
    band = "Low" if score < 34 else ("Medium" if score < 67 else "High")
    if hard:
        band = "High"
    return {"score": score, "band": band, "hard": hard}


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            department TEXT NOT NULL DEFAULT 'Procurement',
            status TEXT NOT NULL DEFAULT 'Active',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS otp_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            code TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS suppliers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            reg TEXT NOT NULL,
            cat TEXT NOT NULL,
            loc TEXT NOT NULL,
            email TEXT NOT NULL,
            person TEXT DEFAULT '',
            phone TEXT DEFAULT '',
            addr TEXT DEFAULT '',
            years INTEGER DEFAULT 5,
            emp INTEGER DEFAULT 50,
            description TEXT DEFAULT '',
            delivery INTEGER NOT NULL,
            quality INTEGER NOT NULL,
            complaints INTEGER NOT NULL,
            fin INTEGER NOT NULL,
            comp INTEGER NOT NULL,
            assessed INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL DEFAULT 'Pending',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            supplier_id INTEGER NOT NULL,
            doc_key TEXT NOT NULL,
            status TEXT NOT NULL,
            uploaded_at TEXT DEFAULT '',
            expires_at TEXT DEFAULT '',
            file_name TEXT DEFAULT '',
            mime_type TEXT DEFAULT '',
            file_size INTEGER DEFAULT 0,
            stored_path TEXT DEFAULT '',
            UNIQUE(supplier_id, doc_key),
            FOREIGN KEY(supplier_id) REFERENCES suppliers(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            supplier_id INTEGER NOT NULL,
            decision TEXT NOT NULL,
            decided_by TEXT NOT NULL,
            decided_at TEXT NOT NULL,
            remarks TEXT DEFAULT '',
            FOREIGN KEY(supplier_id) REFERENCES suppliers(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS risk_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            supplier_id INTEGER NOT NULL,
            score INTEGER NOT NULL,
            band TEXT NOT NULL,
            trigger_event TEXT NOT NULL,
            recorded_at TEXT NOT NULL,
            FOREIGN KEY(supplier_id) REFERENCES suppliers(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL
        );
        """
    )


def seed_database(conn: sqlite3.Connection, force: bool = False) -> None:
    cur = conn.cursor()
    if not force:
        count = cur.execute("SELECT COUNT(*) FROM suppliers").fetchone()[0]
        if count > 0:
            return

    cur.executescript(
        """
        DELETE FROM sessions;
        DELETE FROM audit_logs;
        DELETE FROM risk_history;
        DELETE FROM decisions;
        DELETE FROM documents;
        DELETE FROM suppliers;
        DELETE FROM users;
        DELETE FROM sqlite_sequence;
        """
    )

    demo_pw = hash_password("demo1234")
    seed_users = [
        ("Elena Vance", "e.vance@auberge-auto.com", demo_pw, "manager", "Global Direct Procurement", "Active", "2026-01-08 09:00"),
        ("Marcus Thorne", "m.thorne@auberge-auto.com", demo_pw, "admin", "Supply Chain Governance", "Active", "2026-01-09 09:00"),
        ("A. Kapoor", "admin@company.com", demo_pw, "admin", "Enterprise Risk & Governance", "Active", "2026-01-10 09:00"),
        ("R. Mehta", "manager@company.com", demo_pw, "manager", "Strategic Sourcing", "Active", "2026-01-12 09:30"),
        ("S. Iyer", "s.iyer@company.com", demo_pw, "manager", "Vendor Quality & Operations", "Active", "2026-02-01 10:15"),
        ("N. Verma", "auditor@company.com", demo_pw, "auditor", "Internal Compliance", "Active", "2026-03-04 11:00"),
    ]
    cur.executemany(
        "INSERT INTO users(name, email, password_hash, role, department, status, created_at) VALUES(?,?,?,?,?,?,?)",
        seed_users,
    )

    state = {"x": 11}

    def rand() -> float:
        state["x"] = (state["x"] * 16807) % 2147483647
        return state["x"] / 2147483647

    def pk(arr):
        return arr[int(rand() * len(arr))]

    def ri(a: int, b: int) -> int:
        return a + int(rand() * (b - a + 1))

    seeded_suppliers = []
    months = ["2026-07-15", "2026-08-15", "2026-09-15", "2026-10-15", "2026-11-15", "2026-12-15"]

    for i in range(200):
        docs = {}
        for k, _ in DK:
            r = rand()
            st = (
                "Verified"
                if r < 0.68
                else "Under Review"
                if r < 0.78
                else "Submitted"
                if r < 0.86
                else "Missing"
                if r < 0.91
                else "Expired"
                if r < 0.96
                else "Rejected"
            )
            up = "" if st == "Missing" else f"2026-{ri(1, 11):02d}-{ri(1, 28):02d}"
            exp = (
                ""
                if st == "Missing"
                else (f"2026-0{ri(1, 9)}-15" if st == "Expired" else f"202{ri(7, 9)}-0{ri(1, 9)}-15")
            )
            fname = "" if st == "Missing" else f"{k}_supplier_{i+1}.pdf"
            docs[k] = {"st": st, "up": up, "exp": exp, "file_name": fname}

        good = rand() > 0.3
        name = f"{NA[i % 16]} {NB[(i * 7 + (i // 16)) % 10]} {'Ltd' if i >= 100 else 'Pvt Ltd'}"
        reg = f"U{ri(10000, 99999)}MH{ri(2001, 2020)}PTC{ri(100000, 999999)}"
        cat = pk(CATS)
        loc = pk(LOCS)
        email = f"contact@supplier{i+1}.in"
        delivery = ri(80, 99) if good else ri(45, 90)
        quality = ri(78, 98) if good else ri(40, 88)
        complaints = pk([0, 0, 0, 1]) if good else pk([1, 2, 3, 4, 5])
        fin = ri(70, 98) if good else ri(35, 85)
        comp = ri(75, 99) if good else ri(45, 90)

        all_v = all(docs[k]["st"] == "Verified" for k, _ in DK)
        r_stat = rand()
        status = (
            "Approved"
            if all_v and r_stat < 0.6
            else "Rejected"
            if r_stat > 0.93
            else "Docs Requested"
            if r_stat > 0.88
            else "Pending"
        )

        cur.execute(
            """
            INSERT INTO suppliers(
                name, reg, cat, loc, email, person, phone, addr, years, emp, description,
                delivery, quality, complaints, fin, comp, assessed, status, created_at
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                name,
                reg,
                cat,
                loc,
                email,
                pk(["V. Kulkarni", "P. Nair", "K. Sharma", "M. Joshi", "D. Rao"]),
                f"+91 98{ri(10000000, 99999999)}",
                f"Industrial Estate Phase {ri(1, 4)}, {loc}",
                ri(3, 28),
                ri(25, 650),
                f"{cat} manufacturing and supply partner based in {loc}.",
                delivery,
                quality,
                complaints,
                fin,
                comp,
                1,
                status,
                "2026-06-01 09:00",
            ),
        )
        sid = cur.lastrowid

        for k, _ in DK:
            d = docs[k]
            cur.execute(
                """
                INSERT INTO documents(supplier_id, doc_key, status, uploaded_at, expires_at, file_name, mime_type, file_size, stored_path)
                VALUES(?,?,?,?,?,?,?,?,?)
                """,
                (sid, k, d["st"], d["up"], d["exp"], d["file_name"], "application/pdf" if d["file_name"] else "", 42800 if d["file_name"] else 0, ""),
            )

        if status != "Pending":
            dec_by = pk(["R. Mehta", "S. Iyer"])
            dec_at = f"2026-1{ri(0, 1)}-{ri(1, 28):02d} 11:20"
            cur.execute(
                "INSERT INTO decisions(supplier_id, decision, decided_by, decided_at, remarks) VALUES(?,?,?,?,?)",
                (sid, status, dec_by, dec_at, "Seeded decision"),
            )

        sup_dict = {
            "delivery": delivery,
            "quality": quality,
            "complaints": complaints,
            "fin": fin,
            "comp": comp,
        }
        cur_risk = risk_of(sup_dict, docs)
        base_score = cur_risk["score"]

        # Seed 6 monthly snapshots leading to current score
        for m_idx, m_date in enumerate(months):
            if m_idx == len(months) - 1:
                m_score = base_score
                m_band = cur_risk["band"]
                trig = "Baseline Q4 review"
            else:
                delta = ri(-9, 11)
                m_score = clamp(base_score + delta, 2, 96)
                m_band = "Low" if m_score < 34 else ("Medium" if m_score < 67 else "High")
                if cur_risk["hard"] and m_idx >= 4:
                    m_band = "High"
                trig = [
                    "Onboarding baseline",
                    "Monthly KPI sync",
                    "Document audit",
                    "Quality & delivery check",
                    "Pre-renewal screening",
                ][m_idx]
            cur.execute(
                "INSERT INTO risk_history(supplier_id, score, band, trigger_event, recorded_at) VALUES(?,?,?,?,?)",
                (sid, m_score, m_band, trig, m_date + " 10:00"),
            )

        if i < 6:
            seeded_suppliers.append((i, name))

    for i, sname in seeded_suppliers:
        who = pk(["R. Mehta", "S. Iyer"])
        verb = [
            "registered " + sname,
            "document updated for " + sname,
            "assessed " + sname,
            "approved " + sname,
            "registered " + sname,
            "document updated for " + sname,
        ][i]
        cur.execute(
            "INSERT INTO audit_logs(ts, actor, action) VALUES(?,?,?)",
            ((datetime(2026, 12, 15, 9, 0) - timedelta(hours=i * 3)).strftime("%Y-%m-%d %H:%M"), who, verb),
        )

    conn.commit()


def format_supplier(row: sqlite3.Row, docs_rows, dec_rows, hist_rows) -> dict:
    docs = {}
    for dr in docs_rows:
        docs[dr["doc_key"]] = {
            "st": dr["status"],
            "up": dr["uploaded_at"] or "",
            "exp": dr["expires_at"] or "",
            "fileName": dr["file_name"] or "",
            "mimeType": dr["mime_type"] or "",
            "fileSize": dr["file_size"] or 0,
            "hasFile": bool(dr["stored_path"] and os.path.exists(dr["stored_path"])),
        }
    return {
        "id": row["id"],
        "name": row["name"],
        "reg": row["reg"],
        "cat": row["cat"],
        "loc": row["loc"],
        "email": row["email"],
        "person": row["person"] or "",
        "phone": row["phone"] or "",
        "addr": row["addr"] or "",
        "years": row["years"] or 5,
        "emp": row["emp"] or 50,
        "desc": row["description"] or "",
        "docs": docs,
        "delivery": row["delivery"],
        "quality": row["quality"],
        "complaints": row["complaints"],
        "fin": row["fin"],
        "comp": row["comp"],
        "assessed": bool(row["assessed"]),
        "status": row["status"],
        "hist": [
            {"d": d["decision"], "by": d["decided_by"], "t": d["decided_at"], "rem": d["remarks"]}
            for d in dec_rows
        ],
        "trend": [
            {"score": h["score"], "band": h["band"], "event": h["trigger_event"], "at": h["recorded_at"]}
            for h in hist_rows
        ],
    }


def fetch_all_suppliers(conn: sqlite3.Connection) -> list:
    sups = conn.execute("SELECT * FROM suppliers ORDER BY id ASC").fetchall()
    docs_all = conn.execute("SELECT * FROM documents").fetchall()
    decs_all = conn.execute("SELECT * FROM decisions ORDER BY id ASC").fetchall()
    hist_all = conn.execute("SELECT * FROM risk_history ORDER BY id ASC").fetchall()

    docs_map = {}
    for d in docs_all:
        docs_map.setdefault(d["supplier_id"], []).append(d)
    decs_map = {}
    for d in decs_all:
        decs_map.setdefault(d["supplier_id"], []).append(d)
    hist_map = {}
    for h in hist_all:
        hist_map.setdefault(h["supplier_id"], []).append(h)

    return [
        format_supplier(s, docs_map.get(s["id"], []), decs_map.get(s["id"], []), hist_map.get(s["id"], []))
        for s in sups
    ]


def fetch_supplier_by_id(conn: sqlite3.Connection, sid: int):
    row = conn.execute("SELECT * FROM suppliers WHERE id = ?", (sid,)).fetchone()
    if not row:
        return None
    docs = conn.execute("SELECT * FROM documents WHERE supplier_id = ?", (sid,)).fetchall()
    decs = conn.execute("SELECT * FROM decisions WHERE supplier_id = ? ORDER BY id ASC", (sid,)).fetchall()
    hist = conn.execute("SELECT * FROM risk_history WHERE supplier_id = ? ORDER BY id ASC", (sid,)).fetchall()
    return format_supplier(row, docs, decs, hist)


def add_log(conn: sqlite3.Connection, actor: str, action: str) -> dict:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M")
    conn.execute("INSERT INTO audit_logs(ts, actor, action) VALUES(?,?,?)", (ts, actor, action))
    return {"t": ts, "who": actor, "txt": action}


def record_risk_snapshot(conn: sqlite3.Connection, sid: int, trigger_event: str) -> None:
    sup = fetch_supplier_by_id(conn, sid)
    if not sup:
        return
    r = risk_of(sup, sup["docs"])
    ts = datetime.now().strftime("%Y-%m-%d %H:%M")
    conn.execute(
        "INSERT INTO risk_history(supplier_id, score, band, trigger_event, recorded_at) VALUES(?,?,?,?,?)",
        (sid, r["score"], r["band"], trigger_event, ts),
    )


def compute_public_summary(conn: sqlite3.Connection) -> dict:
    sups = fetch_all_suppliers(conn)
    total = len(sups)
    approved = sum(1 for s in sups if s["status"] == "Approved")
    high = sum(1 for s in sups if risk_of(s, s["docs"])["band"] == "High")
    avg_score = round(sum(risk_of(s, s["docs"])["score"] for s in sups) / total) if total else 0
    return {"total": total, "approved": approved, "high": high, "avgScore": avg_score}


class AppHandler(BaseHTTPRequestHandler):
    server_version = "SupplierIntel/2.0"

    def log_message(self, format, *args):
        pass

    def _send_json(self, status: int, data, extra_headers=None):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def _get_token(self) -> str:
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:].strip()
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("sip_token="):
                return part.split("=", 1)[1]
        return ""

    def _current_user(self, conn: sqlite3.Connection):
        token = self._get_token()
        if not token:
            return None
        row = conn.execute(
            """
            SELECT u.id, u.name, u.email, u.role, u.department, u.status
            FROM sessions s JOIN users u ON s.user_id = u.id
            WHERE s.token = ?
            """,
            (token,),
        ).fetchone()
        if not row or row["status"] != "Active":
            return None
        return dict(row)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/" or path == "/index.html":
            index_path = os.path.join(STATIC_DIR, "index.html")
            if os.path.exists(index_path):
                with open(index_path, "rb") as f:
                    data = f.read()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_error(HTTPStatus.NOT_FOUND, "index.html not found")
            return

        if path == "/api/health":
            self._send_json(200, {"ok": True, "mode": "sqlite"})
            return

        if path == "/api/bootstrap":
            with DB_LOCK, get_conn() as conn:
                user = self._current_user(conn)
                summary = compute_public_summary(conn)
                if not user:
                    self._send_json(200, {"user": None, "summary": summary})
                    return
                sups = fetch_all_suppliers(conn)
                logs = [
                    {"t": r["ts"], "who": r["actor"], "txt": r["action"]}
                    for r in conn.execute("SELECT ts, actor, action FROM audit_logs ORDER BY id DESC LIMIT 200").fetchall()
                ]
                users = []
                if user["role"] == "admin":
                    users = [
                        dict(r)
                        for r in conn.execute(
                            "SELECT id, name, email, role, department, status, created_at FROM users ORDER BY id ASC"
                        ).fetchall()
                    ]
                self._send_json(200, {"user": user, "summary": summary, "suppliers": sups, "logs": logs, "users": users})
            return

        if path == "/api/users":
            with DB_LOCK, get_conn() as conn:
                user = self._current_user(conn)
                if not user or user["role"] != "admin":
                    self._send_json(403, {"error": "Administrator access required"})
                    return
                users = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT id, name, email, role, department, status, created_at FROM users ORDER BY id ASC"
                    ).fetchall()
                ]
                self._send_json(200, {"users": users})
            return

        # Serve document file preview/download: /api/suppliers/<id>/documents/<doc_key>/file
        if path.startswith("/api/suppliers/") and path.endswith("/file"):
            parts = path.strip("/").split("/")
            if len(parts) == 6 and parts[0] == "api" and parts[1] == "suppliers" and parts[3] == "documents":
                sid = int(parts[2])
                doc_key = parts[4]
                qs = parse_qs(parsed.query)
                download = qs.get("download", ["0"])[0] == "1"
                with DB_LOCK, get_conn() as conn:
                    user = self._current_user(conn)
                    if not user:
                        self._send_json(401, {"error": "Unauthorized"})
                        return
                    doc = conn.execute(
                        "SELECT * FROM documents WHERE supplier_id = ? AND doc_key = ?", (sid, doc_key)
                    ).fetchone()
                    sup = conn.execute("SELECT name, reg FROM suppliers WHERE id = ?", (sid,)).fetchone()
                    if not doc or not sup:
                        self._send_json(404, {"error": "Document not found"})
                        return
                    if doc["stored_path"] and os.path.exists(doc["stored_path"]):
                        with open(doc["stored_path"], "rb") as f:
                            blob = f.read()
                        mime = doc["mime_type"] or mimetypes.guess_type(doc["file_name"])[0] or "application/octet-stream"
                        self.send_response(200)
                        self.send_header("Content-Type", mime)
                        self.send_header("Content-Length", str(len(blob)))
                        disp = "attachment" if download else "inline"
                        self.send_header("Content-Disposition", f'{disp}; filename="{doc["file_name"]}"')
                        self.end_headers()
                        self.wfile.write(blob)
                        return
                    # Seeded placeholder verification document preview (HTML certificate)
                    doc_title = dict(DK).get(doc_key, doc_key.upper())
                    html = f"""<!doctype html><html><head><meta charset="utf-8"><style>
                    body{{font-family:Georgia,serif;background:#f9f7f2;color:#292820;padding:32px;margin:0}}
                    .cert{{border:2px solid #9C8057;border-radius:10px;padding:28px;background:#fff}}
                    h2{{margin:0 0 8px;color:#9C8057}} .m{{font-family:system-ui,sans-serif;font-size:13px;color:#555}}
                    .row{{margin:10px 0;padding:8px 0;border-bottom:1px solid #eee;font-family:system-ui,sans-serif;font-size:14px}}
                    </style></head><body><div class="cert">
                    <h2>{doc_title}</h2>
                    <p class="m">Digital Verification Record · Supplier Intelligence Platform</p>
                    <div class="row"><strong>Supplier:</strong> {sup['name']} ({sup['reg']})</div>
                    <div class="row"><strong>Document File:</strong> {doc['file_name'] or 'No file attached'}</div>
                    <div class="row"><strong>Verification Status:</strong> {doc['status']}</div>
                    <div class="row"><strong>Uploaded:</strong> {doc['uploaded_at'] or 'N/A'} &nbsp;|&nbsp; <strong>Expires:</strong> {doc['expires_at'] or 'N/A'}</div>
                    <p class="m" style="margin-top:16px">Upload a new PDF, image, or text file to replace this seeded verification record with stored binary bytes.</p>
                    </div></body></html>""".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html)))
                    self.end_headers()
                    self.wfile.write(html)
                    return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/auth/request-otp":
            body = self._read_json()
            email = (body.get("email") or "").strip().lower()
            password = body.get("password")
            check_pw = bool(body.get("checkPassword"))
            with DB_LOCK, get_conn() as conn:
                user = conn.execute("SELECT * FROM users WHERE lower(email) = ?", (email,)).fetchone()
                if not user:
                    self._send_json(404, {"error": "No account found for this email"})
                    return
                if user["status"] != "Active":
                    self._send_json(403, {"error": "Account is suspended or inactive"})
                    return
                if check_pw and (not password or user["password_hash"] != hash_password(password)):
                    self._send_json(401, {"error": "Invalid password"})
                    return
                conn.execute("UPDATE otp_codes SET used = 1 WHERE lower(email) = ? AND used = 0", (email,))
                code = str(secrets.randbelow(900000) + 100000)
                now = datetime.now()
                exp = (now + timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
                conn.execute(
                    "INSERT INTO otp_codes(email, code, expires_at, used, created_at) VALUES(?,?,?,?,?)",
                    (email, code, exp, 0, now.strftime("%Y-%m-%d %H:%M:%S")),
                )
                add_log(conn, user["name"], "requested OTP verification code")
                conn.commit()
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "email": user["email"],
                        "expiresInSeconds": 300,
                        "demoOtp": code,
                        "channel": "Email & Authenticator",
                    },
                )
            return

        if path == "/api/auth/login":
            body = self._read_json()
            demo_role = body.get("demoRole")
            auth_mode = body.get("authMode") or ("demo" if demo_role else "password")
            email = (body.get("email") or "").strip().lower()
            password = body.get("password") or ""
            otp = (body.get("otp") or "").strip()

            with DB_LOCK, get_conn() as conn:
                if demo_role in ("manager", "admin"):
                    target_email = "admin@company.com" if demo_role == "admin" else "manager@company.com"
                    user = conn.execute("SELECT * FROM users WHERE email = ?", (target_email,)).fetchone()
                else:
                    user = conn.execute("SELECT * FROM users WHERE lower(email) = ?", (email,)).fetchone()
                    if not user:
                        self._send_json(401, {"error": "Invalid email or credentials"})
                        return
                    if auth_mode in ("password", "password_otp"):
                        if user["password_hash"] != hash_password(password):
                            self._send_json(401, {"error": "Invalid email or password"})
                            return
                    if auth_mode in ("email_otp", "password_otp"):
                        if not otp or len(otp) != 6:
                            self._send_json(401, {"error": "Enter the 6-digit OTP code"})
                            return
                        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        otp_row = conn.execute(
                            """
                            SELECT * FROM otp_codes
                            WHERE lower(email) = ? AND code = ? AND used = 0 AND expires_at >= ?
                            ORDER BY id DESC LIMIT 1
                            """,
                            (email, otp, now_str),
                        ).fetchone()
                        if not otp_row:
                            self._send_json(401, {"error": "Invalid or expired OTP code"})
                            return
                        conn.execute("UPDATE otp_codes SET used = 1 WHERE id = ?", (otp_row["id"],))
                if not user or user["status"] != "Active":
                    self._send_json(403, {"error": "Account is suspended or inactive"})
                    return

                token = uuid.uuid4().hex
                conn.execute(
                    "INSERT INTO sessions(token, user_id, created_at) VALUES(?,?,?)",
                    (token, user["id"], datetime.now().strftime("%Y-%m-%d %H:%M")),
                )
                add_log(conn, user["name"], f"signed in ({auth_mode})")
                conn.commit()
                u_obj = {
                    "id": user["id"],
                    "name": user["name"],
                    "email": user["email"],
                    "role": user["role"],
                    "department": user["department"],
                }
                self._send_json(
                    200,
                    {"user": u_obj, "token": token},
                    extra_headers={"Set-Cookie": f"sip_token={token}; Path=/; HttpOnly; SameSite=Lax"},
                )
            return

        if path == "/api/auth/logout":
            token = self._get_token()
            with DB_LOCK, get_conn() as conn:
                user = self._current_user(conn)
                if token:
                    conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
                if user:
                    add_log(conn, user["name"], "signed out")
                conn.commit()
            self._send_json(200, {"ok": True}, extra_headers={"Set-Cookie": "sip_token=; Path=/; Max-Age=0"})
            return

        if path == "/api/suppliers":
            body = self._read_json()
            with DB_LOCK, get_conn() as conn:
                user = self._current_user(conn)
                if not user:
                    self._send_json(401, {"error": "Unauthorized"})
                    return
                name = (body.get("name") or "").strip()
                reg = (body.get("regno") or body.get("reg") or "").strip()
                cat = (body.get("cat") or "").strip()
                loc = (body.get("loc") or "").strip()
                email = (body.get("email") or "").strip()
                if not all([name, reg, cat, loc, email]):
                    self._send_json(400, {"error": "Missing required registration fields"})
                    return

                cur = conn.cursor()
                cur.execute(
                    """
                    INSERT INTO suppliers(
                        name, reg, cat, loc, email, person, phone, addr, years, emp, description,
                        delivery, quality, complaints, fin, comp, assessed, status, created_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?, 50,50,0,50,50, 0, 'Pending', ?)
                    """,
                    (
                        name,
                        reg,
                        cat,
                        loc,
                        email,
                        body.get("person", ""),
                        body.get("phone", ""),
                        body.get("addr", ""),
                        int(body.get("years") or 5),
                        int(body.get("emp") or 50),
                        body.get("desc", ""),
                        datetime.now().strftime("%Y-%m-%d %H:%M"),
                    ),
                )
                sid = cur.lastrowid
                for k, _ in DK:
                    submitted = bool(body.get("d" + k))
                    st = "Submitted" if submitted else "Missing"
                    up = TODAY if submitted else ""
                    exp = "2028-12-15" if submitted else ""
                    cur.execute(
                        "INSERT INTO documents(supplier_id, doc_key, status, uploaded_at, expires_at) VALUES(?,?,?,?,?)",
                        (sid, k, st, up, exp),
                    )
                record_risk_snapshot(conn, sid, "Supplier registered")
                add_log(conn, user["name"], f"registered {name}")
                conn.commit()
                sup = fetch_supplier_by_id(conn, sid)
                self._send_json(201, {"supplier": sup})
            return

        if path.startswith("/api/suppliers/") and "/documents/" in path and path.endswith("/upload"):
            parts = path.strip("/").split("/")
            sid = int(parts[2])
            doc_key = parts[4]
            body = self._read_json()
            fname = os.path.basename(body.get("fileName") or "document.bin")
            mime = body.get("mimeType") or "application/octet-stream"
            b64 = body.get("fileData") or ""
            if "," in b64:
                b64 = b64.split(",", 1)[1]
            raw = base64.b64decode(b64) if b64 else b""
            if len(raw) > 8 * 1024 * 1024:
                self._send_json(400, {"error": "File exceeds 8 MB limit"})
                return
            with DB_LOCK, get_conn() as conn:
                user = self._current_user(conn)
                if not user:
                    self._send_json(401, {"error": "Unauthorized"})
                    return
                sup = conn.execute("SELECT name FROM suppliers WHERE id = ?", (sid,)).fetchone()
                if not sup or doc_key not in dict(DK):
                    self._send_json(404, {"error": "Supplier or document key not found"})
                    return
                safe_name = f"sup_{sid}_{doc_key}_{uuid.uuid4().hex[:8]}_{fname}"
                stored_path = os.path.join(UPLOAD_DIR, safe_name)
                with open(stored_path, "wb") as f:
                    f.write(raw)
                conn.execute(
                    """
                    UPDATE documents
                    SET status = 'Submitted', uploaded_at = ?, expires_at = '2028-12-15',
                        file_name = ?, mime_type = ?, file_size = ?, stored_path = ?
                    WHERE supplier_id = ? AND doc_key = ?
                    """,
                    (TODAY, fname, mime, len(raw), stored_path, sid, doc_key),
                )
                record_risk_snapshot(conn, sid, f"Uploaded {doc_key.upper()} ({fname})")
                add_log(conn, user["name"], f"uploaded {fname} for {sup['name']}")
                conn.commit()
                self._send_json(200, {"supplier": fetch_supplier_by_id(conn, sid)})
            return

        if path.startswith("/api/suppliers/") and path.endswith("/decisions"):
            parts = path.strip("/").split("/")
            sid = int(parts[2])
            body = self._read_json()
            decision = body.get("decision")
            remarks = (body.get("remarks") or "").strip()
            if decision not in ("Approved", "Rejected", "Docs Requested"):
                self._send_json(400, {"error": "Invalid decision"})
                return
            with DB_LOCK, get_conn() as conn:
                user = self._current_user(conn)
                if not user:
                    self._send_json(401, {"error": "Unauthorized"})
                    return
                sup = fetch_supplier_by_id(conn, sid)
                if not sup:
                    self._send_json(404, {"error": "Supplier not found"})
                    return
                r = risk_of(sup, sup["docs"])
                if r["band"] == "High" and not remarks:
                    self._send_json(400, {"error": "Remarks are required for high-risk suppliers."})
                    return
                now_str = f"{TODAY} {datetime.now().strftime('%H:%M')}"
                conn.execute("UPDATE suppliers SET status = ? WHERE id = ?", (decision, sid))
                conn.execute(
                    "INSERT INTO decisions(supplier_id, decision, decided_by, decided_at, remarks) VALUES(?,?,?,?,?)",
                    (sid, decision, user["name"], now_str, remarks),
                )
                record_risk_snapshot(conn, sid, f"Decision: {decision} by {user['name']}")
                add_log(conn, user["name"], f"{decision.lower()} {sup['name']}")
                conn.commit()
                self._send_json(200, {"supplier": fetch_supplier_by_id(conn, sid)})
            return

        if path == "/api/users":
            body = self._read_json()
            with DB_LOCK, get_conn() as conn:
                user = self._current_user(conn)
                if not user or user["role"] != "admin":
                    self._send_json(403, {"error": "Administrator access required"})
                    return
                name = (body.get("name") or "").strip()
                email = (body.get("email") or "").strip().lower()
                role = body.get("role") or "manager"
                dept = (body.get("department") or "Procurement").strip()
                pw = body.get("password") or "demo1234"
                if not name or not email or role not in ("admin", "manager", "auditor"):
                    self._send_json(400, {"error": "Valid name, email and role required"})
                    return
                exists = conn.execute("SELECT id FROM users WHERE lower(email) = ?", (email,)).fetchone()
                if exists:
                    self._send_json(409, {"error": "User with this email already exists"})
                    return
                cur = conn.cursor()
                cur.execute(
                    "INSERT INTO users(name, email, password_hash, role, department, status, created_at) VALUES(?,?,?,?,?,?,?)",
                    (name, email, hash_password(pw), role, dept, "Active", datetime.now().strftime("%Y-%m-%d %H:%M")),
                )
                add_log(conn, user["name"], f"created user {name} ({role})")
                conn.commit()
                users = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT id, name, email, role, department, status, created_at FROM users ORDER BY id ASC"
                    ).fetchall()
                ]
                self._send_json(201, {"users": users})
            return

        if path == "/api/admin/reset":
            with DB_LOCK, get_conn() as conn:
                user = self._current_user(conn)
                if not user or user["role"] != "admin":
                    self._send_json(403, {"error": "Administrator access required"})
                    return
                seed_database(conn, force=True)
                self._send_json(200, {"ok": True})
            return

        self._send_json(404, {"error": "Not found"})

    def do_PUT(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path.startswith("/api/suppliers/") and path.endswith("/assess"):
            parts = path.strip("/").split("/")
            sid = int(parts[2])
            body = self._read_json()
            with DB_LOCK, get_conn() as conn:
                user = self._current_user(conn)
                if not user:
                    self._send_json(401, {"error": "Unauthorized"})
                    return
                sup = conn.execute("SELECT name FROM suppliers WHERE id = ?", (sid,)).fetchone()
                if not sup:
                    self._send_json(404, {"error": "Supplier not found"})
                    return
                conn.execute(
                    """
                    UPDATE suppliers
                    SET delivery = ?, quality = ?, complaints = ?, fin = ?, comp = ?, assessed = 1
                    WHERE id = ?
                    """,
                    (
                        clamp(int(body.get("delivery", 50)), 0, 100),
                        clamp(int(body.get("quality", 50)), 0, 100),
                        clamp(int(body.get("complaints", 0)), 0, 10),
                        clamp(int(body.get("fin", 50)), 0, 100),
                        clamp(int(body.get("comp", 50)), 0, 100),
                        sid,
                    ),
                )
                record_risk_snapshot(conn, sid, f"Assessment updated by {user['name']}")
                add_log(conn, user["name"], f"assessed {sup['name']}")
                conn.commit()
                self._send_json(200, {"supplier": fetch_supplier_by_id(conn, sid)})
            return

        if path.startswith("/api/suppliers/") and "/documents/" in path and path.endswith("/status"):
            parts = path.strip("/").split("/")
            sid = int(parts[2])
            doc_key = parts[4]
            body = self._read_json()
            st = body.get("status")
            if st not in DOC_STATUSES or doc_key not in dict(DK):
                self._send_json(400, {"error": "Invalid document status or key"})
                return
            with DB_LOCK, get_conn() as conn:
                user = self._current_user(conn)
                if not user:
                    self._send_json(401, {"error": "Unauthorized"})
                    return
                sup = conn.execute("SELECT name FROM suppliers WHERE id = ?", (sid,)).fetchone()
                doc = conn.execute("SELECT * FROM documents WHERE supplier_id = ? AND doc_key = ?", (sid, doc_key)).fetchone()
                if not sup or not doc:
                    self._send_json(404, {"error": "Document not found"})
                    return
                exp = doc["expires_at"] or ("2028-12-15" if st == "Verified" else "")
                conn.execute(
                    "UPDATE documents SET status = ?, expires_at = ? WHERE supplier_id = ? AND doc_key = ?",
                    (st, exp, sid, doc_key),
                )
                record_risk_snapshot(conn, sid, f"{doc_key.upper()} marked {st}")
                add_log(conn, user["name"], f"updated {doc_key.upper()} to {st} for {sup['name']}")
                conn.commit()
                self._send_json(200, {"supplier": fetch_supplier_by_id(conn, sid)})
            return

        if path.startswith("/api/users/"):
            uid = int(path.strip("/").split("/")[2])
            body = self._read_json()
            with DB_LOCK, get_conn() as conn:
                user = self._current_user(conn)
                if not user or user["role"] != "admin":
                    self._send_json(403, {"error": "Administrator access required"})
                    return
                target = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
                if not target:
                    self._send_json(404, {"error": "User not found"})
                    return
                role = body.get("role", target["role"])
                status = body.get("status", target["status"])
                dept = body.get("department", target["department"])
                name = body.get("name", target["name"])
                conn.execute(
                    "UPDATE users SET name = ?, role = ?, status = ?, department = ? WHERE id = ?",
                    (name, role, status, dept, uid),
                )
                if body.get("password"):
                    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(body["password"]), uid))
                add_log(conn, user["name"], f"updated user {name} ({role}, {status})")
                conn.commit()
                users = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT id, name, email, role, department, status, created_at FROM users ORDER BY id ASC"
                    ).fetchall()
                ]
                self._send_json(200, {"users": users})
            return

        self._send_json(404, {"error": "Not found"})

    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path.startswith("/api/users/"):
            uid = int(path.strip("/").split("/")[2])
            with DB_LOCK, get_conn() as conn:
                user = self._current_user(conn)
                if not user or user["role"] != "admin":
                    self._send_json(403, {"error": "Administrator access required"})
                    return
                if user["id"] == uid:
                    self._send_json(400, {"error": "Cannot delete your own active admin account"})
                    return
                target = conn.execute("SELECT name FROM users WHERE id = ?", (uid,)).fetchone()
                if not target:
                    self._send_json(404, {"error": "User not found"})
                    return
                conn.execute("DELETE FROM users WHERE id = ?", (uid,))
                add_log(conn, user["name"], f"removed user {target['name']}")
                conn.commit()
                users = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT id, name, email, role, department, status, created_at FROM users ORDER BY id ASC"
                    ).fetchall()
                ]
                self._send_json(200, {"users": users})
            return
        self._send_json(404, {"error": "Not found"})


def main():
    with get_conn() as conn:
        init_schema(conn)
        seed_database(conn, force=False)
    port = int(os.environ.get("PORT", "8765"))
    srv = ThreadingHTTPServer(("127.0.0.1", port), AppHandler)
    print(f"Supplier Intelligence Platform running at http://127.0.0.1:{port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.server_close()


if __name__ == "__main__":
    main()
