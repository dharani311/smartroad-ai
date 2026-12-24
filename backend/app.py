import os
import sqlite3
import uuid
from functools import wraps
from flask import Flask, jsonify, request, send_from_directory, session
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "smartroad.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
FRONTEND_PATH = os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "index.html"))

os.makedirs(UPLOAD_DIR, exist_ok=True)

ADMIN_EMAIL = os.environ.get("SMARTROAD_ADMIN_EMAIL", "dharani311248@gmail.com").strip().lower()
ADMIN_PASSWORD = os.environ.get("SMARTROAD_ADMIN_PASSWORD", "Dharani@_2006")

SEVERITY_MAP = {
    "Pothole": "High",
    "Drainage Block": "Medium",
    "Road Crack": "Low",
}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SMARTROAD_SECRET_KEY", "smartroad-dev-secret-change-in-prod")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'citizen'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS complaints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                issue_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                lat REAL NOT NULL,
                lng REAL NOT NULL,
                photo_url TEXT,
                status TEXT NOT NULL DEFAULT 'Pending',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
            """
        )
        admin_hash = generate_password_hash(ADMIN_PASSWORD)
        existing = conn.execute("SELECT id FROM users WHERE email = ?", (ADMIN_EMAIL,)).fetchone()
        if existing:
            conn.execute(
                "UPDATE users SET password_hash = ?, role = 'admin' WHERE email = ?",
                (admin_hash, ADMIN_EMAIL),
            )
        else:
            conn.execute(
                "INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, 'admin')",
                ("Admin", ADMIN_EMAIL, admin_hash),
            )
        conn.commit()


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return jsonify({"error": "Login required"}), 401
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return jsonify({"error": "Login required"}), 401
        if session.get("role") != "admin" or session.get("email", "").lower() != ADMIN_EMAIL:
            return jsonify({"error": "Admin access denied"}), 403
        return fn(*args, **kwargs)
    return wrapper


@app.get("/")
def serve_frontend():
    return send_from_directory(os.path.dirname(FRONTEND_PATH), os.path.basename(FRONTEND_PATH))


@app.get("/uploads/<path:filename>")
def serve_upload(filename):
    return send_from_directory(UPLOAD_DIR, filename)


@app.get("/api/me")
def me():
    uid = session.get("user_id")
    if not uid:
        return jsonify({"user": None})
    return jsonify({
        "user": {
            "id": uid,
            "name": session.get("name"),
            "role": session.get("role"),
            "is_admin": session.get("role") == "admin",
        }
    })


@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not email or len(password) < 6:
        return jsonify({"error": "Valid email and password (min 6 chars) required"}), 400
    if email == ADMIN_EMAIL:
        return jsonify({"error": "This email is reserved. Please login instead."}), 403

    with get_db() as conn:
        if conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
            return jsonify({"error": "Account already exists"}), 409
        display_name = name or email.split("@")[0]
        cur = conn.execute(
            "INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, 'citizen')",
            (display_name, email, generate_password_hash(password)),
        )
        conn.commit()
        uid = cur.lastrowid

    session.clear()
    session.update({"user_id": uid, "name": display_name, "email": email, "role": "citizen"})
    return jsonify({"user": {"id": uid, "name": display_name, "role": "citizen", "is_admin": False}}), 201


@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid email or password"}), 401

    role = "admin" if user["email"].lower() == ADMIN_EMAIL else "citizen"
    session.clear()
    session.update({
        "user_id": user["id"],
        "name": user["name"],
        "email": user["email"].lower(),
        "role": role,
    })
    return jsonify({
        "user": {
            "id": user["id"],
            "name": user["name"],
            "role": role,
            "is_admin": role == "admin",
        }
    })


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify({"ok": True})


@app.get("/api/complaints")
def list_complaints():
    status_filter = request.args.get("status", "All")
    query = (request.args.get("q") or "").strip().lower()
    mine_only = request.args.get("mine") == "1" and session.get("user_id")

    sql = """
        SELECT c.*, u.name AS reporter_name
        FROM complaints c
        JOIN users u ON u.id = c.user_id
    """
    params = []
    clauses = []
    if status_filter and status_filter != "All":
        clauses.append("c.status = ?")
        params.append(status_filter)
    if mine_only:
        clauses.append("c.user_id = ?")
        params.append(session["user_id"])
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY c.id DESC"

    with get_db() as conn:
        rows = conn.execute(sql, params).fetchall()

    items = []
    for r in rows:
        item = {
            "id": r["id"],
            "title": r["title"],
            "issue_type": r["issue_type"],
            "severity": r["severity"],
            "description": r["description"],
            "lat": r["lat"],
            "lng": r["lng"],
            "photo_url": r["photo_url"],
            "status": r["status"],
            "reporter_name": r["reporter_name"],
            "created_at": r["created_at"],
        }
        if query and query not in f"{item['title']} {item['reporter_name']} {item['issue_type']}".lower():
            continue
        items.append(item)
    return jsonify(items)


@app.post("/api/complaints")
@login_required
def create_complaint():
    title = (request.form.get("title") or "").strip()
    issue_type = (request.form.get("issue_type") or "Pothole").strip()
    description = (request.form.get("description") or "").strip()
    try:
        lat = float(request.form.get("lat"))
        lng = float(request.form.get("lng"))
    except (TypeError, ValueError):
        return jsonify({"error": "Valid latitude and longitude required"}), 400

    if not title or not description:
        return jsonify({"error": "Title and description required"}), 400

    photo_url = ""
    photo = request.files.get("photo")
    if photo and photo.filename:
        ext = os.path.splitext(photo.filename)[1].lower()
        if ext not in {".jpg", ".jpeg", ".png", ".webp"}:
            return jsonify({"error": "Only JPG, PNG, or WEBP images allowed"}), 400
        fname = f"{uuid.uuid4().hex}{ext}"
        photo.save(os.path.join(UPLOAD_DIR, fname))
        photo_url = f"/uploads/{fname}"

    severity = SEVERITY_MAP.get(issue_type, "Medium")
    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO complaints (user_id, title, issue_type, severity, description, lat, lng, photo_url, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Pending')
            """,
            (session["user_id"], title, issue_type, severity, description, lat, lng, photo_url),
        )
        conn.commit()
        cid = cur.lastrowid

    return jsonify({"id": cid, "photo_url": photo_url}), 201


@app.patch("/api/complaints/<int:cid>/status")
@admin_required
def update_status(cid):
    data = request.get_json(silent=True) or {}
    status = data.get("status")
    if status not in {"Pending", "Under Review", "Resolved"}:
        return jsonify({"error": "Invalid status"}), 400

    with get_db() as conn:
        cur = conn.execute("UPDATE complaints SET status = ? WHERE id = ?", (status, cid))
        conn.commit()
        if cur.rowcount == 0:
            return jsonify({"error": "Complaint not found"}), 404

    return jsonify({"id": cid, "status": status})


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)