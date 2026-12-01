"""
Project 6: Web Panel for Advanced Google Dorking (VICE DORK // OSINT Studio)
TSN Security Internship Program — Educational Search-Based Reconnaissance & Exposure-Awareness Lab.
Production-ready for Render & GitHub deployment.
"""

import csv
import io
import json
import os
import sqlite3
from datetime import datetime, timezone
from functools import wraps
from typing import Any, Dict, Optional

import requests
from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    g,
    jsonify,
    render_template,
    request,
    session,
)
from werkzeug.security import check_password_hash, generate_password_hash

from ai_advisor import explain_dork_pattern, suggest_dork_from_intent
from query_engine import build_google_dork
from templates_data import DORK_CATEGORIES, DORK_TEMPLATES, OPERATOR_DOCS

load_dotenv()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "vice-dork-dev-secret-change-in-render")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["JSON_SORT_KEYS"] = False

DATA_DIR = os.environ.get("DATA_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "dork_panel.db")

DEMO_EMAIL = "intern@tsnsecurity.edu"
DEMO_PASSWORD = "TSNIntern2026!"
DEMO_NAME = "TSN Security Intern"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exception: Optional[BaseException] = None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Initialize SQLite schema and seed demo student account with sample history."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'student',
            scope_acknowledged INTEGER NOT NULL DEFAULT 0,
            scope_note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS query_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            query_string TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT 'custom',
            template_id TEXT DEFAULT '',
            fields_json TEXT NOT NULL DEFAULT '{}',
            action_type TEXT NOT NULL DEFAULT 'open_google',
            scope_target TEXT NOT NULL DEFAULT '',
            notes TEXT NOT NULL DEFAULT '',
            is_starred INTEGER NOT NULL DEFAULT 0,
            cse_results_count INTEGER DEFAULT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        );
        """
    )

    # Seed demo student if not present
    cur = conn.execute("SELECT id FROM users WHERE email = ?", (DEMO_EMAIL,))
    row = cur.fetchone()
    if row is None:
        now = utc_now_iso()
        cur = conn.execute(
            """
            INSERT INTO users (name, email, password_hash, role, scope_acknowledged, scope_note, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                DEMO_NAME,
                DEMO_EMAIL,
                generate_password_hash(DEMO_PASSWORD),
                "intern",
                1,
                "Authorized Lab Scope: example.com (TSN Security Educational Sandbox)",
                now,
            ),
        )
        demo_uid = cur.lastrowid

        # Seed 3 realistic educational history items for immediate showcase
        samples = [
            (
                "site:example.com filetype:pdf (intext:confidential OR intext:\"internal use only\") -inurl:privacy",
                "documents",
                "doc-confidential-pdf",
                json.dumps(
                    {
                        "site": "example.com",
                        "filetypes": ["pdf"],
                        "intext": "confidential, internal use only",
                        "intext_mode": "OR",
                        "exclusions": "inurl:privacy",
                    }
                ),
                "open_google",
                "example.com",
                "Baseline document exposure hygiene audit for lab training.",
                1,
                now,
            ),
            (
                "site:example.com intitle:\"index of\" intext:\"Parent Directory\"",
                "directories",
                "dir-index-of-general",
                json.dumps({"site": "example.com", "intitle": "index of", "intext": "Parent Directory"}),
                "copy_query",
                "example.com",
                "Verified Apache Options -Indexes hardening across test host.",
                0,
                now,
            ),
            (
                "site:example.com -site:www.example.com",
                "cloud_footprint",
                "cloud-subdomain-enum",
                json.dumps({"site": "example.com", "exclude_sites": "www.example.com"}),
                "open_google",
                "example.com",
                "Passive shadow-IT subdomain check.",
                1,
                now,
            ),
        ]
        conn.executemany(
            """
            INSERT INTO query_history
                (user_id, query_string, category, template_id, fields_json, action_type, scope_target, notes, is_starred, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [(demo_uid, *s) for s in samples],
        )

    conn.commit()
    conn.close()


# Ensure DB is initialized when loaded under Gunicorn on Render
init_db()


def get_current_user() -> Optional[Dict[str, Any]]:
    uid = session.get("user_id")
    if not uid:
        return None
    db = get_db()
    row = db.execute(
        "SELECT id, name, email, role, scope_acknowledged, scope_note, created_at FROM users WHERE id = ?",
        (uid,),
    ).fetchone()
    if not row:
        session.clear()
        return None
    return dict(row)


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user:
            return jsonify({"error": "Authentication required. Please sign in or use Demo Intern Login."}), 401
        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper


# ---------------------------
# Page & Health Routes
# ---------------------------
@app.route("/")
def index():
    cse_enabled = bool(os.environ.get("GOOGLE_CSE_API_KEY") and os.environ.get("GOOGLE_CSE_CX"))
    ai_mode = (
        "gemini-api"
        if os.environ.get("GEMINI_API_KEY")
        else ("openai-api" if os.environ.get("OPENAI_API_KEY") else "local-osint-engine")
    )
    return render_template(
        "index.html",
        cse_enabled=cse_enabled,
        ai_mode=ai_mode,
        demo_email=DEMO_EMAIL,
    )


@app.route("/health")
def health():
    return jsonify(
        {
            "status": "ok",
            "service": "vice-dork-osint-panel",
            "cse_configured": bool(os.environ.get("GOOGLE_CSE_API_KEY") and os.environ.get("GOOGLE_CSE_CX")),
            "ai_engine": (
                "gemini-api"
                if os.environ.get("GEMINI_API_KEY")
                else ("openai-api" if os.environ.get("OPENAI_API_KEY") else "local-osint-engine")
            ),
            "timestamp": utc_now_iso(),
        }
    )


# ---------------------------
# Authentication Routes
# ---------------------------
@app.route("/api/auth/me", methods=["GET"])
def api_auth_me():
    user = get_current_user()
    return jsonify(
        {
            "authenticated": user is not None,
            "user": user,
            "cse_configured": bool(os.environ.get("GOOGLE_CSE_API_KEY") and os.environ.get("GOOGLE_CSE_CX")),
            "ai_engine": (
                "gemini-api"
                if os.environ.get("GEMINI_API_KEY")
                else ("openai-api" if os.environ.get("OPENAI_API_KEY") else "local-osint-engine")
            ),
        }
    )


@app.route("/api/auth/register", methods=["POST"])
def api_auth_register():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    scope_note = (data.get("scope_note") or "").strip()

    if len(name) < 2:
        return jsonify({"error": "Please enter your full name (at least 2 characters)."}), 400
    if "@" not in email or "." not in email:
        return jsonify({"error": "Please enter a valid email address."}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters long."}), 400

    db = get_db()
    existing = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if existing:
        return jsonify({"error": "An account with this email already exists. Please sign in."}), 409

    now = utc_now_iso()
    cur = db.execute(
        """
        INSERT INTO users (name, email, password_hash, role, scope_acknowledged, scope_note, created_at)
        VALUES (?, ?, ?, 'student', 1, ?, ?)
        """,
        (name, email, generate_password_hash(password), scope_note or "Authorized Educational Scope Only", now),
    )
    db.commit()
    session["user_id"] = cur.lastrowid
    return jsonify({"message": "Account created successfully.", "user": get_current_user()}), 201


@app.route("/api/auth/login", methods=["POST"])
def api_auth_login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    db = get_db()
    row = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not row or not check_password_hash(row["password_hash"], password):
        return jsonify({"error": "Invalid email or password."}), 401

    session["user_id"] = row["id"]
    return jsonify({"message": "Signed in successfully.", "user": get_current_user()})


@app.route("/api/auth/demo-login", methods=["POST"])
def api_auth_demo_login():
    db = get_db()
    row = db.execute("SELECT id FROM users WHERE email = ?", (DEMO_EMAIL,)).fetchone()
    if not row:
        init_db()
        row = db.execute("SELECT id FROM users WHERE email = ?", (DEMO_EMAIL,)).fetchone()
    session["user_id"] = row["id"]
    return jsonify({"message": "Signed in with Demo TSN Intern account.", "user": get_current_user()})


@app.route("/api/auth/logout", methods=["POST"])
def api_auth_logout():
    session.clear()
    return jsonify({"message": "Signed out."})


@app.route("/api/auth/scope-ack", methods=["POST"])
@login_required
def api_auth_scope_ack():
    data = request.get_json(silent=True) or {}
    scope_note = (data.get("scope_note") or "").strip()[:300]
    db = get_db()
    db.execute(
        "UPDATE users SET scope_acknowledged = 1, scope_note = ? WHERE id = ?",
        (scope_note or "Authorized Educational Scope Acknowledged", g.current_user["id"]),
    )
    db.commit()
    return jsonify({"message": "Authorization scope note updated.", "user": get_current_user()})


# ---------------------------
# Query Builder & Reference APIs
# ---------------------------
@app.route("/api/build-query", methods=["POST"])
def api_build_query():
    payload = request.get_json(silent=True) or {}
    result = build_google_dork(payload)
    # Attach educational notes for active operators
    active_notes = [
        {"key": op, **OPERATOR_DOCS[op]}
        for op in result["active_operators"]
        if op in OPERATOR_DOCS
    ]
    result["educational_notes"] = active_notes
    return jsonify(result)


@app.route("/api/operators", methods=["GET"])
def api_operators():
    return jsonify({"operators": OPERATOR_DOCS})


@app.route("/api/templates", methods=["GET"])
def api_templates():
    category = (request.args.get("category") or "all").strip().lower()
    search = (request.args.get("q") or "").strip().lower()

    enriched = []
    for tpl in DORK_TEMPLATES:
        if category != "all" and tpl["category"] != category:
            continue
        built = build_google_dork(tpl["fields"])
        if search:
            haystack = " ".join(
                [
                    tpl["title"],
                    tpl["category"],
                    " ".join(tpl.get("tags", [])),
                    tpl["what_it_reveals"],
                    tpl["why_it_matters"],
                    built["query"],
                ]
            ).lower()
            if search not in haystack:
                continue
        enriched.append({**tpl, "preview_query": built["query"], "google_url": built["google_url"]})

    return jsonify({"categories": DORK_CATEGORIES, "templates": enriched, "total": len(enriched)})


# ---------------------------
# Saved Student Query History APIs
# ---------------------------
@app.route("/api/history", methods=["GET"])
@login_required
def api_history_list():
    search = (request.args.get("q") or "").strip().lower()
    starred_only = request.args.get("starred") == "1"

    db = get_db()
    sql = "SELECT * FROM query_history WHERE user_id = ?"
    params = [g.current_user["id"]]
    if starred_only:
        sql += " AND is_starred = 1"
    if search:
        sql += " AND (LOWER(query_string) LIKE ? OR LOWER(notes) LIKE ? OR LOWER(category) LIKE ? OR LOWER(scope_target) LIKE ?)"
        like = f"%{search}%"
        params.extend([like, like, like, like])
    sql += " ORDER BY id DESC LIMIT 200"

    rows = db.execute(sql, params).fetchall()
    items = []
    for r in rows:
        item = dict(r)
        try:
            item["fields"] = json.loads(item.pop("fields_json") or "{}")
        except Exception:
            item["fields"] = {}
        items.append(item)
    return jsonify({"history": items, "count": len(items)})


@app.route("/api/history", methods=["POST"])
@login_required
def api_history_create():
    data = request.get_json(silent=True) or {}
    query_string = (data.get("query_string") or "").strip()
    if not query_string:
        return jsonify({"error": "Cannot log an empty query."}), 400

    category = (data.get("category") or "custom").strip()[:60]
    template_id = (data.get("template_id") or "").strip()[:80]
    fields = data.get("fields") or {}
    action_type = (data.get("action_type") or "open_google").strip()[:40]
    scope_target = (data.get("scope_target") or fields.get("site") or "").strip()[:120]
    notes = (data.get("notes") or "").strip()[:500]
    cse_count = data.get("cse_results_count")

    db = get_db()
    now = utc_now_iso()
    cur = db.execute(
        """
        INSERT INTO query_history
            (user_id, query_string, category, template_id, fields_json, action_type, scope_target, notes, is_starred, cse_results_count, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
        """,
        (
            g.current_user["id"],
            query_string,
            category,
            template_id,
            json.dumps(fields),
            action_type,
            scope_target,
            notes,
            cse_count,
            now,
        ),
    )
    db.commit()
    return jsonify({"id": cur.lastrowid, "created_at": now, "message": "Query logged to student history."}), 201


@app.route("/api/history/<int:item_id>", methods=["PATCH"])
@login_required
def api_history_update(item_id: int):
    data = request.get_json(silent=True) or {}
    db = get_db()
    row = db.execute(
        "SELECT id FROM query_history WHERE id = ? AND user_id = ?",
        (item_id, g.current_user["id"]),
    ).fetchone()
    if not row:
        return jsonify({"error": "History entry not found."}), 404

    if "is_starred" in data:
        db.execute(
            "UPDATE query_history SET is_starred = ? WHERE id = ?",
            (1 if data["is_starred"] else 0, item_id),
        )
    if "notes" in data:
        db.execute(
            "UPDATE query_history SET notes = ? WHERE id = ?",
            (str(data["notes"])[:500], item_id),
        )
    db.commit()
    return jsonify({"message": "History entry updated."})


@app.route("/api/history/<int:item_id>", methods=["DELETE"])
@login_required
def api_history_delete(item_id: int):
    db = get_db()
    cur = db.execute(
        "DELETE FROM query_history WHERE id = ? AND user_id = ?",
        (item_id, g.current_user["id"]),
    )
    db.commit()
    if cur.rowcount == 0:
        return jsonify({"error": "History entry not found."}), 404
    return jsonify({"message": "History entry deleted."})


@app.route("/api/history/export", methods=["GET"])
@login_required
def api_history_export():
    fmt = (request.args.get("format") or "csv").lower()
    db = get_db()
    rows = db.execute(
        """
        SELECT id, query_string, category, action_type, scope_target, notes, is_starred, created_at
        FROM query_history WHERE user_id = ? ORDER BY id DESC
        """,
        (g.current_user["id"],),
    ).fetchall()

    if fmt == "json":
        payload = [dict(r) for r in rows]
        return Response(
            json.dumps(payload, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=osint_dork_history.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Query", "Category", "Action", "Scope Target", "Notes", "Starred", "Timestamp (UTC)"])
    for r in rows:
        writer.writerow(
            [
                r["id"],
                r["query_string"],
                r["category"],
                r["action_type"],
                r["scope_target"],
                r["notes"],
                "Yes" if r["is_starred"] else "No",
                r["created_at"],
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=osint_dork_history.csv"},
    )


# ---------------------------
# AI Educational OSINT Advisor APIs
# ---------------------------
@app.route("/api/ai/suggest", methods=["POST"])
def api_ai_suggest():
    data = request.get_json(silent=True) or {}
    intent = data.get("intent", "")
    current_fields = data.get("current_fields")
    result = suggest_dork_from_intent(intent, current_fields)
    if "error" in result:
        return jsonify(result), 400
    return jsonify(result)


@app.route("/api/ai/explain", methods=["POST"])
def api_ai_explain():
    data = request.get_json(silent=True) or {}
    query = data.get("query", "")
    active_ops = data.get("active_operators")
    result = explain_dork_pattern(query, active_ops)
    if "error" in result:
        return jsonify(result), 400
    return jsonify(result)


# ---------------------------
# Optional Google Custom Search JSON API Route
# ---------------------------
@app.route("/api/search/cse", methods=["POST"])
def api_search_cse():
    data = request.get_json(silent=True) or {}
    query = (data.get("query") or "").strip()
    if not query:
        return jsonify({"error": "Query cannot be empty."}), 400

    api_key = os.environ.get("GOOGLE_CSE_API_KEY", "").strip()
    cx = os.environ.get("GOOGLE_CSE_CX", "").strip()
    if not api_key or not cx:
        return (
            jsonify(
                {
                    "configured": False,
                    "message": (
                        "Google Custom Search API is optional and not yet configured on this deployment. "
                        "Add GOOGLE_CSE_API_KEY and GOOGLE_CSE_CX in your Render Environment Variables to run "
                        "inline searches, or use 'Open in Google' directly."
                    ),
                }
            ),
            200,
        )

    try:
        resp = requests.get(
            "https://www.googleapis.com/customsearch/v1",
            params={"key": api_key, "cx": cx, "q": query, "num": 10},
            timeout=12,
        )
        payload = resp.json()
        if resp.status_code != 200:
            err_msg = payload.get("error", {}).get("message", "Google CSE API returned an error.")
            return jsonify({"configured": True, "error": err_msg}), resp.status_code

        items = [
            {
                "title": it.get("title", ""),
                "link": it.get("link", ""),
                "displayLink": it.get("displayLink", ""),
                "snippet": it.get("snippet", ""),
            }
            for it in payload.get("items", [])
        ]
        total_results = payload.get("searchInformation", {}).get("totalResults", "0")

        # Automatically log if user is authenticated
        user = get_current_user()
        if user:
            db = get_db()
            db.execute(
                """
                INSERT INTO query_history
                    (user_id, query_string, category, template_id, fields_json, action_type, scope_target, notes, is_starred, cse_results_count, created_at)
                VALUES (?, ?, ?, ?, ?, 'google_cse_api', ?, ?, 0, ?, ?)
                """,
                (
                    user["id"],
                    query,
                    (data.get("category") or "custom")[:60],
                    (data.get("template_id") or "")[:80],
                    json.dumps(data.get("fields") or {}),
                    (data.get("scope_target") or "")[:120],
                    f"Executed via Google Custom Search API ({len(items)} displayed, ~{total_results} est.)",
                    len(items),
                    utc_now_iso(),
                ),
            )
            db.commit()

        return jsonify(
            {
                "configured": True,
                "query": query,
                "total_results": total_results,
                "items": items,
            }
        )
    except Exception as exc:
        return jsonify({"configured": True, "error": f"Search request failed: {exc}"}), 502


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="0.0.0.0", port=port, debug=debug)
