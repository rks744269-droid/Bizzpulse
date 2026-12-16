"""BizPulse REST API: customer management, CSV data operations and live DB metrics."""
from __future__ import annotations
import csv
import io
import re
import uuid
import math
import time
import json
import pickle
from datetime import date
import os
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, jsonify, request, Response, g
from flask_cors import CORS
from db import connect, init_db, row_to_dict

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
allowed_origins = [x.strip() for x in __import__("os").environ.get("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if x.strip()]
CORS(app, resources={r"/api/*": {"origins": allowed_origins}})
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-me")
if app.config["SECRET_KEY"] == "dev-only-change-me" and (os.environ.get("FLASK_ENV") == "production" or os.environ.get("APP_ENV") == "production"):
    raise RuntimeError("Set a strong SECRET_KEY in production.")
token_serializer = URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="bizpulse-auth-v1")
TOKEN_MAX_AGE = int(os.environ.get("TOKEN_MAX_AGE_SECONDS", "86400"))

@app.before_request
def require_authentication():
    if request.path in {"/api/health", "/api/auth/register", "/api/auth/login"}:
        return None
    if not request.path.startswith("/api/"):
        return None
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return error("Authentication required.", 401)
    try:
        claims = token_serializer.loads(header[7:], max_age=TOKEN_MAX_AGE)
    except SignatureExpired:
        return error("Session expired. Please sign in again.", 401)
    except BadSignature:
        return error("Invalid session token.", 401)
    with connect() as conn:
        user = row_to_dict(conn.execute("SELECT u.id,u.workspace_id,u.name,u.email,u.role,u.token_version,w.name AS workspace_name FROM users u JOIN workspaces w ON w.id=u.workspace_id WHERE u.id=?", (claims.get("sub"),)).fetchone())
    if not user or user["workspace_id"] != claims.get("workspace_id"):
        return error("Account is no longer available.", 401)
    if user.pop("token_version") != claims.get("v", 0):
        return error("Session ended. Please sign in again.", 401)
    g.user = user
    g.tenant_id = user["workspace_id"]

@app.post("/api/auth/register")
def register():
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict): return error("Request body must be a JSON object.")
    name = str(payload.get("name", "")).strip()
    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", ""))
    workspace = str(payload.get("workspace", "")).strip() or f"{name}'s workspace"
    if not name or len(name) > 120 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return error("Enter a valid name and email address.")
    if len(password) < 12 or len(password) > 256:
        return error("Password must be 12–256 characters long.")
    if len(workspace) > 120:
        return error("Workspace name must be 120 characters or fewer.")
    user_id, workspace_id = str(uuid.uuid4()), str(uuid.uuid4())
    try:
        with connect() as conn:
            conn.execute("INSERT INTO workspaces (id,name) VALUES (?,?)", (workspace_id, workspace))
            conn.execute("INSERT INTO users (id,workspace_id,name,email,password_hash,role) VALUES (?,?,?,?,?,'admin')",
                         (user_id, workspace_id, name, email, generate_password_hash(password)))
    except Exception as exc:
        if "UNIQUE" in str(exc) or "unique" in str(exc).lower():
            return error("An account with this email already exists. Sign in instead.", 409)
        raise
    token = token_serializer.dumps({"sub": user_id, "workspace_id": workspace_id, "v": 0})
    return jsonify(token=token, user={"id":user_id,"name":name,"email":email,"role":"admin","workspace_id":workspace_id,"workspace_name":workspace}, expires_in=TOKEN_MAX_AGE), 201

LOGIN_FAILURES = {}  # per process; use a shared store when running several workers

@app.post("/api/auth/login")
def login():
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict): return error("Request body must be a JSON object.")
    email, password = str(payload.get("email", "")).strip().lower(), str(payload.get("password", ""))
    key, now = (request.remote_addr, email), time.time()
    recent = [t for t in LOGIN_FAILURES.get(key, []) if now - t < 900]
    if len(recent) >= 5:
        return error("Too many attempts. Try again in 15 minutes.", 429)
    with connect() as conn:
        user = row_to_dict(conn.execute("SELECT u.*, w.name AS workspace_name FROM users u JOIN workspaces w ON w.id=u.workspace_id WHERE u.email=?", (email,)).fetchone())
    if not user or not check_password_hash(user["password_hash"], password):
        LOGIN_FAILURES[key] = recent + [now]
        return error("Email or password is incorrect.", 401)
    LOGIN_FAILURES.pop(key, None)
    token = token_serializer.dumps({"sub": user["id"], "workspace_id": user["workspace_id"], "v": user["token_version"]})
    return jsonify(token=token, user={"id":user["id"],"name":user["name"],"email":user["email"],"role":user["role"],"workspace_id":user["workspace_id"],"workspace_name":user["workspace_name"]}, expires_in=TOKEN_MAX_AGE)

@app.get("/api/auth/me")
def auth_me():
    return jsonify(user=g.user)

@app.get("/api/workspace/members")
def list_workspace_members():
    if g.user.get("role") != "admin": return error("Workspace admin role required.", 403)
    with connect() as conn:
        members = [row_to_dict(r) for r in conn.execute("SELECT id,name,email,role,created_at FROM users WHERE workspace_id=? ORDER BY created_at", (g.tenant_id,))]
    return jsonify(members)

@app.post("/api/workspace/members")
def create_workspace_member():
    if g.user.get("role") != "admin": return error("Workspace admin role required.", 403)
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict): return error("Request body must be a JSON object.")
    name, email, password = str(payload.get("name", "")).strip(), str(payload.get("email", "")).strip().lower(), str(payload.get("password", ""))
    if not name or len(name) > 120 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email): return error("Enter a valid name and email address.")
    if len(password) < 12 or len(password) > 256: return error("Password must be 12–256 characters long.")
    member_id = str(uuid.uuid4())
    try:
        with connect() as conn:
            conn.execute("INSERT INTO users (id,workspace_id,name,email,password_hash,role) VALUES (?,?,?,?,?,'member')", (member_id,g.tenant_id,name,email,generate_password_hash(password)))
    except Exception as exc:
        if "unique" in str(exc).lower(): return error("An account with this email already exists.", 409)
        raise
    return jsonify(id=member_id,name=name,email=email,role="member"), 201

@app.post("/api/auth/logout")
def auth_logout():
    with connect() as conn:
        conn.execute("UPDATE users SET token_version=token_version+1 WHERE id=?", (g.user["id"],))
    return jsonify(message="Signed out on all devices.")

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store" if request.path.startswith("/api/") else "public, max-age=300"
    return response
init_db()

ALLOWED_PLANS = {"Starter", "Growth", "Enterprise"}
ALLOWED_RISKS = {"Low", "Medium", "High"}
FIELDS = {"name", "email", "plan", "spend", "risk", "last_seen", "score", "orders", "tenure"}


def error(message, status=400):
    return jsonify(error=message), status


def clean_customer(payload, partial=False):
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object.")
    unknown = set(payload) - FIELDS - {"id"}
    if unknown:
        raise ValueError("Unknown field(s): " + ", ".join(sorted(unknown)))
    data = {k: v for k, v in payload.items() if k in FIELDS}
    if not partial:
        missing = {"name", "email"} - data.keys()
        if missing:
            raise ValueError("Required field(s): " + ", ".join(sorted(missing)))
    if "name" in data:
        data["name"] = str(data["name"]).strip()
        if not data["name"] or len(data["name"]) > 120:
            raise ValueError("Name must contain 1–120 characters.")
    if "email" in data:
        data["email"] = str(data["email"]).strip().lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", data["email"]):
            raise ValueError("Enter a valid email address.")
    if "plan" in data:
        data["plan"] = str(data["plan"]).title()
        if data["plan"] not in ALLOWED_PLANS:
            raise ValueError("Plan must be Starter, Growth, or Enterprise.")
    if "risk" in data:
        data["risk"] = str(data["risk"]).title()
        if data["risk"] not in ALLOWED_RISKS:
            raise ValueError("Risk must be Low, Medium, or High.")
    for key in ("spend", "score", "orders"):
        if key in data:
            try:
                value = float(data[key])
            except (TypeError, ValueError):
                raise ValueError(f"{key} must be numeric.")
            if not math.isfinite(value) or value < 0 or (key == "score" and value > 100) or (key == "orders" and not value.is_integer()):
                raise ValueError(f"Invalid value for {key}.")
            data[key] = int(value) if key in {"score", "orders"} else value
    for key in ("last_seen", "tenure"):
        if key in data:
            data[key] = str(data[key]).strip()[:80]
    return data


@app.get("/api/health")
def health():
    with connect() as conn:
        conn.execute("SELECT 1")
    return jsonify(status="ok", service="BizPulse API", database="connected")


@app.get("/api/customers")
def list_customers():
    q = request.args.get("q", "").strip()
    risk = request.args.get("risk")
    plan = request.args.get("plan")
    clauses, params = [], []
    if q:
        clauses.append("(name LIKE ? OR email LIKE ? OR id LIKE ?)")
        params.extend([f"%{q}%"] * 3)
    if risk in ALLOWED_RISKS:
        clauses.append("risk = ?"); params.append(risk)
    if plan in ALLOWED_PLANS:
        clauses.append("plan = ?"); params.append(plan)
    clauses.insert(0, "tenant_id = ?"); params.insert(0, g.tenant_id)
    sql = "SELECT * FROM customers WHERE " + " AND ".join(clauses) + " ORDER BY created_at DESC, id DESC"
    with connect() as conn:
        rows = [row_to_dict(r) for r in conn.execute(sql, params)]
    return jsonify(rows)


@app.post("/api/customers")
def create_customer():
    try:
        data = clean_customer(request.get_json(silent=True) or {})
    except ValueError as exc:
        return error(str(exc))
    data.setdefault("id", "C-" + uuid.uuid4().hex[:8].upper())
    defaults = {"plan": "Starter", "spend": 0, "risk": "Medium", "last_seen": "Unknown", "score": 50, "orders": 0, "tenure": "New"}
    defaults.update(data)
    columns = ["id", "tenant_id", *FIELDS]
    values = [defaults["id"], g.tenant_id, *[defaults[k] for k in FIELDS]]
    try:
        with connect() as conn:
            conn.execute(f"INSERT INTO customers ({','.join(columns)}) VALUES ({','.join('?' for _ in columns)})", values)
            row = row_to_dict(conn.execute("SELECT * FROM customers WHERE id=? AND tenant_id=?", (defaults["id"], g.tenant_id)).fetchone())
    except Exception as exc:
        if "UNIQUE" in str(exc): return error("A customer with this ID or email already exists.", 409)
        raise
    return jsonify(row), 201


@app.get("/api/customers/<customer_id>")
def get_customer(customer_id):
    with connect() as conn:
        row = row_to_dict(conn.execute("SELECT * FROM customers WHERE id=? AND tenant_id=?", (customer_id, g.tenant_id)).fetchone())
    return (jsonify(row), 200) if row else error("Customer not found.", 404)


@app.patch("/api/customers/<customer_id>")
def update_customer(customer_id):
    try:
        data = clean_customer(request.get_json(silent=True) or {}, partial=True)
    except ValueError as exc:
        return error(str(exc))
    if not data: return error("Provide at least one field to update.")
    data["updated_at"] = "CURRENT_TIMESTAMP"
    assignments = [f"{k}=?" for k in data if k != "updated_at"] + ["updated_at=CURRENT_TIMESTAMP"]
    values = [v for k, v in data.items() if k != "updated_at"] + [customer_id]
    try:
        with connect() as conn:
            cur = conn.execute(f"UPDATE customers SET {','.join(assignments)} WHERE id=? AND tenant_id=?", [*values[:-1], customer_id, g.tenant_id])
            if cur.rowcount == 0: return error("Customer not found.", 404)
            row = row_to_dict(conn.execute("SELECT * FROM customers WHERE id=? AND tenant_id=?", (customer_id, g.tenant_id)).fetchone())
    except Exception as exc:
        if "UNIQUE" in str(exc): return error("That email address is already in use.", 409)
        raise
    return jsonify(row)


@app.delete("/api/customers/<customer_id>")
def delete_customer(customer_id):
    with connect() as conn:
        cur = conn.execute("DELETE FROM customers WHERE id=? AND tenant_id=?", (customer_id, g.tenant_id))
    return (jsonify(message="Customer deleted.", id=customer_id), 200) if cur.rowcount else error("Customer not found.", 404)


def monthly_revenue(tenant_id):
    with connect() as conn:
        rows = conn.execute("SELECT substr(date,1,7) m, SUM(amount) r, COUNT(*) n FROM transactions WHERE tenant_id=? GROUP BY m ORDER BY m DESC LIMIT 6", (tenant_id,)).fetchall()
    return [{"month": x["m"], "revenue": x["r"], "orders": x["n"]} for x in reversed(rows)]


@app.post("/api/transactions/import")
def import_transactions():
    upload = request.files.get("file")
    if not upload or not upload.filename.lower().endswith(".csv"):
        return error("Attach a .csv file using the 'file' field.")
    try:
        reader = csv.DictReader(io.StringIO(upload.stream.read().decode("utf-8-sig")))
    except UnicodeDecodeError:
        return error("CSV must be UTF-8 encoded.")
    if not {"order_id", "date", "amount"}.issubset(reader.fieldnames or []):
        return error("CSV must include order_id, date and amount columns.")
    saved, skipped = 0, 0
    with connect() as conn:
        for row in reader:
            try:
                order_id = (row["order_id"] or "").strip()
                day = date.fromisoformat((row["date"] or "").strip()).isoformat()
                amount = float(row["amount"])
                if not order_id or not math.isfinite(amount) or amount < 0:
                    raise ValueError
            except (TypeError, ValueError):
                skipped += 1
                continue
            conn.execute("INSERT OR REPLACE INTO transactions (tenant_id,order_id,date,amount) VALUES (?,?,?,?)", (g.tenant_id, order_id, day, amount))
            saved += 1
    return jsonify(saved=saved, skipped=skipped)


@app.get("/api/dashboard")
def dashboard():
    with connect() as conn:
        customers = [row_to_dict(r) for r in conn.execute("SELECT * FROM customers WHERE tenant_id=? ORDER BY id DESC", (g.tenant_id,))]
    total = len(customers)
    spend = sum(float(c["spend"]) for c in customers)
    high = sum(c["risk"] == "High" for c in customers)
    risk_counts = {risk: sum(c["risk"] == risk for c in customers) for risk in ("Low", "Medium", "High")}
    segments = [
        {"name": label, "value": round((count / total) * 100) if total else 0}
        for label, count in [(f"{r} risk", risk_counts[r]) for r in ("Low", "Medium", "High")]
    ]
    insights = []
    if high:
        insights.append({"id": 1, "title": f"{high} high-risk customer account(s)", "body": "Review recent activity and contact customers who may need support.", "kind": "warn"})
    if total:
        insights.append({"id": 2, "title": "Customer records are connected", "body": f"The dashboard is using {total} saved customer records.", "kind": "good"})
    return jsonify(
        kpis={"revenue": round(spend, 2), "revenue_change": 0, "orders": sum(c["orders"] for c in customers), "orders_change": 0,
              "customers": total, "customers_change": 0, "churn_rate": round(high / total * 100, 1) if total else 0, "churn_change": 0},
        revenue=monthly_revenue(g.tenant_id), segments=segments, customers=customers, insights=insights,
        data_note="Metrics are calculated from saved customer records. Revenue represents total customer spend, not time-series revenue."
    )


@app.get("/api/analytics")
def analytics():
    """Return auditable customer-derived analytics; no fabricated time series."""
    with connect() as conn:
        rows = [row_to_dict(r) for r in conn.execute("SELECT * FROM customers WHERE tenant_id=?", (g.tenant_id,))]
    total = len(rows)
    plans = {}
    risks = {}
    for row in rows:
        plans[row["plan"]] = plans.get(row["plan"], 0) + 1
        risks[row["risk"]] = risks.get(row["risk"], 0) + 1
    return jsonify(
        customer_count=total,
        total_customer_spend=round(sum(float(r["spend"]) for r in rows), 2),
        average_customer_spend=round(sum(float(r["spend"]) for r in rows) / total, 2) if total else 0,
        average_health_score=round(sum(float(r["score"]) for r in rows) / total, 1) if total else 0,
        plan_distribution=[{"name": k, "value": v} for k, v in sorted(plans.items())],
        risk_distribution=[{"name": k, "value": v} for k, v in sorted(risks.items())],
        caveat="These are customer-record aggregates. Transaction-level revenue, cohorts and retention trends require dated order and churn-event data."
    )


@app.post("/api/customers/import")
def import_customers():
    upload = request.files.get("file")
    if not upload or not upload.filename.lower().endswith(".csv"):
        return error("Attach a .csv file using the 'file' field.")
    try:
        stream = io.StringIO(upload.stream.read().decode("utf-8-sig"))
        reader = csv.DictReader(stream)
        if not reader.fieldnames: return error("CSV has no header row.")
        normalized = {h.strip().lower(): h for h in reader.fieldnames if h}
        if not {"name", "email"}.issubset(normalized):
            return error("CSV must include name and email columns.")
        inserted, updated, skipped, errors = 0, 0, 0, []
        with connect() as conn:
            for line, raw in enumerate(reader, start=2):
                try:
                    payload = {k: raw.get(original) for k, original in normalized.items() if k in FIELDS}
                    payload = clean_customer(payload)
                    existing = conn.execute("SELECT id FROM customers WHERE email=? AND tenant_id=?", (payload["email"], g.tenant_id)).fetchone()
                    if existing:
                        sets = ",".join(f"{k}=?" for k in payload)
                        conn.execute(f"UPDATE customers SET {sets}, updated_at=CURRENT_TIMESTAMP WHERE email=? AND tenant_id=?", [*payload.values(), payload["email"], g.tenant_id])
                        updated += 1
                    else:
                        payload["id"] = "C-" + uuid.uuid4().hex[:8].upper()
                        defaults = {"plan":"Starter","spend":0,"risk":"Medium","last_seen":"Unknown","score":50,"orders":0,"tenure":"New"}
                        defaults.update(payload)
                        cols = ["id", "tenant_id", *FIELDS]
                        conn.execute(f"INSERT INTO customers ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", [defaults["id"], g.tenant_id, *[defaults[k] for k in FIELDS]])
                        inserted += 1
                except ValueError as exc:
                    skipped += 1
                    if len(errors) < 10: errors.append({"row": line, "error": str(exc)})
        return jsonify(inserted=inserted, updated=updated, skipped=skipped, errors=errors), 200
    except UnicodeDecodeError:
        return error("CSV must be UTF-8 encoded.")



@app.post("/api/datasets/analyze")
def analyze_uploaded_dataset():
    """Profile an arbitrary CSV without importing its rows into customer tables."""
    upload = request.files.get("file")
    if not upload or not upload.filename.lower().endswith(".csv"):
        return error("Attach a .csv file using the 'file' field.")
    try:
        decoded = upload.stream.read().decode("utf-8-sig")
        reader = csv.reader(io.StringIO(decoded))
        try:
            headers = [str(value).strip() for value in next(reader)]
        except StopIteration:
            return error("The CSV file is empty.")
        if not headers or not any(headers):
            return error("CSV must contain a header row.")
        headers = [value or f"column_{i + 1}" for i, value in enumerate(headers)]
        normalized = [h.casefold() for h in headers]
        if len(set(normalized)) != len(normalized):
            return error("Column names must be unique. Rename duplicate headers and upload again.")
        if len(headers) > 100:
            return error("This analyzer supports up to 100 columns per CSV.")

        rows, malformed_rows, duplicate_rows = [], 0, 0
        seen = set()
        truncated = False
        for raw in reader:
            if not any(str(v).strip() for v in raw):
                continue
            if len(rows) >= 50000:
                truncated = True
                break
            if len(raw) != len(headers):
                malformed_rows += 1
                raw = (raw + [""] * len(headers))[:len(headers)]
            values = [str(v).strip() for v in raw]
            key = tuple(values)
            if key in seen:
                duplicate_rows += 1
            else:
                seen.add(key)
            rows.append(values)
        if not rows:
            return error("No data rows were found below the header.")

        def number(value):
            try:
                result = float(str(value).replace(",", ""))
                return result if math.isfinite(result) else None
            except (TypeError, ValueError):
                return None

        columns, numeric_columns, insights = [], {}, []
        total_missing = 0
        for index, name in enumerate(headers):
            values = [row[index] for row in rows]
            filled = [v for v in values if v != ""]
            missing = len(values) - len(filled)
            total_missing += missing
            nums = [number(v) for v in filled]
            valid_nums = [v for v in nums if v is not None]
            if filled and len(valid_nums) / len(filled) >= 0.8:
                ordered = sorted(valid_nums)
                count = len(ordered)
                mean = sum(ordered) / count
                median = (ordered[(count - 1)//2] + ordered[count//2]) / 2
                variance = sum((v - mean) ** 2 for v in ordered) / count
                numeric_values = [(number(row[index])) for row in rows]
                bins = []
                if ordered[0] == ordered[-1]:
                    bins = [{"range": f"{ordered[0]:g}", "count": count}]
                else:
                    bin_count = min(8, max(4, round(math.sqrt(count))))
                    width = (ordered[-1] - ordered[0]) / bin_count
                    counts = [0] * bin_count
                    for value in valid_nums:
                        slot = min(int((value - ordered[0]) / width), bin_count - 1)
                        counts[slot] += 1
                    bins = [{"range": f"{ordered[0] + j*width:.3g}–{ordered[0] + (j+1)*width:.3g}", "count": amount}
                            for j, amount in enumerate(counts)]
                profile = {"name": name, "type": "Numeric", "filled": len(filled), "missing": missing,
                           "unique": len(set(filled)), "min": ordered[0], "max": ordered[-1],
                           "mean": mean, "median": median, "std_dev": math.sqrt(variance), "histogram": bins}
                numeric_columns[name] = numeric_values
            else:
                counts = {}
                for value in filled:
                    counts[value] = counts.get(value, 0) + 1
                top = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:5]
                profile = {"name": name, "type": "Categorical", "filled": len(filled), "missing": missing,
                           "unique": len(counts), "top_values": [{"value": k, "count": v} for k, v in top]}
            columns.append(profile)
            if missing:
                pct = missing / len(rows) * 100
                if pct >= 20:
                    insights.append(f"{name} has {pct:.1f}% missing values; review this column before analysis.")
            if profile["unique"] <= 1:
                insights.append(f"{name} has only one distinct non-empty value and may not help distinguish records.")

        correlations = []
        numeric_names = list(numeric_columns)[:8]
        for i, left in enumerate(numeric_names):
            for right in numeric_names[i + 1:]:
                pairs = [(a, b) for a, b in zip(numeric_columns[left], numeric_columns[right]) if a is not None and b is not None]
                if len(pairs) < 3:
                    continue
                xs, ys = zip(*pairs)
                mx, my = sum(xs)/len(xs), sum(ys)/len(ys)
                dx = math.sqrt(sum((x-mx)**2 for x in xs))
                dy = math.sqrt(sum((y-my)**2 for y in ys))
                corr = sum((x-mx)*(y-my) for x,y in pairs)/(dx*dy) if dx and dy else 0
                correlations.append({"left": left, "right": right, "value": round(corr, 3), "rows": len(pairs)})
        correlations.sort(key=lambda item: abs(item["value"]), reverse=True)
        strong = [c for c in correlations if abs(c["value"]) >= 0.7]
        for item in strong[:3]:
            direction = "positive" if item["value"] > 0 else "negative"
            insights.append(f"{item['left']} and {item['right']} have a strong {direction} correlation ({item['value']:.2f}); correlation does not prove causation.")
        if duplicate_rows:
            insights.append(f"{duplicate_rows:,} duplicate rows were detected.")
        if malformed_rows:
            insights.append(f"{malformed_rows:,} rows had a different number of fields than the header and were padded or trimmed for profiling.")
        if not insights:
            insights.append("No major data-quality flags were detected by these basic checks. Review the column summaries before drawing conclusions.")

        total_cells = len(rows) * len(headers)
        quality_score = max(0, round(100 * (1 - (total_missing + duplicate_rows + malformed_rows) / max(total_cells, 1))))
        return jsonify(filename=upload.filename, rows=len(rows), columns=len(headers), truncated=truncated,
                       quality={"missing_cells": total_missing, "duplicate_rows": duplicate_rows,
                                "malformed_rows": malformed_rows, "score": quality_score},
                       column_profiles=columns, correlations=correlations[:10], insights=insights,
                       preview=[dict(zip(headers, row)) for row in rows[:8]],
                       note="Analysis is performed on this upload only. The CSV is not imported into customer records or stored as a dataset.")
    except UnicodeDecodeError:
        return error("CSV must be UTF-8 encoded.")
    except Exception:
        app.logger.exception("Universal CSV analysis failed")
        return error("Could not analyse this CSV. Check its formatting and try again.", 400)


# Churn ML: train only from explicitly labelled historical outcomes.
CHURN_FEATURES = ["health_score", "days_inactive", "orders", "spend", "tenure_months", "plan"]


def _customer_ml_features(customer):
    last_seen = str(customer.get("last_seen") or "").strip().lower()
    if last_seen in {"today", "yesterday", "just now"}:
        days_inactive = 0 if last_seen != "yesterday" else 1
    else:
        match = re.search(r"(\d+(?:\.\d+)?)\s*(day|days|week|weeks|month|months)", last_seen)
        days_inactive = float(match.group(1)) * (7 if match.group(2).startswith("week") else 30 if match.group(2).startswith("month") else 1) if match else 0
    tenure = str(customer.get("tenure") or "0").lower()
    match = re.search(r"(\d+(?:\.\d+)?)\s*(year|years|month|months)", tenure)
    tenure_months = float(match.group(1)) * (12 if match.group(2).startswith("year") else 1) if match else 0
    return {
        "health_score": float(customer.get("score") or 0),
        "days_inactive": days_inactive,
        "orders": float(customer.get("orders") or 0),
        "spend": float(customer.get("spend") or 0),
        "tenure_months": tenure_months,
        "plan": str(customer.get("plan") or "Starter"),
    }


@app.post("/api/ml/churn/train")
def train_churn_model():
    upload = request.files.get("file")
    if not upload or not upload.filename.lower().endswith(".csv"):
        return error("Upload a labelled churn-training CSV.")
    try:
        from sklearn.compose import ColumnTransformer
        from sklearn.impute import SimpleImputer
        from sklearn.linear_model import LogisticRegression
        from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score
        from sklearn.model_selection import train_test_split
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import OneHotEncoder, StandardScaler
        from sklearn.exceptions import UndefinedMetricWarning
        import warnings
        decoded = upload.stream.read().decode("utf-8-sig")
        reader = csv.DictReader(io.StringIO(decoded))
        if not reader.fieldnames:
            return error("Training CSV must contain a header row.")
        headers = {h.strip().lower() for h in reader.fieldnames if h}
        required = set(CHURN_FEATURES + ["churned"])
        if not required.issubset(headers):
            return error("Required columns: " + ", ".join(CHURN_FEATURES + ["churned"]))
        rows = []
        for raw in reader:
            item = {str(k).strip().lower(): v for k, v in raw.items() if k}
            try:
                label = str(item.get("churned", "")).strip().lower()
                if label in {"1", "true", "yes", "churned"}: y = 1
                elif label in {"0", "false", "no", "retained"}: y = 0
                else: continue
                row = {key: (str(item.get(key, "")).strip() if key == "plan" else float(item[key])) for key in CHURN_FEATURES}
                if any(not math.isfinite(v) for k, v in row.items() if k != "plan"): continue
                rows.append((row, y))
            except (TypeError, ValueError, KeyError):
                continue
        if len(rows) < 30:
            return error("At least 30 valid labelled rows are required for a basic train/test evaluation.")
        labels = [y for _, y in rows]
        if min(labels.count(0), labels.count(1)) < 5:
            return error("Training data must contain at least 5 churned and 5 retained examples.")
        X = [{k: row[k] for k in CHURN_FEATURES} for row, _ in rows]
        y = labels
        numeric = ["health_score", "days_inactive", "orders", "spend", "tenure_months"]
        categorical = ["plan"]
        preprocessor = ColumnTransformer([
            ("numeric", Pipeline([("imputer", SimpleImputer(strategy="median")), ("scale", StandardScaler())]), numeric),
            ("categorical", Pipeline([("imputer", SimpleImputer(strategy="most_frequent")), ("encode", OneHotEncoder(handle_unknown="ignore"))]), categorical),
        ])
        model = Pipeline([("preprocess", preprocessor), ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42))])
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)
        model.fit(X_train, y_train)
        pred = model.predict(X_test)
        probability = model.predict_proba(X_test)[:, 1]
        metrics = {
            "algorithm": "Logistic Regression",
            "training_rows": len(X_train), "testing_rows": len(X_test),
            "accuracy": round(float(accuracy_score(y_test, pred)), 4),
            "precision": round(float(precision_score(y_test, pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, pred, zero_division=0)), 4),
            "f1": round(float(f1_score(y_test, pred, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_test, probability)), 4),
            "positive_class": "churned",
            "note": "Metrics are from a stratified held-out test split. Results depend on training-data quality and may not generalize to other businesses."
        }
        blob = pickle.dumps(model, protocol=pickle.HIGHEST_PROTOCOL)
        with connect() as conn:
            conn.execute("INSERT INTO churn_models (tenant_id,model_blob,metrics_json,trained_at) VALUES (?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(tenant_id) DO UPDATE SET model_blob=excluded.model_blob, metrics_json=excluded.metrics_json, trained_at=CURRENT_TIMESTAMP", (g.tenant_id, blob, json.dumps(metrics)))
        return jsonify(metrics=metrics, message="Churn model trained and saved for this workspace.")
    except UnicodeDecodeError:
        return error("Training CSV must be UTF-8 encoded.")
    except ImportError:
        return error("ML dependencies are missing. Install backend/requirements.txt.", 503)
    except Exception as exc:
        app.logger.exception("Churn model training failed")
        return error("Could not train model. Check the CSV values and try again.", 400)


@app.get("/api/ml/churn/predict")
def predict_churn():
    try:
        with connect() as conn:
            saved = conn.execute("SELECT model_blob,metrics_json,trained_at FROM churn_models WHERE tenant_id=?", (g.tenant_id,)).fetchone()
            customers = [row_to_dict(r) for r in conn.execute("SELECT * FROM customers WHERE tenant_id=? ORDER BY id", (g.tenant_id,))]
        if not saved:
            return error("Train a churn model with labelled historical data first.", 404)
        model = pickle.loads(saved["model_blob"])
        if not customers:
            return jsonify(predictions=[], metrics=json.loads(saved["metrics_json"]), trained_at=saved["trained_at"])
        features = [_customer_ml_features(c) for c in customers]
        probabilities = model.predict_proba(features)[:, 1]
        predictions = []
        for customer, probability in zip(customers, probabilities):
            p = float(probability)
            predictions.append({"customer_id": customer["id"], "name": customer["name"], "churn_probability": round(p, 4), "risk": "High" if p >= 0.7 else "Medium" if p >= 0.4 else "Low"})
        return jsonify(predictions=predictions, metrics=json.loads(saved["metrics_json"]), trained_at=saved["trained_at"])
    except ImportError:
        return error("ML dependencies are missing. Install backend/requirements.txt.", 503)
    except Exception:
        app.logger.exception("Churn prediction failed")
        return error("Could not generate predictions for the current customer data.", 400)

@app.get("/api/customers/export")
def export_customers():
    with connect() as conn:
        rows = conn.execute("SELECT id,name,email,plan,spend,risk,last_seen,score,orders,tenure FROM customers WHERE tenant_id=? ORDER BY id", (g.tenant_id,)).fetchall()
    output = io.StringIO()
    fields = ["id", "name", "email", "plan", "spend", "risk", "last_seen", "score", "orders", "tenure"]
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader(); writer.writerows([{k: ("'" + v if isinstance(v, str) and v.startswith(('=', '+', '-', '@', '\t', '\r')) else v) for k, v in dict(r).items()} for r in rows])
    return Response(output.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=bizpulse-customers.csv"})


@app.errorhandler(413)
def too_large(_): return error("Upload is too large. Maximum file size is 8 MB.", 413)


@app.errorhandler(404)
def not_found(_): return error("API route not found.", 404)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
