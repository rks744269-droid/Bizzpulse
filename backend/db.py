"""SQLite-only database layer for BizPulse."""
import os
import sqlite3
from pathlib import Path

DB = Path(os.environ.get("BIZPULSE_DB", Path(__file__).with_name("bizpulse.db")))
DB.parent.mkdir(parents=True, exist_ok=True)


def connect():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


def init_db():
    with connect() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS workspaces (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")
        conn.execute("INSERT INTO workspaces (id,name) VALUES ('demo','Demo workspace') ON CONFLICT (id) DO NOTHING")
        conn.execute("""CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            workspace_id TEXT NOT NULL REFERENCES workspaces(id),
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'admin' CHECK(role IN ('admin','member')),
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS customers (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL DEFAULT 'demo',
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            plan TEXT NOT NULL DEFAULT 'Starter',
            spend REAL NOT NULL DEFAULT 0 CHECK(spend >= 0),
            risk TEXT NOT NULL DEFAULT 'Medium' CHECK(risk IN ('Low','Medium','High')),
            last_seen TEXT NOT NULL DEFAULT 'Unknown',
            score INTEGER NOT NULL DEFAULT 50 CHECK(score BETWEEN 0 AND 100),
            orders INTEGER NOT NULL DEFAULT 0 CHECK(orders >= 0),
            tenure TEXT NOT NULL DEFAULT 'New',
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")
        if "token_version" not in {r[1] for r in conn.execute("PRAGMA table_info(users)")}:
            conn.execute("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0")
        conn.execute("CREATE TABLE IF NOT EXISTS transactions (tenant_id TEXT NOT NULL, order_id TEXT NOT NULL, date TEXT NOT NULL, amount REAL NOT NULL CHECK(amount >= 0), PRIMARY KEY (tenant_id, order_id))")
        conn.execute("""CREATE TABLE IF NOT EXISTS churn_models (
            tenant_id TEXT PRIMARY KEY,
            model_blob BLOB NOT NULL,
            metrics_json TEXT NOT NULL,
            trained_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")
        columns = {row[1] for row in conn.execute("PRAGMA table_info(customers)").fetchall()}
        if "tenant_id" not in columns:
            conn.execute("ALTER TABLE customers ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'demo'")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_customers_tenant_email ON customers(tenant_id,email)")
        count = conn.execute("SELECT COUNT(*) FROM customers WHERE tenant_id='demo'").fetchone()[0]
        if count == 0:
            seed = [
                ("C-1042", "Aarav Mehta", "aarav@example.com", "Enterprise", 48200, "Low", "Today", 92, 42, "2 years"),
                ("C-1038", "Diya Sharma", "diya@example.com", "Growth", 18900, "High", "12 days ago", 38, 16, "9 months"),
                ("C-1031", "Kabir Rao", "kabir@example.com", "Starter", 7600, "Medium", "4 days ago", 67, 8, "4 months"),
                ("C-1024", "Anaya Iyer", "anaya@example.com", "Enterprise", 56200, "Low", "Yesterday", 96, 51, "3 years"),
                ("C-1019", "Vivaan Das", "vivaan@example.com", "Growth", 14200, "High", "18 days ago", 31, 12, "7 months"),
            ]
            conn.executemany("""INSERT INTO customers
                (id,name,email,plan,spend,risk,last_seen,score,orders,tenure)
                VALUES (?,?,?,?,?,?,?,?,?,?)""", seed)


def row_to_dict(row):
    return dict(row) if row else None
