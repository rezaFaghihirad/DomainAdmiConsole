"""لایه دیتابیس SQLite.

از WAL برای هم‌زمانی بین درخواست‌های Flask و نخ‌های پس‌زمینه (polling/اجرا) استفاده
می‌شود. توابع query/execute در کانتکست درخواست کار می‌کنند و thread_query/
thread_execute اتصال مستقل برای نخ‌های پس‌زمینه باز می‌کنند.
"""
import os
import sqlite3
from datetime import datetime

from flask import g

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    totp_secret TEXT NOT NULL,
    active INTEGER DEFAULT 1,
    is_admin INTEGER DEFAULT 0,
    created_at TEXT,
    last_login TEXT
);
CREATE TABLE IF NOT EXISTS clients(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT UNIQUE NOT NULL,
    ip TEXT DEFAULT '',
    os TEXT DEFAULT '',
    os_ver TEXT DEFAULT '',
    description TEXT DEFAULT '',
    ou TEXT DEFAULT '',
    status TEXT DEFAULT 'unknown',
    last_error TEXT DEFAULT '',
    diag TEXT DEFAULT '',
    last_seen TEXT DEFAULT '',
    cpu INTEGER,
    ram_total REAL,
    ram_free REAL,
    disk_c_free REAL,
    disk_c_total REAL,
    av_name TEXT DEFAULT '',
    boot_time TEXT DEFAULT '',
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS groups(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    created_at TEXT
);
CREATE TABLE IF NOT EXISTS client_groups(
    client_id INTEGER NOT NULL,
    group_id INTEGER NOT NULL,
    PRIMARY KEY(client_id, group_id)
);
CREATE TABLE IF NOT EXISTS executions(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user TEXT,
    task_name TEXT,
    shell TEXT,
    command TEXT,
    total INTEGER,
    done INTEGER DEFAULT 0,
    ok INTEGER DEFAULT 0,
    failed INTEGER DEFAULT 0,
    status TEXT DEFAULT 'running',
    created_at TEXT,
    finished_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS execution_targets(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    execution_id INTEGER NOT NULL,
    hostname TEXT NOT NULL,
    status TEXT DEFAULT 'pending',
    rc INTEGER,
    output TEXT DEFAULT '',
    error TEXT DEFAULT '',
    diag TEXT DEFAULT '',
    started_at TEXT,
    finished_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_log(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user TEXT,
    action TEXT,
    details TEXT,
    ip TEXT,
    created_at TEXT
);
CREATE TABLE IF NOT EXISTS task_overrides(
    id TEXT PRIMARY KEY,
    name TEXT, cat TEXT, shell TEXT, danger INTEGER DEFAULT 0,
    descr TEXT, cmd TEXT, params TEXT, timeout INTEGER DEFAULT 0,
    hidden INTEGER DEFAULT 0, builtin INTEGER DEFAULT 0,
    updated_by TEXT, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS task_history(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT, name TEXT, cat TEXT, shell TEXT, danger INTEGER DEFAULT 0,
    descr TEXT, cmd TEXT, params TEXT, timeout INTEGER DEFAULT 0,
    changed_by TEXT, changed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_task_history ON task_history(task_id, id);
CREATE TABLE IF NOT EXISTS settings(
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS schedules(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,              -- task | inventory | policy | deploy
    ref TEXT DEFAULT '',
    params TEXT DEFAULT '{}',
    targets TEXT DEFAULT '{}',       -- {"all":bool,"groups":[..],"hosts":[..]}
    mode TEXT NOT NULL,              -- once | interval | daily | weekly | on_online
    run_at TEXT DEFAULT '',
    interval_min INTEGER DEFAULT 0,
    time_of_day TEXT DEFAULT '',
    weekdays TEXT DEFAULT '[]',
    offline_policy TEXT DEFAULT 'wait',   -- skip | wait
    wait_hours INTEGER DEFAULT 72,
    enabled INTEGER DEFAULT 1,
    next_run TEXT DEFAULT '',
    last_run TEXT DEFAULT '',
    last_status TEXT DEFAULT '',
    last_execution_id INTEGER,
    created_by TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS schedule_queue(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    schedule_id INTEGER NOT NULL,
    hostname TEXT NOT NULL,
    queued_at TEXT, expires_at TEXT,
    state TEXT DEFAULT 'waiting',    -- waiting | dispatched | expired
    execution_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sq ON schedule_queue(schedule_id, hostname, state);
CREATE TABLE IF NOT EXISTS schedule_done(
    schedule_id INTEGER NOT NULL,
    hostname TEXT NOT NULL,
    done_at TEXT,
    PRIMARY KEY(schedule_id, hostname)
);
CREATE TABLE IF NOT EXISTS inv_hw(
    hostname TEXT PRIMARY KEY,
    data TEXT, taken_at TEXT
);
CREATE TABLE IF NOT EXISTS inv_sw(
    hostname TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT DEFAULT '',
    publisher TEXT DEFAULT '',
    install_date TEXT DEFAULT '',
    first_seen TEXT, last_seen TEXT,
    PRIMARY KEY(hostname, name)
);
CREATE TABLE IF NOT EXISTS inv_changes(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT NOT NULL,
    at TEXT,
    kind TEXT,                       -- hw | sw
    change TEXT,                     -- added | removed | updated | changed
    item TEXT, old TEXT, new TEXT
);
CREATE INDEX IF NOT EXISTS idx_invch ON inv_changes(hostname, id);
CREATE TABLE IF NOT EXISTS alert_rules(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT NOT NULL,              -- offline | disk_free | av_off | ram_free | uptime | noncompliant
    threshold REAL DEFAULT 0,
    targets TEXT DEFAULT '{"all":true}',
    channels TEXT DEFAULT '["ui"]',  -- ui | voip | webhook
    repeat_min INTEGER DEFAULT 0,
    notify_resolved INTEGER DEFAULT 0,
    enabled INTEGER DEFAULT 1,
    created_at TEXT
);
CREATE TABLE IF NOT EXISTS alert_events(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id INTEGER NOT NULL,
    hostname TEXT NOT NULL,
    state TEXT DEFAULT 'open',       -- open | resolved
    message TEXT,
    opened_at TEXT, resolved_at TEXT DEFAULT '',
    last_notified TEXT DEFAULT '',
    notified INTEGER DEFAULT 0,
    acked_by TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ae ON alert_events(rule_id, hostname, state);
CREATE TABLE IF NOT EXISTS notify_log(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT, channel TEXT, ok INTEGER, summary TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS policies(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    template TEXT NOT NULL,
    params TEXT DEFAULT '{}',
    targets TEXT DEFAULT '{"all":true}',
    enforce INTEGER DEFAULT 0,
    interval_min INTEGER DEFAULT 360,
    enabled INTEGER DEFAULT 1,
    created_by TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS policy_results(
    policy_id INTEGER NOT NULL,
    hostname TEXT NOT NULL,
    compliant INTEGER,               -- 1 | 0 | NULL (نامشخص)
    detail TEXT DEFAULT '',
    checked_at TEXT,
    fixed_at TEXT DEFAULT '',
    fix_attempts INTEGER DEFAULT 0,
    last_fix_at TEXT DEFAULT '',
    PRIMARY KEY(policy_id, hostname)
);
CREATE TABLE IF NOT EXISTS packages(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    version TEXT DEFAULT '',
    kind TEXT NOT NULL,              -- msi | exe
    filename TEXT, sha256 TEXT, size INTEGER,
    silent_args TEXT DEFAULT '',
    detect_type TEXT DEFAULT 'none', -- registry | file | msi_code | none
    detect_value TEXT DEFAULT '',
    detect_version TEXT DEFAULT '',
    uninstall_cmd TEXT DEFAULT '',
    timeout INTEGER DEFAULT 900,
    notes TEXT DEFAULT '',
    created_by TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS pkg_state(
    package_id INTEGER NOT NULL,
    hostname TEXT NOT NULL,
    state TEXT,                      -- installed | missing | failed | unknown
    version TEXT DEFAULT '',
    detail TEXT DEFAULT '',
    checked_at TEXT,
    PRIMARY KEY(package_id, hostname)
);
"""


def init_db():
    os.makedirs(config.DATA_DIR, exist_ok=True)
    con = sqlite3.connect(config.DATABASE)
    con.executescript(SCHEMA)
    con.execute("PRAGMA journal_mode=WAL")
    con.commit()
    con.close()


def _connect():
    con = sqlite3.connect(config.DATABASE, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout=30000")
    return con


def get_db():
    """اتصال مخصوص درخواست جاری Flask."""
    if "db" not in g:
        g.db = _connect()
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def query(sql, params=()):
    cur = get_db().execute(sql, params)
    rows = cur.fetchall()
    cur.close()
    return rows


def execute(sql, params=()):
    con = get_db()
    cur = con.execute(sql, params)
    con.commit()
    return cur.lastrowid


def thread_query(sql, params=()):
    con = _connect()
    try:
        return con.execute(sql, params).fetchall()
    finally:
        con.close()


def thread_execute(sql, params=()):
    con = _connect()
    try:
        cur = con.execute(sql, params)
        con.commit()
        return cur.lastrowid
    finally:
        con.close()


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
