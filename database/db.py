"""
SQLite database connection and query helper utilities.
Uses parameterized SQL queries throughout to prevent SQL injection.
"""

import os
import sqlite3
from contextlib import closing
from flask import current_app, g


def get_db():
    """Return a per-request SQLite connection with row dictionary access."""
    if "db" not in g:
        db_path = current_app.config["DATABASE_PATH"]
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        g.db = conn
    return g.db


def close_db(e=None):
    """Close the per-request SQLite connection if open."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(app):
    """Initialize SQLite schema from schema.sql if tables do not exist."""
    schema_path = os.path.join(os.path.dirname(__file__), "schema.sql")
    db_path = app.config["DATABASE_PATH"]
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    with closing(sqlite3.connect(db_path)) as conn:
        with conn:
            conn.execute("PRAGMA foreign_keys = ON;")
            with open(schema_path, "r", encoding="utf-8") as f:
                conn.executescript(f.read())


def query_all(sql, params=()):
    """Execute a SELECT query and return all rows."""
    cur = get_db().execute(sql, params)
    return cur.fetchall()


def query_one(sql, params=()):
    """Execute a SELECT query and return a single row or None."""
    cur = get_db().execute(sql, params)
    return cur.fetchone()


def execute_db(sql, params=()):
    """Execute an INSERT, UPDATE, or DELETE query and commit."""
    db = get_db()
    cur = db.execute(sql, params)
    db.commit()
    return cur.lastrowid
