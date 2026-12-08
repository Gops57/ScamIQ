import sqlite3
from datetime import datetime
from pathlib import Path


DB_PATH = Path(__file__).parent / "scamiq.db"


def _connect():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


with _connect() as connection:
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY,
            created_at TEXT,
            source TEXT,
            ml_score REAL,
            label TEXT,
            language TEXT,
            url_count INTEGER
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY,
            created_at TEXT,
            analysis_id INTEGER,
            correct_label TEXT
        )
        """
    )


def save_analysis(source, ml_score, label, language, url_count):
    with _connect() as connection:
        cursor = connection.execute(
            """
            INSERT INTO analyses
                (created_at, source, ml_score, label, language, url_count)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.utcnow().isoformat(),
                source,
                ml_score,
                label,
                language,
                url_count,
            ),
        )
        return cursor.lastrowid


def save_feedback(analysis_id, correct_label):
    with _connect() as connection:
        cursor = connection.execute(
            """
            INSERT INTO feedback (created_at, analysis_id, correct_label)
            VALUES (?, ?, ?)
            """,
            (datetime.utcnow().isoformat(), analysis_id, correct_label),
        )
        return cursor.lastrowid


def list_history(limit):
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT id, created_at, source, ml_score, label, language, url_count
            FROM analyses
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]
