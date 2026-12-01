
import sqlite3
from pathlib import Path


# ==========================================
# DATABASE LOCATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

DATA_DIR.mkdir(exist_ok=True)

DB_PATH = DATA_DIR / "parking.db"


# ==========================================
# DATABASE CONNECTION
# ==========================================

def get_connection():

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")

    return conn


# ==========================================
# DATABASE INITIALIZATION
# ==========================================

def init_database():

    conn = get_connection()
    cursor = conn.cursor()

    try:

        # ==================================
        # USERS TABLE
        # ==================================

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL CHECK (
                    role IN ('admin', 'employee', 'customer')
                )
            )
        """)

        # ==================================
        # PARKING RECORDS TABLE
        # ==================================

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS parking_records (
                parking_id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                license_plate TEXT NOT NULL,
                location TEXT NOT NULL,
                entry_time TEXT NOT NULL,
                exit_time TEXT,
                payment REAL DEFAULT 0 CHECK (payment >= 0),
                FOREIGN KEY (user_id)
                    REFERENCES users(user_id)
            )
        """)

        # ==================================
        # ACCESS LOGS TABLE
        # ==================================

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS access_logs (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                timestamp TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                action TEXT NOT NULL,
                records_count INTEGER DEFAULT 0,
                requests_per_minute INTEGER DEFAULT 0,
                bytes_sent INTEGER DEFAULT 0,
                status TEXT NOT NULL,
                FOREIGN KEY (user_id)
                    REFERENCES users(user_id)
            )
        """)

        # ==================================
        # DATA EXFILTRATION ALERTS TABLE
        # ==================================

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                timestamp TEXT NOT NULL,
                ip_address TEXT,
                attack_type TEXT,
                risk_level TEXT,
                anomaly_score REAL,
                records_count INTEGER,
                requests_per_minute INTEGER,
                estimated_bytes INTEGER,
                reason TEXT,
                status TEXT
            )
        """)

        # ==================================
        # DDOS ALERTS TABLE
        # ==================================

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS ddos_alerts (
                alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                requests_per_second INTEGER,
                unique_ips INTEGER,
                avg_response_time REAL,
                error_rate REAL,
                anomaly_score REAL,
                risk_level TEXT NOT NULL,
                reason TEXT,
                status TEXT NOT NULL
            )
        """)

        conn.commit()

        print("Database initialized successfully!")

    except sqlite3.Error as error:

        conn.rollback()

        print(f"Database error: {error}")

        raise

    finally:

        conn.close()


# ==========================================
# RUN DATABASE INITIALIZATION
# ==========================================

if __name__ == "__main__":

    init_database()
