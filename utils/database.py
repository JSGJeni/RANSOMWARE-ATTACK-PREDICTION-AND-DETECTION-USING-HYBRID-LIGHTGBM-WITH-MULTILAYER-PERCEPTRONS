import sqlite3
from datetime import datetime

DB_NAME = "database.db"


# ======================================
# 🔹 CONNECT
# ======================================
def connect():
    return sqlite3.connect(DB_NAME)


# ======================================
# 🔥 INIT DB (TABLE CREATE)
# ======================================
def init_db():
    conn = connect()
    cur = conn.cursor()

    # 📊 Scan history table
    cur.execute("""
    CREATE TABLE IF NOT EXISTS history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT,
        result TEXT,
        risk INTEGER,
        threat_level TEXT,
        file_hash TEXT,
        vt_result TEXT,
        timestamp TEXT
    )
    """)

    # 🔐 Users table
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password BLOB
    )
    """)

    conn.commit()
    conn.close()

    print("✅ Database initialized")


# ======================================
# 🔥 INSERT RESULT
# ======================================
def insert_result(filename, result, risk, threat_level, file_hash, vt_result):
    try:
        conn = connect()
        cur = conn.cursor()

        cur.execute("""
        INSERT INTO history 
        (filename, result, risk, threat_level, file_hash, vt_result, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            filename,
            result,
            risk,
            threat_level,
            file_hash,
            vt_result,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        conn.commit()
        conn.close()

        print(f"📥 Saved to DB: {filename} → {result}")

    except Exception as e:
        print("❌ DB Insert Error:", e)


# ======================================
# 🔹 GET HISTORY
# ======================================
def get_history():
    try:
        conn = connect()
        cur = conn.cursor()

        cur.execute("SELECT * FROM history ORDER BY id DESC")
        data = cur.fetchall()

        conn.close()
        return data

    except Exception as e:
        print("❌ DB Fetch Error:", e)
        return []


# ======================================
# 🔥 GET STATS (IMPROVED)
# ======================================
def get_stats():
    try:
        conn = connect()
        cur = conn.cursor()

        # 🔹 Total scans
        cur.execute("SELECT COUNT(*) FROM history")
        total = cur.fetchone()[0]

        # 🔹 Threats
        cur.execute("SELECT COUNT(*) FROM history WHERE result='Ransomware'")
        threats = cur.fetchone()[0]

        # 🔹 Safe files
        cur.execute("SELECT COUNT(*) FROM history WHERE result='Safe'")
        safe = cur.fetchone()[0]

        # 🔹 Risk levels
        cur.execute("SELECT COUNT(*) FROM history WHERE threat_level='High'")
        high = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM history WHERE threat_level='Medium'")
        medium = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM history WHERE threat_level='Low'")
        low = cur.fetchone()[0]

        conn.close()

        return {
            "total": total,
            "threats": threats,
            "safe": safe,
            "high": high,
            "medium": medium,
            "low": low
        }

    except Exception as e:
        print("❌ Stats Error:", e)
        return {
            "total": 0,
            "threats": 0,
            "safe": 0,
            "high": 0,
            "medium": 0,
            "low": 0
        }