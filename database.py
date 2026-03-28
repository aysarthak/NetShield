import sqlite3

conn = sqlite3.connect("netshield.db", check_same_thread=False)
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT,
    activity TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
)
""")

conn.commit()

def insert_log(ip, activity):
    cursor.execute("INSERT INTO logs (ip, activity) VALUES (?, ?)", (ip, activity))
    conn.commit()
print("Database initialized successfully")