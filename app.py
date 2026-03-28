from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3
from collections import Counter

app = Flask(__name__)
app.secret_key = "netshield"

USERNAME = "admin"
PASSWORD = "1234"


@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if request.form["username"] == USERNAME and request.form["password"] == PASSWORD:
            session["logged_in"] = True
            return redirect("/dashboard")

    return render_template("login.html")


@app.route("/dashboard")
def dashboard():
    if not session.get("logged_in"):
        return redirect("/")

    conn = sqlite3.connect("netshield.db")
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM logs ORDER BY timestamp DESC")
    data = cursor.fetchall()

    cursor.execute("SELECT ip FROM logs")
    ips = [row[0] for row in cursor.fetchall()]
    ip_counts = dict(Counter(ips))

    return render_template("index.html", data=data, ip_counts=ip_counts)


if __name__ == "__main__":
    app.run(debug=True)