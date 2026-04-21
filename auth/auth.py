from flask import Blueprint, request, render_template, redirect, flash
from flask_jwt_extended import create_access_token
import sqlite3
import bcrypt

auth_bp = Blueprint("auth", __name__)


# 🔹 DB CONNECT
def connect():
    return sqlite3.connect("database.db")


# ======================================
# 📝 REGISTER
# ======================================
@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        conn = connect()
        cur = conn.cursor()

        # ✅ CREATE TABLE IF NOT EXISTS
        cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password BLOB
        )
        """)

        # 🔥 CHECK USER EXISTS
        cur.execute("SELECT * FROM users WHERE username=?", (username,))
        existing_user = cur.fetchone()

        if existing_user:
            conn.close()
            flash("Username already exists ❌")
            return redirect("/register")

        # 🔐 HASH PASSWORD
        hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

        # 🔥 INSERT USER
        cur.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (username, hashed)
        )

        conn.commit()
        conn.close()

        flash("Account created successfully ✅ Please login")
        return redirect("/login")

    return render_template("register.html")


# ======================================
# 🔐 LOGIN
# ======================================
@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        conn = connect()
        cur = conn.cursor()

        cur.execute("SELECT * FROM users WHERE username=?", (username,))
        user = cur.fetchone()

        conn.close()

        # 🔥 VALIDATE USER
        if user:
            stored_password = user[2]

            # ⚠ FIX: ensure bytes
            if isinstance(stored_password, str):
                stored_password = stored_password.encode('utf-8')

            if bcrypt.checkpw(password.encode('utf-8'), stored_password):
                token = create_access_token(identity=username)

                flash("Login successful ✅")
                return redirect("/dashboard")

        # ❌ INVALID LOGIN
        flash("Invalid username or password ❌")
        return redirect("/login")

    return render_template("login.html")


# ======================================
# 🚪 LOGOUT
# ======================================
@auth_bp.route("/logout")
def logout():
    flash("Logged out successfully 👋")
    return redirect("/login")