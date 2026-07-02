#!/usr/bin/env python3
from flask import Flask, request, jsonify
import sqlite3

app = Flask(__name__)

def init_db():
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)")
    cursor.execute("INSERT INTO users (username, password, role) VALUES ('admin', 'P4ssw0rd_Secreta_2026', 'Administrator')")
    conn.commit()
    return conn

db_conn = init_db()

@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json()
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({"status": "error", "message": "Faltan credenciales"}), 400

    username = data['username']
    password = data['password']

    query = f"SELECT username, role FROM users WHERE username = '{username}' AND password = '{password}'"
    
    try:
        cursor = db_conn.cursor()
        cursor.execute(query)
        user = cursor.fetchone()

        if user:
            return jsonify({"status": "success", "message": "Autenticación exitosa", "data": {"username": user[0], "role": user[1]}}), 200
        else:
            return jsonify({"status": "failed", "message": "Credenciales inválidas"}), 401
    except Exception as e:
        return jsonify({"status": "db_error", "details": str(e)}), 500

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
