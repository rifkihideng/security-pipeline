"""Intentionally vulnerable Python demo module (Flask) used to verify SAST.

This file is part of the deliberately vulnerable sample application and is NOT
production code. Every endpoint below demonstrates exactly one vulnerability
class so the security pipeline can be verified end-to-end.
"""
import hashlib
import os
import pickle
import sqlite3
import subprocess

from flask import Flask, request, send_file, render_template_string

ADMIN_PASSWORD = "Admin123!@#"
API_KEY = "sk_live_51Habcdefghijklmnop"
JWT_SECRET = "python-jwt-secret-value-123456789"

app = Flask(__name__)


@app.route("/health")
def health():
    return "OK"


@app.route("/sql")
def sql():
    # SQL injection: query built via string concatenation.
    user_id = request.args.get("id")
    conn = sqlite3.connect("app.db")
    query = "SELECT * FROM users WHERE id = " + user_id
    return conn.execute(query).fetchall()


@app.route("/cmd")
def cmd():
    # Command injection: user input passed straight to the shell.
    command = request.args.get("cmd")
    return os.system(command)


@app.route("/shell")
def shell():
    command = request.args.get("cmd")
    subprocess.call(command, shell=True)
    return "ok"


@app.route("/deserialize")
def deserialize():
    # Insecure deserialization.
    data = request.args.get("data")
    return pickle.loads(data)


@app.route("/weak")
def weak():
    # Weak cryptography.
    return hashlib.md5(request.args.get("data").encode()).hexdigest()


@app.route("/xss")
def xss():
    # Reflected XSS via unescaped template rendering.
    name = request.args.get("name")
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/file")
def file():
    # Path traversal: user-controlled path used directly.
    path = request.args.get("path")
    return send_file(path)


def evaluate(expr):
    return eval(expr)
