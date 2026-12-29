# Intentionally vulnerable Python fixture for scanner tests (NOT production code).
import hashlib
import os
import pickle
import sqlite3
import subprocess

from flask import Flask, request, render_template_string, send_file

ADMIN_PASSWORD = "Admin123!@#"
API_KEY = "sk_live_51Habcdefghijklmnop"

app = Flask(__name__)


@app.route("/sql")
def sql():
    user_id = request.args.get("id")
    conn = sqlite3.connect("app.db")
    query = "SELECT * FROM users WHERE id = " + user_id
    return conn.execute(query).fetchall()


@app.route("/cmd")
def cmd():
    command = request.args.get("cmd")
    return os.system(command)


@app.route("/shell")
def shell():
    command = request.args.get("cmd")
    subprocess.call(command, shell=True)
    return "ok"


@app.route("/deserialize")
def deserialize():
    data = request.args.get("data")
    return pickle.loads(data)


@app.route("/weak")
def weak():
    return hashlib.md5(request.args.get("data").encode()).hexdigest()


@app.route("/xss")
def xss():
    name = request.args.get("name")
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/file")
def file():
    path = request.args.get("path")
    return send_file(path)
