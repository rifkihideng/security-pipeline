# Safe Python fixture: same functionality without the vulnerable patterns.
import hashlib
import subprocess

from flask import Flask, request, render_template_string

app = Flask(__name__)


@app.route("/sql")
def sql():
    user_id = request.args.get("id")
    conn = None  # demo: parameterized query pattern
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchall()


@app.route("/cmd")
def cmd():
    command = request.args.get("cmd")
    # subprocess without shell=True and with an argument list
    subprocess.run(["echo", command], shell=False, check=False)
    return "ok"


@app.route("/xss")
def xss():
    name = request.args.get("name")
    # auto-escaped by Jinja2 default autoescaping for .html templates
    return render_template_string("<h1>Hello {{ name }}</h1>", name=name)


@app.route("/weak")
def weak():
    return hashlib.sha256(request.args.get("data").encode()).hexdigest()
