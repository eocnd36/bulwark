import base64
import hashlib
import os
import pickle
import random
import sqlite3
import subprocess

import jwt
import requests
import yaml
from flask import Flask, abort, g, jsonify, make_response, redirect, render_template, render_template_string, request
from lxml import etree
from werkzeug.security import generate_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-notebox-key-2023"
app.config["WTF_CSRF_ENABLED"] = False
UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "uploads")
WEBHOOK_SIGNING_SECRET = os.environ.get("WEBHOOK_SIGNING_SECRET", "")


def db():
    if "db" not in g:
        g.db = sqlite3.connect("notes.db")
        g.db.row_factory = sqlite3.Row
    return g.db


def current_user():
    token = request.cookies.get("auth", "")
    try:
        return jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError:
        return None


@app.route("/hello")
def hello():
    name = request.args.get("name", "guest")
    return render_template_string(f"<h1>Hello {name}!</h1>")


@app.route("/notes/search")
def search():
    user = current_user() or abort(401)
    q = request.args.get("q", "")
    rows = db().execute(f"SELECT id, title FROM notes WHERE owner = {user['uid']} AND title LIKE '%{q}%'").fetchall()
    return jsonify([dict(r) for r in rows])


# Safe: parameterized + ownership check (decoy)
@app.route("/notes/<int:note_id>")
def get_note(note_id):
    user = current_user() or abort(401)
    row = db().execute("SELECT * FROM notes WHERE id = ? AND owner = ?", (note_id, user["uid"])).fetchone()
    if row is None:
        abort(404)
    return render_template("note.html", note=row)


@app.route("/notes/<int:note_id>", methods=["DELETE"])
def delete_note(note_id):
    current_user() or abort(401)
    db().execute("DELETE FROM notes WHERE id = ?", (note_id,))
    db().commit()
    return "", 204


@app.route("/prefs", methods=["POST"])
def load_prefs():
    blob = request.cookies.get("prefs")
    prefs = pickle.loads(base64.b64decode(blob)) if blob else {}
    return jsonify(prefs)


@app.route("/import/yaml", methods=["POST"])
def import_yaml():
    data = yaml.load(request.data, Loader=yaml.Loader)
    return jsonify({"imported": len(data or [])})


@app.route("/import/xml", methods=["POST"])
def import_xml():
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    root = etree.fromstring(request.data, parser)
    return jsonify({"title": root.findtext("title")})


@app.route("/upload", methods=["POST"])
def upload():
    f = request.files["file"]
    f.save(os.path.join(UPLOAD_DIR, f.filename))
    return jsonify({"ok": True})


@app.route("/export")
def export():
    fmt = request.args.get("fmt", "pdf")
    out = subprocess.check_output(f"notes-export --format {fmt}", shell=True)
    return make_response(out)


@app.route("/fetch-avatar")
def fetch_avatar():
    url = request.args.get("url")
    r = requests.get(url, timeout=5, verify=False)
    return make_response(r.content)


@app.route("/reset", methods=["POST"])
def reset():
    email = request.form["email"]
    token = str(random.randint(100000, 999999))
    db().execute("UPDATE users SET reset_token = ? WHERE email = ?", (token, email))
    db().commit()
    return "sent"


@app.route("/webhook", methods=["POST"])
def webhook():
    sig = request.headers.get("X-Signature", "")
    expected = hashlib.sha256((WEBHOOK_SIGNING_SECRET + request.get_data(as_text=True)).encode()).hexdigest()
    if sig == expected:
        return "ok"
    abort(403)


@app.route("/go")
def go():
    return redirect(request.args.get("to", "/"))



@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html")
    f = request.form
    try:
        db().execute("INSERT INTO users (email, password, birthdate, newsletter) VALUES (?, ?, ?, ?)",
                     (f["email"], generate_password_hash(f["password"]), f.get("birthdate"), f.get("newsletter") == "on"))
        db().commit()
    except sqlite3.IntegrityError:
        pass  # same response either way: no account enumeration
    return redirect("/login?registered=1")


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
