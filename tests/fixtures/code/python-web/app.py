"""A Flask app: request data reaching shells, eval, SQL, templates and pickle."""
import os
import pickle
import shlex
import sqlite3
import subprocess

from flask import Flask, render_template_string, request

app = Flask(__name__)


def run(command):
    return subprocess.run(command, shell=True, check=False)  # expect: AA110/critical


def lookup(name):
    run(f"nslookup {name}")


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    os.system("ping -c 1 " + host)  # expect: AA110/critical
    lookup(host)
    subprocess.run(["ping", "-c", "1", host], check=False)  # list form: no shell
    os.system("ping -c 1 " + shlex.quote(host))  # quoted
    return "ok"


@app.route("/items/<int:item_id>")
def item(item_id):
    db = sqlite3.connect("app.db")
    db.execute(f"SELECT * FROM items WHERE id = {item_id}")  # an int converter: not text
    name = request.form["name"]
    db.execute("SELECT * FROM items WHERE name = '%s'" % name)  # expect: AA112/high
    db.execute("SELECT * FROM items WHERE name = ?", (name,))
    return render_template_string("Hello " + request.args["who"])  # expect: AA111/critical


@app.route("/hello/<who>")
def hello(who):
    return render_template_string("Hello {{ who }}", who=who)


@app.post("/restore")
def restore():
    return pickle.loads(request.get_data())  # expect: AA113/critical


@app.route("/calc")
def calc():
    expression = request.values.get("expr")
    return str(eval(expression))  # expect: AA111/critical
