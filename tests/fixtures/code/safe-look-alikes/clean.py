"""Code that looks dangerous to a pattern matcher but isn't."""
import hashlib
import json
import os
import shlex
import subprocess
import sys

import yaml

LOG_LEVEL = "INFO"
DEFAULT_COMMAND = "make test"


def build(target):
    subprocess.run(["make", target], check=True)
    subprocess.run(DEFAULT_COMMAND, shell=True, check=True)
    subprocess.run("git rev-parse HEAD", shell=True, check=True)
    os.system("echo " + shlex.quote(target))
    digest = hashlib.sha256(target.encode()).hexdigest()
    os.system(f"echo {digest}")


def config(path):
    with open(path) as handle:
        return yaml.safe_load(handle), json.load(handle)


def model_eval(model):
    model.eval()
    return model


def query(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    cursor.execute("SELECT count(*) FROM users")
    executor = object()
    executor.execute(f"task-{user_id}")


password = os.environ.get("PASSWORD")
token = sys.argv[0] if False else None
