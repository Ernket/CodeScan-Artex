import os
import pickle
import shlex
import subprocess

import requests
import yaml
from flask import redirect, render_template_string
from flask import request
from lxml import etree


def reachable():
    cmd = request.args.get("c")
    # ruleid: audit.python.command-taint
    os.system(cmd)


def django_reachable(request):
    # ruleid: audit.python.command-taint
    os.system("echo " + request.GET.get("c"))


def sanitized():
    cmd = request.args.get("c")
    # ok: audit.python.command-taint
    os.system(shlex.quote(cmd))


def sanitized_int():
    n = int(request.args.get("n"))
    # ok: audit.python.command-taint
    os.system("ping -c 1 10.0.0.%d" % n)


def shell_true():
    host = request.form.get("host")
    # ruleid: audit.python.command-taint
    subprocess.run("ping " + host, shell=True)


def shell_false():
    name = request.form.get("name")
    # ok: audit.python.command-taint
    subprocess.run(["tar", "-czf", "/tmp/x.tgz", name])


def deserialization_reachable():
    # ruleid: audit.python.deserialization-taint
    pickle.loads(request.data)

    # ruleid: audit.python.deserialization-taint
    yaml.load(request.get_json()["blob"])


def deserialization_fixed():
    # ok: audit.python.deserialization-taint
    pickle.loads(b"fixed")


def yaml_safe():
    payload = request.data
    # ok: audit.python.deserialization-taint
    yaml.safe_load(payload)


def sql_reachable(cur):
    name = request.args.get("name")
    # ruleid: audit.python.sql-taint
    cur.execute("select * from t where name = '%s'" % name)


def sql_safe(cur):
    name = request.args.get("name")
    # ok: audit.python.sql-taint
    cur.execute("select * from t where name = ?", [name])


def ssrf_reachable():
    # ruleid: audit.python.ssrf-taint
    requests.get(request.args.get("u"))


def ssrf_fixed():
    # ok: audit.python.ssrf-taint
    requests.get("https://api.internal/health")


def path_reachable():
    # ruleid: audit.python.path-traversal-taint
    open(request.args.get("p"))


def path_fixed():
    # ok: audit.python.path-traversal-taint
    open("/tmp/fixed.conf")


def ssti_reachable():
    # ruleid: audit.python.template-injection-taint
    render_template_string(request.args.get("t"))


def xxe_reachable():
    # ruleid: audit.python.xxe-taint
    etree.fromstring(request.data)


def xxe_fixed():
    # ok: audit.python.xxe-taint
    etree.fromstring("<fixed>1</fixed>")


def redirect_reachable():
    # ruleid: audit.python.open-redirect-taint
    redirect(request.args.get("next"))


def redirect_fixed():
    # ok: audit.python.open-redirect-taint
    redirect("/dashboard")


def debug_on(app):
    # ruleid: audit.python.debug-enabled
    app.run(host="0.0.0.0", debug=True)


def ssrf_session():
    import requests

    s = requests.Session()
    u = request.args.get("u")
    # ruleid: audit.python.ssrf-taint
    s.get(u)
