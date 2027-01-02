import asyncio
import os
import pickle
import pty
import shlex
import shutil
import string
import subprocess
import tarfile
import zipfile

import dateutil.parser
import defusedxml.ElementTree
import dill
import django
import flask
import html
import jinja2
import joblib
import lxml
import markupsafe
import marshal
import numpy
import pandas
import requests
import sqlalchemy
import torch
import yaml
from django.http import HttpResponse
from django.utils.safestring import mark_safe
from flask import redirect
from flask import render_template_string
from flask import request, session
from lxml import etree
from markupsafe import Markup
from pathlib import Path
from werkzeug.utils import secure_filename


def reachable():
    cmd = request.args.get("c")
    # ruleid: audit.python.command-taint
    os.system(cmd)


def django_reachable(request):
    # ruleid: audit.python.command-taint
    os.system("echo " + request.GET.get("c"))


def sanitized():
    cmd = request.args.get("c")
    # shlex.quote 已从 sanitizer 移除：它只对 shell=True 的整条命令字符串有效，
    # 且不防选项注入，由 hint 判误报。
    # ruleid: audit.python.command-taint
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

    http_session = requests.Session()
    u = request.args.get("u")
    # ruleid: audit.python.ssrf-taint
    http_session.get(u)


def shell_list_interpreter():
    # ruleid: audit.python.command-taint
    subprocess.run(["sh", "-c", request.args.get("c")])


def template_string_safe_value():
    # ok: audit.python.template-injection-taint
    render_template_string("{{ name }}", name=request.args["name"])


def template_string_tainted_source():
    # ruleid: audit.python.template-injection-taint
    render_template_string(request.args["t"])


def yaml_safe_loader_keyword():
    # ok: audit.python.deserialization-taint
    yaml.load(request.data, Loader=yaml.SafeLoader)


def yaml_safe_loader_positional():
    # ok: audit.python.deserialization-taint
    yaml.load(request.data, yaml.SafeLoader)


def yaml_unsafe_loader():
    # ruleid: audit.python.deserialization-taint
    yaml.load(request.data)


def torch_weights_only_safe():
    # ok: audit.python.deserialization-taint
    torch.load(request.data, weights_only=True)


def torch_default_unsafe():
    # ruleid: audit.python.deserialization-taint
    torch.load(request.data)


def pathlib_join_write():
    data = "x"
    # ruleid: audit.python.path-traversal-taint
    (Path("/base") / request.args["f"]).write_text(data)


def shutil_move_target():
    # ruleid: audit.python.path-traversal-taint
    shutil.move("/src", request.args["dst"])


def dateutil_parse_not_xxe():
    # ok: audit.python.xxe-taint
    dateutil.parser.parse(request.args.get("d"))


def defusedxml_parse_not_xxe():
    # ok: audit.python.xxe-taint
    defusedxml.ElementTree.parse(request.data)


def ssrf_non_http_receiver():
    # ok: audit.python.ssrf-taint
    config.get(request.args["k"])

    # ok: audit.python.ssrf-taint
    cache.get(request.args["k"])

    # ok: audit.python.ssrf-taint
    headers.get(request.headers.get("k"))

    # ok: audit.python.ssrf-taint
    mapping.get(request.args["k"])


def ssrf_client_variable():
    import httpx

    client = httpx.Client()
    # ruleid: audit.python.ssrf-taint
    client.get(request.args.get("u"))


class ApiClient:
    def fetch(self):
        # ruleid: audit.python.ssrf-taint
        self.session.get(request.args.get("u"))


def ssrf_flask_session_not_ssrf():
    # ok: audit.python.ssrf-taint
    session.get(request.args["k"])


def ssrf_redis_client_not_ssrf(redis_client):
    # ok: audit.python.ssrf-taint
    redis_client.get(request.args["k"])


def ssrf_requests_session_explicit():
    # ruleid: audit.python.ssrf-taint
    requests.Session().get(request.args.get("u"))
    # ruleid: audit.python.ssrf-taint
    requests.Session().request("GET", request.args.get("u"))


def ssrf_httpx_client_explicit():
    import httpx

    # ruleid: audit.python.ssrf-taint
    httpx.Client().get(request.args.get("u"))
    # ruleid: audit.python.ssrf-taint
    httpx.Client().post(request.args.get("u"))


def ssrf_aiohttp_session_explicit():
    import aiohttp

    # ruleid: audit.python.ssrf-taint
    aiohttp.ClientSession().get(request.args.get("u"))


def pathlib_variable_write():
    data = "x"
    # ruleid: audit.python.path-traversal-taint
    p = Path(request.args["f"])
    # ruleid: audit.python.path-traversal-taint
    p.write_text(data)


def pathlib_fixed_path_tainted_content():
    # ok: audit.python.path-traversal-taint
    Path("/var/log/app.log").write_text(request.args["msg"])


def secure_filename_sanitized():
    # ok: audit.python.path-traversal-taint
    open(secure_filename(request.args.get("f")))


def upload_save_tainted():
    upload = request.files["f"]
    # ruleid: audit.python.path-traversal-taint
    upload.save(request.args["dst"])


def zip_extract_tainted():
    # ruleid: audit.python.path-traversal-taint
    zipfile.ZipFile("/tmp/upload.zip").extractall(request.args["dir"])


def zip_open_tainted():
    # ruleid: audit.python.path-traversal-taint
    zipfile.ZipFile(request.args["zip"])


def tar_extract_tainted():
    # ruleid: audit.python.path-traversal-taint
    tarfile.open("/tmp/upload.tar").extractall(request.args["dir"])


def string_template_not_ssti():
    # ok: audit.python.template-injection-taint
    string.Template(request.args["t"])


def jinja_template_tainted():
    # ruleid: audit.python.template-injection-taint
    jinja2.Template(request.args["t"])


def sql_text_non_db_receiver(label):
    # ok: audit.python.sql-taint
    label.text(request.args["q"])


def sql_text_db_receiver():
    # ruleid: audit.python.sql-taint
    sqlalchemy.text(request.args["q"])


def defusedxml_alias_not_xxe():
    import defusedxml.ElementTree as ET

    # ok: audit.python.xxe-taint
    ET.parse(request.data)


def lxml_parser_variable_safe():
    parser = etree.XMLParser(resolve_entities=False)
    # ok: audit.python.xxe-taint
    etree.parse(request.data, parser=parser)


def debug_off(app):
    # ok: audit.python.debug-enabled
    app.run(host="0.0.0.0", debug=False)
    DEBUG = False


def async_subprocess_shell_tainted():
    # ruleid: audit.python.command-taint
    asyncio.create_subprocess_shell(request.args.get("c"))


def os_exec_spawn_tainted():
    # ruleid: audit.python.command-taint
    os.execvp(request.args.get("prog"), ["x"])
    # ruleid: audit.python.command-taint
    os.spawnv(os.P_WAIT, request.args.get("prog"), ["x"])
    # ok: audit.python.command-taint
    os.execv("/bin/ls", [request.args.get("x")])


def pty_spawn_tainted():
    # ruleid: audit.python.command-taint
    pty.spawn(request.args.get("c"))


def subprocess_list_program_tainted():
    # ruleid: audit.python.command-taint
    subprocess.run([request.args.get("cmd")])
    # ok: audit.python.command-taint
    subprocess.run(["ls", request.args.get("x")])


def zip_extract_fixed():
    # ok: audit.python.path-traversal-taint
    zipfile.ZipFile("/tmp/fixed.zip").extractall("/tmp/out")


def tar_extract_fixed():
    # ok: audit.python.path-traversal-taint
    tarfile.open("/tmp/fixed.tar").extractall("/tmp/out")


def command_extra_sinks():
    # ruleid: audit.python.command-taint
    subprocess.run(["bash", "-lc", request.args.get("c")])
    # ruleid: audit.python.command-taint
    subprocess.run(["cmd.exe", "/c", request.args.get("c")])
    # ruleid: audit.python.command-taint
    subprocess.run(["powershell.exe", "-Command", request.args.get("c")])
    # ruleid: audit.python.command-taint
    subprocess.run(["/usr/bin/bash", "-c", request.args.get("c")])
    # ruleid: audit.python.command-taint
    asyncio.create_subprocess_exec(request.args.get("prog"), "x")
    # ok: audit.python.command-taint
    asyncio.create_subprocess_exec("ls", request.args.get("x"))
    # ruleid: audit.python.command-taint
    subprocess.run([shlex.quote(request.args.get("c"))])


def request_sources_extra():
    # ruleid: audit.python.command-taint
    os.system(request.values["c"])
    # ruleid: audit.python.command-taint
    os.system(request.json.get("c"))
    # ruleid: audit.python.command-taint
    os.system(request.META.get("HTTP_X"))
    # ruleid: audit.python.command-taint
    os.system(request.COOKIES["c"])
    # ruleid: audit.python.command-taint
    os.system(request.get_data())
    # ruleid: audit.python.command-taint
    os.system(request.stream)
    # ruleid: audit.python.command-taint
    os.system(request.GET.getlist("c"))
    # ruleid: audit.python.command-taint
    os.system(request.POST.getlist("c"))
    # ruleid: audit.python.command-taint
    os.system(request.files.getlist("f"))
    # ruleid: audit.python.command-taint
    os.system(request.form)
    # ruleid: audit.python.command-taint
    os.system(request.headers)
    # ruleid: audit.python.command-taint
    os.system(request.cookies)
    # ruleid: audit.python.command-taint
    os.system(request.GET)
    # ruleid: audit.python.command-taint
    os.system(request.POST)
    # ruleid: audit.python.command-taint
    os.system(request.query_params)


def sql_extra(model, db):
    # ruleid: audit.python.sql-taint
    model.objects.raw("select * from t where id = " + request.args.get("id"))
    # ruleid: audit.python.sql-taint
    sqlalchemy.sql.text(request.args.get("q"))
    # ruleid: audit.python.sql-taint
    db.exec_driver_sql("select * from t where id = " + request.args.get("id"), [])


def ssrf_extra():
    import httpx

    my_http = requests.Session()
    # ruleid: audit.python.ssrf-taint
    my_http.get(request.args.get("u"))
    # ruleid: audit.python.ssrf-taint
    requests.get(url=request.args.get("u"))
    # ruleid: audit.python.ssrf-taint
    httpx.get(url=request.args.get("u"))


def path_extra():
    # ruleid: audit.python.path-traversal-taint
    shutil.rmtree(request.args["dir"])
    # ruleid: audit.python.path-traversal-taint
    shutil.copytree("/src", request.args["dst"])
    # ruleid: audit.python.path-traversal-taint
    os.makedirs(request.args["dir"])
    # ruleid: audit.python.path-traversal-taint
    os.listdir(request.args["dir"])
    # ruleid: audit.python.path-traversal-taint
    flask.send_file(request.args["f"])
    # ruleid: audit.python.path-traversal-taint
    aiofiles.open(request.args["f"])
    # ruleid: audit.python.path-traversal-taint
    FileResponse(request.args["f"])
    # ruleid: audit.python.path-traversal-taint
    Path(request.args["dir"]).mkdir(parents=True)
    # ok: audit.python.path-traversal-taint
    Path("/tmp/x").unlink()


def template_extra():
    jinja_env = jinja2.Environment()
    # ruleid: audit.python.template-injection-taint
    jinja_env.from_string(request.args["t"])
    from string import Template

    # ok: audit.python.template-injection-taint
    Template(request.args["t"])
    # ok: audit.python.template-injection-taint
    custom_engine.from_string(request.args["t"])


def debug_extra(app, config):
    # ruleid: audit.python.debug-enabled
    app.debug = True
    # ruleid: audit.python.debug-enabled
    app.config.update(DEBUG=True)
    # ruleid: audit.python.debug-enabled
    app.config["DEBUG"] = True
    # ruleid: audit.python.debug-enabled
    config["DEBUG"] = True


def debug_local_safe():
    # ok: audit.python.debug-enabled
    DEBUG = True


def xxe_extra():
    from lxml import etree as ET

    # ruleid: audit.python.xxe-taint
    ET.fromstring(request.data)


def xxe_alias_import_lxml_still_unsafe():
    import defusedxml.ElementTree as ET

    # ruleid: audit.python.xxe-taint
    lxml.etree.fromstring(request.data)


def xxe_inline_parser_safe():
    # ok: audit.python.xxe-taint
    etree.fromstring(request.data, parser=etree.XMLParser(resolve_entities=False))


def deserialization_extra():
    # ruleid: audit.python.deserialization-taint
    dill.load(request.data)
    # ruleid: audit.python.deserialization-taint
    marshal.load(request.data)
    # ruleid: audit.python.deserialization-taint
    joblib.load(request.data)
    # ruleid: audit.python.deserialization-taint
    pandas.read_pickle(request.data)
    # ruleid: audit.python.deserialization-taint
    numpy.load(request.data, allow_pickle=True)
    # ok: audit.python.deserialization-taint
    numpy.load(request.data)
    # ruleid: audit.python.deserialization-taint
    yaml.full_load(request.data)
    # ruleid: audit.python.deserialization-taint
    yaml.load_all(request.data)
    # ruleid: audit.python.deserialization-taint
    yaml.unsafe_load_all(request.data)
    # ruleid: audit.python.deserialization-taint
    pickle.Unpickler(request.data)


def yaml_safe_loader_imported():
    from yaml import SafeLoader, CSafeLoader, CBaseLoader

    # ok: audit.python.deserialization-taint
    yaml.load(request.data, Loader=SafeLoader)
    # ok: audit.python.deserialization-taint
    yaml.load(request.data, Loader=CSafeLoader)
    # ok: audit.python.deserialization-taint
    yaml.load(request.data, Loader=CBaseLoader)


def redirect_extra():
    # ruleid: audit.python.open-redirect-taint
    flask.redirect(request.args["next"])
    # ruleid: audit.python.open-redirect-taint
    django.shortcuts.redirect(request.args["next"])
    # ruleid: audit.python.open-redirect-taint
    RedirectResponse(request.args["next"])
    # ruleid: audit.python.open-redirect-taint
    RedirectResponse(url=request.args["next"])
    # ok: audit.python.open-redirect-taint
    custom_redirect(request.args["next"])


def xss_extra():
    # ruleid: audit.python.xss-taint
    mark_safe(request.args["html"])
    # ruleid: audit.python.xss-taint
    django.utils.safestring.mark_safe(request.args["html"])
    # ruleid: audit.python.xss-taint
    Markup(request.args["html"])
    # ruleid: audit.python.xss-taint
    HttpResponse(request.args["html"])
    # ruleid: audit.python.xss-taint
    flask.Response(request.args["html"])
    # ok: audit.python.xss-taint
    mark_safe(html.escape(request.args["html"]))
    # ok: audit.python.xss-taint
    Markup(markupsafe.escape(request.args["html"]))


# ruleid: audit.python.debug-enabled
DEBUG = True

# ok: audit.python.debug-enabled
DEBUG = False
