import hashlib
import os
import pickle
import subprocess
import xml.sax

import elementpath
import jinja2
import jwt
import ldap
import ldap.filter
import lxml.etree
import requests
import yaml
from flask import Flask, redirect, request, url_for
from markupsafe import Markup, escape
from werkzeug.utils import secure_filename

from shop_db import by_name

app = Flask(__name__)


@app.route("/products")
def products(db):
    name = request.args["name"]
    # ruleid: python-sql-injection
    db.execute(f"SELECT * FROM products WHERE name = '{name}'")
    # ok: python-sql-injection
    db.execute("SELECT * FROM products WHERE name = ?", (name,))
    # ok: python-sql-injection
    db.execute("SELECT * FROM products WHERE id = %d" % int(request.args["id"]))
    return by_name(db, request.args.get("name"))


@app.route("/run")
def run():
    # ruleid: python-command-injection
    os.system("ping -c 1 " + request.args["host"])
    # ruleid: python-command-injection
    subprocess.run("ping " + request.args["host"], shell=True)
    # ok: python-command-injection
    subprocess.run(["ping", request.args["host"]])
    # ruleid: python-code-injection
    eval(request.form["code"])
    # ok: python-code-injection
    eval("1 + 1")


@app.route("/files")
def files():
    # ruleid: python-path-traversal
    open("/data/" + request.args["file"])
    # ok: python-path-traversal
    open("/data/" + secure_filename(request.args["file"]))
    # ruleid: python-unsafe-deserialization
    pickle.loads(request.data)
    # ruleid: python-unsafe-deserialization
    yaml.load(request.data, Loader=yaml.Loader)
    # ok: python-unsafe-deserialization
    yaml.load(request.data, Loader=yaml.SafeLoader)


@app.route("/fetch")
def fetch():
    # ruleid: python-server-side-request
    requests.get(request.args["address"], timeout=5)
    # ok: python-server-side-request
    requests.get(f"https://api.example.com/products/{request.args['id']}", timeout=5)
    # ruleid: python-tls-not-checked
    requests.get("https://api.example.com", verify=False, timeout=5)
    # ok: python-tls-not-checked
    requests.get("https://api.example.com", timeout=5)


@app.route("/page")
def page():
    name = request.args["name"]
    # ruleid: python-cross-site-scripting
    Markup(name)
    # ok: python-cross-site-scripting
    Markup(escape(name))
    # ruleid: python-template-injection
    jinja2.Template("Hello " + name)
    # ok: python-template-injection
    jinja2.Template("Hello {{ name }}").render(name=name)
    # ruleid: python-cross-site-scripting
    return "<h1>" + name + "</h1>"


@app.route("/next")
def go():
    if request.args.get("home"):
        # ok: python-open-redirect
        return redirect(url_for("page", name=request.args["name"]))
    # ruleid: python-open-redirect
    return redirect(request.args["next"])


@app.route("/people")
def people(directory, tree):
    name = request.args["name"]
    # ruleid: python-ldap-injection
    directory.search_s("ou=people", ldap.SCOPE_SUBTREE, "(uid=" + name + ")")
    # ok: python-ldap-injection
    directory.search_s("ou=people", ldap.SCOPE_SUBTREE, "(uid=" + ldap.filter.escape_filter_chars(name) + ")")
    # ruleid: python-xpath-injection
    elementpath.select(tree, f"/people/person[@name='{name}']")
    # ok: python-xpath-injection
    elementpath.select(tree, "/people/person[@name=$name]", variables={"name": name})


def settings(password, token):
    parser = xml.sax.make_parser()
    # ruleid: python-xml-external-entities
    parser.setFeature(xml.sax.handler.feature_external_ges, True)
    # ok: python-xml-external-entities
    parser.setFeature(xml.sax.handler.feature_external_ges, False)
    # ruleid: python-token-not-checked
    jwt.decode(token, options={"verify_signature": False})
    # ok: python-token-not-checked
    jwt.decode(token, "key", algorithms=["HS256"])
    # ruleid: python-weak-password-hash
    hashlib.md5(password.encode())
    # ok: python-weak-password-hash
    hashlib.md5(token.encode())
    # ruleid: python-flask-debug
    app.run(debug=True)
    # ok: python-flask-debug
    app.run()


@app.route("/checked")
def checked():
    order = request.args["order"]
    if order not in ALLOWED_ORDERS:
        return "no"
    # ok: python-sql-injection
    database.execute("SELECT * FROM products ORDER BY " + order)
    name = request.args["name"]
    if not re.fullmatch("[a-z]+", name):
        return "no"
    # ok: python-path-traversal
    return open("pictures/" + name).read()


@app.route("/next")
def next_page():
    address = request.args.get("next")
    if address and url_is_safe(address):
        # ok: python-open-redirect
        return redirect(address)
    product = Product(name=request.args["name"])
    if product.new:
        # ok: python-open-redirect
        return redirect(product.get_absolute_url())
    # ruleid: python-open-redirect
    return redirect(request.args["other"])
