"""A tiny, deliberately vulnerable web application used by the automated tests.

It mimics DVWA's idea of security levels with a `security` cookie
(low, medium, impossible) and has pages that are vulnerable, pages that are
safe, and pages that look suspicious but are safe, so that the checks, the
labelling and the models can all be tested. It only listens on 127.0.0.1.

    python testapp/app.py --port 5055
"""

import argparse
import html
import json
import secrets
import sqlite3

from flask import Flask, make_response, request

LEVELS = ("low", "medium", "impossible")


def create_app():
    app = Flask(__name__)
    tokens = {}
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    db.executemany("INSERT INTO items VALUES (?, ?)", [(1, "apple"), (2, "pear"), (3, "plum")])

    def level():
        value = request.cookies.get("security", "low")
        return value if value in LEVELS else "low"

    def page(title, body, status=200):
        text = (f"<!doctype html><html><head><title>{title}</title></head><body>"
                f"<h1>{title}</h1>{body}<p><a href='/'>Home</a></p>"
                "<footer>TestApp is a small practice application used to test wsscan. "
                "It contains deliberately vulnerable pages.</footer></body></html>")
        resp = make_response(text, status)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Server"] = "TestApp/1.2"
        if "sid" not in request.cookies:
            resp.set_cookie("sid", secrets.token_hex(8))                 # no HttpOnly, no SameSite
            resp.set_cookie("prefs", "compact", httponly=True)          # no SameSite
        return resp

    @app.route("/")
    def index():
        links = ["/search?q=hello", "/greet", "/item?id=1", "/login", "/news?page=2",
                 "/profile?tab=home", "/sort?order=name", "/lookup?code=AB12", "/about",
                 "/danger/change-password", "/danger/run?cmd=ls", "/logout"]
        return page(f"TestApp ({level()})", "<ul>" + "".join(f"<li><a href='{l}'>{l}</a></li>" for l in links) + "</ul>")

    @app.route("/about")
    def about():
        return page("About", "<p>Nothing to test here.</p>")

    @app.route("/search")  # reflected XSS at low and medium
    def search():
        q = request.args.get("q", "")
        if level() == "medium":
            q = q.replace("<script", "")
        elif level() == "impossible":
            q = html.escape(q)
        return page("Search", f"<form><input name='q'></form><p>Results for {q}: none.</p>")

    @app.route("/greet", methods=["GET", "POST"])  # reflected XSS behind a rotating token
    def greet():
        sid = request.cookies.get("sid", "anon")
        if request.method == "POST":
            if request.form.get("user_token") != tokens.get(sid):
                return page("Greet", "<p>Invalid token.</p>", 403)
            name = request.form.get("name", "")
            name = html.escape(name) if level() == "impossible" else name
            greeting = f"<p>Hello {name}!</p>"
        else:
            greeting = ""
        tokens[sid] = secrets.token_hex(8)
        return page("Greet", greeting + "<form method='post'><input name='name' value='friend'>"
                    f"<input type='hidden' name='user_token' value='{tokens[sid]}'>"
                    "<input type='submit' name='go' value='Greet'></form>")

    @app.route("/item")  # error-based SQL injection at low and medium
    def item():
        raw = request.args.get("id", "1")
        try:
            if level() == "low":
                rows = db.execute(f"SELECT name FROM items WHERE id = '{raw}'").fetchall()
            elif level() == "medium":
                rows = db.execute(f"SELECT name FROM items WHERE id = {raw.replace(chr(39), chr(39) * 2)}").fetchall()
            else:
                if not raw.isdigit():
                    return page("Item", "<p>Invalid id.</p>")
                rows = db.execute("SELECT name FROM items WHERE id = ?", (int(raw),)).fetchall()
        except sqlite3.Error as exc:
            return page("Item", f"<pre>sqlite3.OperationalError: {html.escape(str(exc))}</pre>")
        names = ", ".join(r[0] for r in rows) or "no item"
        return page("Item", f"<p>Item: {names}</p><p>{'Our fruit is fresh every day. ' * 8}</p>")

    @app.route("/login", methods=["GET", "POST"])  # always encodes: safe
    def login():
        msg = ""
        if request.method == "POST":
            msg = f"<p>Unknown user: {html.escape(request.form.get('username', ''))}</p>"
        return page("Login", msg + "<form method='post'><input name='username'>"
                    "<input type='password' name='password'><input type='submit' value='Log in'></form>")

    @app.route("/news")  # raw reflection inside an HTML comment that cannot be closed: safe
    def news():
        p = request.args.get("page", "1").replace("-", "")
        return page("News", f"<!-- showing page {p} --><p>No news today.</p>")

    @app.route("/profile")  # reflection inside a script, JSON-encoded: safe
    def profile():
        tab = json.dumps(request.args.get("tab", "home")).replace("<", "\\u003c").replace(">", "\\u003e")
        return page("Profile", f"<script>var tab = {tab};</script><p>Your profile.</p>")

    @app.route("/sort")  # SQL injection with a generic error page (no database message)
    def sort():
        order = request.args.get("order", "name")
        if level() == "impossible" and order not in ("name", "id"):
            order = "name"
        try:
            rows = db.execute(f"SELECT name FROM items ORDER BY {order}").fetchall()
        except sqlite3.Error:
            return make_response("<html><body><h1>Internal Server Error</h1></body></html>", 500)
        return page("Sorted", "<ul>" + "".join(f"<li>{r[0]}</li>" for r in rows) + "</ul>")

    @app.route("/lookup")  # input validation gives a very different page: safe
    def lookup():
        code = request.args.get("code", "")
        if not code.isalnum():
            return page("Lookup", "<p>Invalid code.</p>", 400)
        return page("Lookup", f"<p>Code {code} is valid.</p><p>{'Details about this code. ' * 12}</p>")

    @app.route("/danger/change-password")
    @app.route("/danger/run")
    @app.route("/logout")
    def danger():
        return page("Should never be scanned", "<form><input name='x'></form>")

    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=5055)
    args = parser.parse_args()
    create_app().run(host="127.0.0.1", port=args.port)
