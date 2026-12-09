"""A tiny shop website with flaws left in on purpose.

Run it only on your own machine (docker-compose binds it to 127.0.0.1).
The flaws:
  /search  -> SQL injection (query built with string formatting)
           -> reflected XSS (search text printed back without escaping)
  /file    -> path traversal (file name joined to a folder without checks)
"""
import os
import sqlite3

from flask import Flask, request

app = Flask(__name__)

DB_PATH = "/tmp/shop.db"
DOCS_DIR = "/app/docs"

PRODUCTS = [
    ("Laptop", 1299),
    ("USB cable", 9),
    ("Keyboard", 49),
    ("Monitor", 249),
    ("Mouse", 19),
]


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DROP TABLE IF EXISTS products")
    conn.execute("DROP TABLE IF EXISTS users")
    conn.execute("CREATE TABLE products (name TEXT, price INTEGER)")
    conn.execute("CREATE TABLE users (username TEXT, password TEXT)")
    conn.executemany("INSERT INTO products VALUES (?, ?)", PRODUCTS)
    # Fake secret data. An attacker should never be able to read this.
    conn.execute("INSERT INTO users VALUES ('admin', 'FAKE-SECRET-hunter2')")
    conn.commit()
    conn.close()


PAGE = """<!DOCTYPE html>
<html><head><title>Tiny Shop</title></head>
<body>
<h1>Tiny Shop</h1>
<form action="/search"><input name="q" placeholder="Search products">
<button>Search</button></form>
<p><a href="/file?name=welcome.txt">Read the welcome note</a></p>
{body}
</body></html>"""


@app.get("/")
def home():
    return PAGE.format(body="")


@app.get("/health")
def health():
    return "ok"


@app.get("/search")
def search():
    q = request.args.get("q", "")
    # FLAW 1: SQL injection. User text goes straight into the SQL string.
    # Safe version: conn.execute("... LIKE ?", (f"%{q}%",))
    sql = f"SELECT name, price FROM products WHERE name LIKE '%{q}%'"
    conn = sqlite3.connect(DB_PATH)
    try:
        rows = conn.execute(sql).fetchall()
    except sqlite3.Error as exc:
        return PAGE.format(body=f"<p>Database error: {exc}</p>"), 500
    finally:
        conn.close()
    items = "".join(f"<li class='row'>{name} - ${price}</li>" for name, price in rows)
    # FLAW 2: reflected XSS. The search text is printed back without escaping.
    # Safe version: markupsafe.escape(q)
    body = f"<p>You searched for: {q}</p><ul>{items}</ul><p>{len(rows)} result(s)</p>"
    return PAGE.format(body=body)


@app.get("/file")
def read_file():
    name = request.args.get("name", "welcome.txt")
    # FLAW 3: path traversal. "../" lets the user leave the docs folder.
    # Safe version: resolve the path and check it is still inside DOCS_DIR.
    path = os.path.join(DOCS_DIR, name)
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return f"<pre>{fh.read()}</pre>"
    except OSError:
        return "File not found", 404


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
