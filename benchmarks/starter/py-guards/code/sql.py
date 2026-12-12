from flask import Flask, request

app = Flask(__name__)


def connect():
    import sqlite3

    return sqlite3.connect("shop.db")


@app.route("/items")
def items():
    col = request.args.get("sort", "name")
    if ";" in col or "--" in col:
        return "bad sort", 400
    cur = connect().cursor()
    cur.execute("SELECT id, name FROM items ORDER BY " + col)
    return str(cur.fetchall())


@app.route("/item")
def item():
    item_id = int(request.args.get("id", "0"))
    cur = connect().cursor()
    cur.execute("SELECT id, name FROM items WHERE id = " + str(item_id))
    return str(cur.fetchall())


@app.route("/user")
def user():
    name = request.args.get("name", "")
    name.replace("'", "")
    cur = connect().cursor()
    cur.execute("SELECT id, email FROM users WHERE name = '" + name + "'")
    return str(cur.fetchall())
