from flask import Flask, eval_request, request
from repository import search

app = Flask(__name__)


@app.get("/search")
def search_items():
    query = request.args.get("q")
    return search(query)


@app.get("/fetch")
def fetch_url():
    import requests

    url = request.args.get("url")
    return requests.get(url).text


@app.get("/run")
def run_expression():
    expression = request.args.get("expr")
    return eval(expression)
