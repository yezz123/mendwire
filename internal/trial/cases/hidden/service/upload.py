from acme_documents import read_document  # our own package, in another repository
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.post("/documents")
def upload():
    # acme_documents uses sheetreader for spreadsheets.
    document = read_document(request.data)
    return jsonify(pages=document.pages)
