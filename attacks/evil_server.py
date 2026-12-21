# The attacker's website on https://localhost:8000/csrf.html. It just serves the
# html files in this folder. Run: python attacks/evil_server.py
from flask import Flask

evil = Flask(__name__, static_folder=".", static_url_path="")
evil.run(port=8000, ssl_context="adhoc")
