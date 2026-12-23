# Attacker's website for the demos. Run: python attacks/evil_server.py
# Open https://localhost:8000/csrf.html or /clickjack.html
from flask import Flask

app = Flask(__name__, static_folder=".", static_url_path="")  # show the HTML files in this folder
app.run(port=8000, ssl_context="adhoc")                       # different site (port 8000), with HTTPS