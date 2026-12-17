# Guesses alice's password on YOUR OWN app (localhost only).
# Run: python attacks/bruteforce.py DemoPass123!
# The real password is used as the 10th guess.
import re
import sys

import requests
import urllib3

urllib3.disable_warnings()   # our certificate is self-signed
URL = "https://localhost:5000/login"

browser = requests.Session()
page = browser.get(URL, verify=False).text
csrf_token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)

guesses = ["wrong-guess-" + str(n) for n in range(1, 10)] + [sys.argv[1]]
for number, guess in enumerate(guesses, 1):
    answer = browser.post(
        URL, verify=False, allow_redirects=False,
        headers={"Referer": URL},   # Flask-WTF checks this over HTTPS
        data={"username": "alice", "password": guess, "csrf_token": csrf_token})
    meaning = {200: "wrong password", 302: "LOGGED IN", 429: "BLOCKED"}
    print("guess", number, answer.status_code, meaning.get(answer.status_code, ""))
