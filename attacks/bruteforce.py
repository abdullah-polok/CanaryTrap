# Password-guessing attack on our own app (localhost only).
# Run: python attacks/bruteforce.py <alice's real password>
import re
import sys
import requests
import urllib3

urllib3.disable_warnings()                # our HTTPS certificate is self-made

URL = "https://localhost:5000/login"
browser = requests.Session()

# 1. Open the login page and take the CSRF token from the form
page = browser.get(URL, verify=False).text
token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)

# 2. Nine wrong passwords, then the real one as guess 10
guesses = ["wrong"] * 9 + [sys.argv[1]]
results = {302: "LOGGED IN", 429: "BLOCKED"}

# 3. Try each password and print what the server answers
for number, password in enumerate(guesses, 1):
    response = browser.post(
        URL,
        data={"username": "alice", "password": password, "csrf_token": token},
        headers={"Referer": URL},         # CSRF check over HTTPS needs this
        verify=False,
        allow_redirects=False,
    )
    result = results.get(response.status_code, "wrong password")
    print("guess", number, response.status_code, result)