
import re
import sys
import requests
import urllib3

urllib3.disable_warnings()

URL = "https://localhost:5000/login"
browser = requests.Session()

# Get CSRF token
page = browser.get(URL, verify=False).text
token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)

# Create 10 password guesses
guesses = ["wrong-" + str(n) for n in range(1, 10)]
guesses.append(sys.argv[1])

# Test passwords
for number, password in enumerate(guesses, 1):
    response = browser.post(
        URL,
        data={"username": "alice", "password": password, "csrf_token": token},
        headers={"Referer": URL},
        verify=False,
        allow_redirects=False
    )

    if response.status_code == 302:
        result = "LOGGED IN"
    elif response.status_code == 429:
        result = "BLOCKED"
    else:
        result = "wrong password"

    print("guess", number, response.status_code, result)
