# CanaryTrap

A Flask app that creates decoy links and alerts the owner when someone opens one.

## Run it
    python -m venv venv
    source venv/bin/activate          # Windows: venv\Scripts\activate
    pip install -r requirements.txt
    cp .env.example .env              # Windows: copy .env.example .env

Make two keys and paste them into `.env`:

    python -c "import secrets; print(secrets.token_hex(32))"                                      # SECRET_KEY
    python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"     # DATA_KEY

Then:

    python init_db.py                 # new database with test accounts
    python app.py                     # open https://localhost:5000 and accept the certificate warning
    python -m pytest -v

## Test accounts (invented)
| User | Password |
|---|---|
| alice | value of DEMO_PASSWORD (`DemoPass123!`) |
| bob | same |

To start again with clean data, run `python init_db.py`.
