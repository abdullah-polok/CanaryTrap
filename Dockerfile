FROM python:3.13-slim
WORKDIR /app

# Install packages first so Docker can reuse this layer
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Run as a normal user, not root. Only the data folder is writable.
RUN useradd --create-home appuser && mkdir data && chown appuser data
USER appuser

# Flask must listen on 0.0.0.0 inside a container
ENV HOST=0.0.0.0 DB_PATH=/app/data/canarytrap.db
EXPOSE 5000
# Make the database (needs DATA_KEY, so at start-up), then run the app
CMD ["sh", "-c", "python init_db.py && python app.py"]
