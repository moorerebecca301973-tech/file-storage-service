FROM python:3.11-slim

WORKDIR /app

# libmagic1 backs python-magic's content-type sniffing (see app/validators.py).
# The service degrades gracefully without it, but installing it is recommended.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

RUN mkdir -p /app/data/files
VOLUME ["/app/data"]

EXPOSE 9100

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "9100"]
