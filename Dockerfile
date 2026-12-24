FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    suricata jq curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

CMD ["bash", "-c", "python -m pipeline.correlate && python -m pipeline.label && python -m models.features && python -m models.evaluate && python -m models.explain && python -m triage.run"]
