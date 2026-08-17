FROM python:3.11-slim

LABEL maintainer="F5 Automation Engineer"
LABEL description="F5 BIG-IP Virtual Server Inventory & Configuration Extractor"

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY f5_ihealth_vs_exporter.py .

# Create non-root user
RUN useradd -m -u 1000 appuser && \
    mkdir /data && \
    chown -R appuser:appuser /app /data

USER appuser
WORKDIR /data

ENTRYPOINT ["python", "/app/f5_ihealth_vs_exporter.py"]
CMD ["--help"]
