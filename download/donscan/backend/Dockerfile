FROM python:3.12-slim AS base

LABEL maintainer="Cysec Don <cysecdon@gmail.com>"
LABEL description="DonScan — Intelligent Vulnerability Discovery Platform"
LABEL org.opencontainers.image.source="https://github.com/cysecdon/donscan"

# System dependencies (including weasyprint and nmap requirements)
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libpq-dev \
    nmap \
    libpango-1.0-0 \
    libharfbuzz0b \
    libpangoft2-1.0-0 \
    libffi-dev \
    shared-mime-info \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Create reports directory
RUN mkdir -p /app/reports /app/logs

# Expose API port
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/api/v1/system/health')" || exit 1

# Run the application (single worker for async — use external process manager for scaling)
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
