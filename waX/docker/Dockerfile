FROM python:3.11-slim

LABEL maintainer="waX Contributors"
LABEL description="waX XSS Scanner - Authorized Security Testing Only"

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    git \
    && rm -rf /var/lib/apt/lists/*

# Copy project files
COPY pyproject.toml setup.py ./
COPY src/ ./src/
COPY config/ ./config/
COPY README.md LICENSE ./

# Install Python dependencies
RUN pip install --no-cache-dir -e .

# Create reports directory
RUN mkdir -p /app/reports

# Set environment variables
ENV PYTHONUNBUFFERED=1

# Create non-root user
RUN useradd -m -u 1000 scanner && \
    chown -R scanner:scanner /app

USER scanner

# Default command
ENTRYPOINT ["wax"]
CMD ["--help"]
