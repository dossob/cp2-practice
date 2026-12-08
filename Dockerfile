# The notes service. delivery.yml builds this image and pushes it to GHCR.
FROM python:3.14-slim

WORKDIR /app

# Dependencies first: this layer is reused until requirements.txt changes (Week 5).
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ src/
COPY scripts/ scripts/

# Not root (Week 5). With runAsNonRoot: true, Kubernetes checks this number.
USER 1000:1000
ENV PORT=8080
EXPOSE 8080
CMD ["./scripts/run.sh"]
