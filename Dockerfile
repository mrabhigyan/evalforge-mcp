FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONNOUSERSITE=1

RUN groupadd -g 65534 sandbox && useradd -u 65534 -g 65534 -M -s /usr/sbin/nologin sandbox || true

WORKDIR /app
COPY evalforge /app/evalforge
COPY pyproject.toml README.md /app/

USER 65534:65534
ENTRYPOINT ["python", "-I", "-m", "evalforge.mcp_server"]
