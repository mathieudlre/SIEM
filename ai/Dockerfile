# siem-ai (lot 11) : UEBA en Python. Construction en trois étapes :
#   base    : dépendances épinglées (requirements.txt)
#   test    : pytest (docker build --target test) ; utilisé par la CI
#   runtime : image finale, utilisateur non root, sans outils de test
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 MPLCONFIGDIR=/tmp/matplotlib
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY siem_ai ./siem_ai

FROM base AS test
COPY requirements-dev.txt .
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY tests ./tests
RUN python -m pytest -q tests

FROM base AS runtime
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin siem-ai \
 && mkdir -p /models && chown 10001:10001 /models
USER 10001:10001
ENTRYPOINT ["python", "-m", "siem_ai"]
CMD ["serve"]
