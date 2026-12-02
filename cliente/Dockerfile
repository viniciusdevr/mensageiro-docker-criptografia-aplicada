FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl openssl \
    && rm -rf /var/lib/apt/lists/*
# Um usuário Unix por pessoa: a pasta de cada um é 0700, as outras não a leem.
RUN for u in alice bruno eva; do \
      useradd -m "$u" && mkdir -p /dados/$u && chown $u:$u /dados/$u && chmod 700 /dados/$u; \
    done && mkdir -p /invasao && chmod 700 /invasao
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./
COPY testes/ testes/
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
