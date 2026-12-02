FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -u 10002 -m ac \
    && mkdir -p /ac /publico /troca/csr /troca/cert \
    && chown -R ac:ac /ac /publico /troca && chmod 700 /ac \
    && chmod 1777 /troca/csr
COPY openssl/ /etc/ac/
COPY scripts/ /usr/local/bin/
RUN chmod 755 /usr/local/bin/*
USER ac
WORKDIR /ac
