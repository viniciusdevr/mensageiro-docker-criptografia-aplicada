FROM nginx:1.27-alpine
RUN apk add --no-cache openssl
COPY nginx.conf /etc/nginx/mensageiro.conf.modelo
COPY iniciar.sh /usr/local/bin/iniciar.sh
RUN chmod 755 /usr/local/bin/iniciar.sh
ENTRYPOINT ["/usr/local/bin/iniciar.sh"]
