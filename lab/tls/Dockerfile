# nginx com certificado TLS autoassinado e já expirado (válido de 2000-01-01 a 2000-01-02;
# veja gen-cert.py), para testar a inspeção de TLS do Víbora: CN/emissor/validade e os
# avisos de autoassinado e expirado.
FROM nginx:1.19-alpine

RUN mkdir -p /etc/nginx/ssl
COPY lab.crt /etc/nginx/ssl/lab.crt
COPY lab.key /etc/nginx/ssl/lab.key
COPY nginx.conf /etc/nginx/conf.d/default.conf
