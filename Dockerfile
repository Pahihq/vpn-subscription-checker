FROM ghcr.io/xtls/xray-core:26.11.9 AS xray
FROM python:3.13-slim-trixie

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/vpn-checker
COPY --from=xray /usr/local/bin/xray /usr/local/bin/xray
COPY --from=xray /usr/local/share/xray/ /usr/local/share/xray/
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY deploy/certs/ /usr/local/share/vpn-checker/certs/
RUN openssl verify -CAfile /usr/local/share/vpn-checker/certs/russian-trusted-root.crt /usr/local/share/vpn-checker/certs/russian-trusted-sub.crt \
    && cat /etc/ssl/certs/ca-certificates.crt /usr/local/share/vpn-checker/certs/russian-trusted-root.crt /usr/local/share/vpn-checker/certs/russian-trusted-sub.crt > /usr/local/share/vpn-checker/bank-ca.pem
COPY checker/ checker/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
CMD ["python", "-m", "checker"]
