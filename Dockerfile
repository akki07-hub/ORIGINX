# ORIGINX: one container serves the API and the built frontend from the same origin.

FROM node:22-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.14-slim
WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

# Free DB-IP Lite geolocation databases (CC BY 4.0), fetched at build time.
# shortcut: pinned to one monthly release; bump DBIP_MONTH when you want fresher data.
ARG DBIP_MONTH=2026-12
RUN python -c "import gzip,shutil,urllib.request as u,os; os.makedirs('/app/geoip',exist_ok=True); \
[shutil.copyfileobj(gzip.open(u.urlopen(f'https://download.db-ip.com/free/dbip-{k}-lite-${DBIP_MONTH}.mmdb.gz')), open(f'/app/geoip/{k}.mmdb','wb')) for k in ('city','asn')]"
ENV GEOIP_CITY_DB=/app/geoip/city.mmdb GEOIP_ASN_DB=/app/geoip/asn.mmdb

COPY backend/ backend/
COPY --from=web /web/dist frontend/dist

RUN useradd --create-home originx && chown -R originx /app
USER originx
EXPOSE 8000
CMD ["sh", "-c", "python -m uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'"]
