FROM node:24-bookworm-slim AS frontend-build
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit
COPY frontend/ ./
ENV VITE_ALLOW_REGISTRATION=false
RUN npm run build

FROM nginx:stable-alpine AS web
COPY deploy/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=frontend-build /build/dist/ /usr/share/nginx/html/

FROM python:3.12-slim-bookworm AS api
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN groupadd --system abi && useradd --system --gid abi abi \
 && install -d -o abi -g abi -m 0700 /data
COPY backend/requirements.txt backend/requirements.lock.txt ./
RUN pip install --no-cache-dir --requirement requirements.txt --constraint requirements.lock.txt
COPY --chown=abi:abi backend/ ./
USER abi
EXPOSE 8000
CMD ["sh", "-c", "umask 077; exec uvicorn main:app --host 0.0.0.0 --port 8000 --no-proxy-headers"]
