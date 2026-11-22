FROM node:22-alpine AS frontend
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
ENV VITE_API_URL=
RUN npm run build

FROM caddy:2-alpine
COPY --from=frontend /src/dist /srv
COPY deploy/company/Caddyfile /etc/caddy/Caddyfile
