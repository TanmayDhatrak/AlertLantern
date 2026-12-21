# syntax=docker/dockerfile:1
FROM node:22-bookworm-slim AS build
WORKDIR /app
ENV CLOUDFLARE_CF_FETCH_ENABLED=false WRANGLER_SEND_METRICS=false NEXT_TELEMETRY_DISABLED=1
COPY package.json package-lock.json ./
RUN npm ci --no-fund --no-audit
COPY . .
RUN npm run typecheck && npm test && npm run build && node --test ops/lab.test.mjs

FROM python:3.13-slim-bookworm AS collector
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY collector/requirements-lock.txt ./collector/
RUN pip install --no-cache-dir --only-binary=:all: -r collector/requirements-lock.txt
COPY collector/*.py ./collector/
USER 65534:65534
RUN python -B -m unittest discover -s collector
ENTRYPOINT ["python", "collector/app.py"]
CMD ["/review/input.jsonl", "--check"]

FROM node:22-bookworm-slim AS lab
WORKDIR /app
ENV NODE_ENV=production CLOUDFLARE_CF_FETCH_ENABLED=false WRANGLER_SEND_METRICS=false
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY --from=build /app/drizzle ./drizzle
COPY --from=build /app/ops/lab.mjs ./ops/
RUN mkdir -p /var/lib/opensoc && chown node:node /var/lib/opensoc
USER node
EXPOSE 8789
CMD ["node","ops/lab.mjs","--container"]
