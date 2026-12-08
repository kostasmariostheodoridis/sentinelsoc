FROM node:24-bookworm-slim AS frontend
WORKDIR /build
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.11.3 /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev && useradd --system --uid 10001 soc
COPY app ./app
COPY migrations ./migrations
COPY alembic.ini ./
COPY --from=frontend /build/dist ./web/dist
USER soc
CMD ["sh", "-c", ".venv/bin/alembic upgrade head && .venv/bin/python -m app.bootstrap && exec .venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-proxy-headers"]
