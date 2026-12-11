FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir uv

COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
COPY scripts ./scripts

RUN uv sync --frozen --no-dev

ENV CHARLES_MCP_DATA_DIR=/data/proxylens \
    CHARLES_MCP_PORT=8888 \
    CHARLES_MCP_CONTROL_PORT=8889

EXPOSE 8888 8889

ENTRYPOINT ["uv", "run", "--no-dev", "proxylens-mcp"]
