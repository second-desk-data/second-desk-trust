# Second Desk Trust — MCP server
# Builds a self-contained image that runs the server over stdio,
# exactly as the README specifies: python mcp_server.py
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

# Dependencies first, for layer caching. The audit tools and the
# capsule engine are standard library only; requirements.txt
# carries only the MCP SDK.
COPY requirements.txt ./
RUN python -m pip install --break-system-packages --no-cache-dir -r requirements.txt

COPY . .

# No secrets are baked into this image and the server needs none
# of its own: every tool works on a path or a URL the caller
# passes in, and the audit tools never read a secret value out.

# stdio is the server's default transport.
CMD ["python", "mcp_server.py"]
