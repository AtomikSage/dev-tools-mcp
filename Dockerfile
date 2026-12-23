FROM python:3.12-slim

LABEL io.modelcontextprotocol.server.name="io.github.AtomikSage/dev-tools-mcp"

WORKDIR /app

COPY dev_tools_mcp.py .

ENTRYPOINT ["python", "-X", "utf8", "dev_tools_mcp.py"]
