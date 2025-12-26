# AGENTS.md - Vluggy MCP Platform

## Build & Run
- Start all services: `docker-compose up --build`
- Start detached: `docker-compose up -d --build`
- View logs: `docker-compose logs -f <service>`
- Rebuild single service: `docker-compose build <service>`
- Services: `vluggy-kali-mcp`, `vluggy-planner`, `vluggy-dcipher`, `vluggy-http`, `vluggy-ingestor`

## Architecture
- **mcp-shim/**: Python MCP client (FastMCP) exposing `exec_tool`, `plan_exec`, `dcipher`, `tools` to Claude
- **mcp-http/**: FastAPI gateway (port 5000) - routes tool exec to Kali container, proxies to planner/dcipher
- **planner-api/**: FastAPI (port 5100) - maps `kind` (ip/web/pcap/hash/file/ssh) to security tools
- **dcipher/**: FastAPI (port 5600) - crypto decode/brute (base64/hex/url/rot13/caesar)
- **kali-mcp/**: Kali Linux container with security tools (nmap, feroxbuster, sqlmap, tshark, etc.)
- **ingestor/**: Supabase KB ingestion service
- **Database**: Supabase (runs table logs tool executions; kb_docs for knowledge base)

## Code Style
- Python 3.10+, type hints (`Optional`, `List`, `Dict[str,Any]`), Pydantic models for request validation
- FastAPI for all HTTP services; use `HTTPException` for errors
- Env vars for config (SUPABASE_URL, SUPABASE_KEY, MCP_API_KEY, VLUGGY_* flags)
- API key auth via `X-API-Key` header; artifacts at `/opt/mcp-kali/artifacts`
