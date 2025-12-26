#!/bin/bash
# Vluggy Lite Setup Script for Linux/Mac
# Run: chmod +x setup.sh && ./setup.sh

set -e
VLUGGY_ROOT="$(cd "$(dirname "$0")" && pwd)"

echo "=== Vluggy Lite Setup ==="

# 1. Check Docker
echo -e "\n[1/5] Checking Docker..."
if ! command -v docker &> /dev/null; then
    echo "ERROR: Docker not found. Install Docker first."
    exit 1
fi
echo "Docker found!"

# 2. Create .env if missing
echo -e "\n[2/5] Setting up environment..."
ENV_FILE="$VLUGGY_ROOT/.env"
if [ ! -f "$ENV_FILE" ]; then
    API_KEY=$(uuidgen 2>/dev/null || cat /proc/sys/kernel/random/uuid 2>/dev/null || python3 -c "import uuid; print(uuid.uuid4())")
    cat > "$ENV_FILE" << EOF
VLUGGY_API_KEY=$API_KEY
SUPABASE_URL=
SUPABASE_KEY=
VLUGGY_HTTP_PORT=5001
DCIPHER_URL=http://vluggy-lite-dcipher:5600
EOF
    echo "Created .env with API key: $API_KEY"
else
    echo ".env already exists"
fi

# 3. Create volumes directories
echo -e "\n[3/5] Creating volume directories..."
mkdir -p "$VLUGGY_ROOT/volumes/"{artifacts,logs,files,libpostal,amass}
echo "Volume directories ready!"

# 4. Setup Python venv for mcp-shim
echo -e "\n[4/5] Setting up mcp-shim Python environment..."
SHIM_DIR="$VLUGGY_ROOT/mcp-shim"
VENV_DIR="$SHIM_DIR/.venv"

if [ ! -d "$VENV_DIR" ]; then
    cd "$SHIM_DIR"
    python3 -m venv .venv
    .venv/bin/pip install --upgrade pip
    .venv/bin/pip install mcp requests
    cd "$VLUGGY_ROOT"
    echo "Python venv created!"
else
    echo "Python venv already exists"
fi

# 5. Generate Claude Desktop config
echo -e "\n[5/5] Generating Claude Desktop config..."

API_KEY=$(grep "^VLUGGY_API_KEY=" "$ENV_FILE" | cut -d= -f2)
PYTHON_PATH="$VENV_DIR/bin/python"
SERVER_PATH="$SHIM_DIR/server.py"
VOLUME_PATH="$VLUGGY_ROOT/volumes/files"

cat > "$VLUGGY_ROOT/claude_desktop_config.json" << EOF
{
  "mcpServers": {
    "vluggy-lite-mcp": {
      "command": "$PYTHON_PATH",
      "args": ["$SERVER_PATH"],
      "env": {
        "VLUGGY_HTTP_URL": "http://localhost:5001",
        "PLANNER_URL": "http://localhost:5101",
        "VLUGGY_API_KEY": "$API_KEY",
        "VLUGGY_VOLUME_DIR": "$VOLUME_PATH"
      }
    }
  }
}
EOF

echo "Generated: $VLUGGY_ROOT/claude_desktop_config.json"

# Done
echo -e "\n=== Setup Complete ==="
echo ""
echo "Next steps:"
echo "1. Start services:    docker-compose up --build -d"
echo "2. Copy Claude config:"
echo "   - Mac: ~/Library/Application Support/Claude/claude_desktop_config.json"
echo "   - Linux: ~/.config/Claude/claude_desktop_config.json"
echo "   Or merge vluggy-lite-mcp section into your existing config"
echo "3. Restart Claude Desktop"
echo ""
echo "Your API Key: $API_KEY"
