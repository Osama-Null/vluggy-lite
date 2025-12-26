FROM kalilinux/kali-rolling

ARG DEBIAN_FRONTEND=noninteractive

# Base utilities + common net/sec tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    git wget curl jq procps ca-certificates sudo \
    python3 python3-pip python3-venv pipx \
    nmap masscan whatweb gobuster feroxbuster ffuf sqlmap nikto \
    amass wfuzz dirsearch \
    tshark tcpdump netcat-traditional dnsutils smbclient \
    seclists wordlists hashid john hydra hashcat \
    metasploit-framework \
    python3-impacket \
    crackmapexec \
    openssh-client \
    && rm -rf /var/lib/apt/lists/*

# Database tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    default-mysql-client redis-tools \
    && rm -rf /var/lib/apt/lists/*

# Network/protocol tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    telnet ftp ldap-utils smtp-user-enum iproute2 \
    && rm -rf /var/lib/apt/lists/*

# Reversing & Pwn tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    radare2 gdb \
    && rm -rf /var/lib/apt/lists/*

# Forensics tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    binwalk foremost exiftool steghide \
    && rm -rf /var/lib/apt/lists/*

# Ensure pipx is on PATH for all shells
ENV PIPX_BIN_DIR=/root/.local/bin
ENV PATH="${PIPX_BIN_DIR}:${PATH}"

# Optional: additional Python tools via pipx (isolation)
# RUN pipx install git+https://github.com/cddmp/enum4linux-ng.git

# Tools directory for scripts/binaries we fetch from GitHub
WORKDIR /opt/tools
RUN mkdir -p /opt/tools /opt/mcp/artifacts /opt/mcp/logs

# === PEASS-ng (linpeas/winpeas) ===
RUN mkdir -p /opt/tools/peass && \
    wget -qO /opt/tools/peass/linpeas.sh \
      https://github.com/carlospolop/PEASS-ng/releases/latest/download/linpeas.sh && \
    wget -qO /opt/tools/peass/winPEASx64.exe \
      https://github.com/carlospolop/PEASS-ng/releases/latest/download/winPEASx64.exe && \
    chmod +x /opt/tools/peass/linpeas.sh

# === pspy (process snooping without root) ===
RUN wget -qO /opt/tools/pspy64 \
      https://github.com/DominicBreuker/pspy/releases/latest/download/pspy64 && \
    chmod +x /opt/tools/pspy64

# === GEF (GDB Enhanced Features) ===
RUN wget -qO /root/.gdbinit-gef.py https://gef.blah.cat/py && \
    echo "source /root/.gdbinit-gef.py" > /root/.gdbinit

# === Python pwn tools ===
RUN pip3 install --break-system-packages pwntools ropper

# === ROPgadget ===
RUN pip3 install --break-system-packages ROPgadget

# === one_gadget (Ruby) ===
RUN apt-get update && apt-get install -y --no-install-recommends ruby ruby-dev && \
    gem install one_gadget && \
    rm -rf /var/lib/apt/lists/*

# === libc-database ===
RUN git clone --depth 1 https://github.com/niklasb/libc-database.git /opt/tools/libc-database

# === rockyou wordlist (unzip to a standard path) ===
RUN [ -f /usr/share/wordlists/rockyou.txt.gz ] && \
    gzip -d /usr/share/wordlists/rockyou.txt.gz || true && \
    ln -sf /usr/share/wordlists/rockyou.txt /opt/tools/rockyou.txt

# Expose Wh0am123 MCP server port if/when you want it
EXPOSE 8765

# Optional: clone Wh0am123 MCP-Kali-Server (kept from earlier)
WORKDIR /opt/mcp
RUN git clone https://github.com/Wh0am123/MCP-Kali-Server.git . || true

# Keep container alive; we exec tools from outside
CMD ["bash", "-lc", "tail -f /dev/null"]
