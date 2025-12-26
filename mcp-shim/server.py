# server.py (vluggy-lite MCP shim)
# Exposes Kali security tools + CTF Brain to Claude Desktop
import os, requests
from mcp.server.fastmcp import FastMCP

HTTP_URL = os.environ.get("VLUGGY_LITE_HTTP_URL", "http://localhost:5001")
PLANNER_URL = os.environ.get("VLUGGY_LITE_PLANNER_URL", "http://localhost:5101")
API_KEY = os.environ.get("VLUGGY_LITE_API_KEY")

HEADERS_AUTH = {"X-API-Key": API_KEY} if API_KEY else {}

MCP = FastMCP("vluggy-lite-mcp")

# ============== TOOL EXECUTION ==============

@MCP.tool()
def exec_tool(tool: str, args: str = "", stdin: str | None = None, files: list[str] | None = None):
    """
    Execute a security tool in the Kali container.
    
    Examples:
    - exec_tool("nmap", "-sV -p 80,443 10.10.10.1")
    - exec_tool("sqlmap", "-u 'http://target.com/page?id=1' --dbs")
    - exec_tool("feroxbuster", "-u http://target.com -w /usr/share/wordlists/dirb/common.txt")
    """
    payload = {"tool": tool, "args": args, "stdin": stdin, "files": files, "metadata": {}}
    r = requests.post(f"{HTTP_URL}/exec", json=payload, headers=HEADERS_AUTH, timeout=900)
    r.raise_for_status()
    return r.json()

@MCP.tool()
def plan_exec(kind: str, target: str | None = None, files: list[str] | None = None):
    """
    Auto-plan and execute based on target type.
    
    Kinds: ip, web, pcap, hash, file, ssh
    Examples:
    - plan_exec("ip", "10.10.10.1")
    - plan_exec("web", "http://target.com")
    - plan_exec("hash", "5f4dcc3b5aa765d61d8327deb882cf99")
    """
    payload = {"kind": kind, "target": target, "files": files}
    r = requests.post(f"{HTTP_URL}/plan_exec", json=payload, headers=HEADERS_AUTH, timeout=900)
    r.raise_for_status()
    return r.json()

@MCP.tool()
def dcipher(op: str, scheme: str | None = None, text: str = "", max_shift: int | None = 25):
    """
    Decode/encode text using various schemes.
    
    Operations: decode, encode, brute
    Schemes: base64, hex, url, rot13, caesar
    Examples:
    - dcipher("decode", "base64", "SGVsbG8gV29ybGQ=")
    - dcipher("brute", "caesar", "Uryyb Jbeyq")
    """
    payload = {"op": op, "scheme": scheme, "text": text, "max_shift": max_shift}
    r = requests.post(f"{HTTP_URL}/dcipher", json=payload, headers=HEADERS_AUTH, timeout=300)
    r.raise_for_status()
    return r.json()

@MCP.tool()
def tools():
    """List all available security tools in the Kali container."""
    r = requests.get(f"{HTTP_URL}/tools", timeout=10)
    r.raise_for_status()
    return r.json()

# ============== CTF BRAIN ==============

@MCP.tool()
def ctf_analyze(description: str, url: str | None = None, files: list[str] | None = None):
    """
    Analyze a CTF challenge and get solving strategy.
    
    The CTF Brain will:
    - Identify the challenge category (web, pwn, crypto, reversing, forensics)
    - Detect exploit primitives (sqli, rop, padding_oracle, etc.)
    - Suggest tools to use
    - Provide a kill-chain (step-by-step attack plan)
    - Give hints based on CTF mindset
    - Find similar past writeups
    
    Example:
    ctf_analyze("The website has a login form. When I enter a single quote, I get a MySQL error.")
    """
    payload = {"description": description, "url": url, "files": files}
    try:
        r = requests.post(f"{HTTP_URL}/ctf/analyze", json=payload, headers=HEADERS_AUTH, timeout=60)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        return {"error": str(e), "hint": "Make sure vluggy-lite services are running"}

@MCP.tool()
def ctf_search(query: str, category: str | None = None, limit: int = 10):
    """
    Search the CTF knowledge base for similar challenges/writeups.
    
    Uses semantic search to find relevant content from:
    - Past CTF writeups (CTFTime)
    - Security docs (HackTricks, PayloadsAllTheThings, GTFOBins)
    - Exploit patterns and techniques
    
    Examples:
    - ctf_search("PHP deserialization with magic methods")
    - ctf_search("ret2libc bypass ASLR", category="pwn")
    - ctf_search("padding oracle attack AES CBC")
    """
    payload = {"query": query, "category": category, "limit": limit}
    try:
        r = requests.post(f"{HTTP_URL}/ctf/search", json=payload, headers=HEADERS_AUTH, timeout=60)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        return {"error": str(e), "hint": "CTF knowledge base may not be populated. Run ingestor."}

@MCP.tool()
def ctf_template(category: str, primitive: str):
    """
    Get exploit code template for a specific attack type.
    
    Categories: web, pwn, crypto, reversing, forensics
    Primitives: sqli, xss, buffer_overflow, rop, rsa, padding_oracle, etc.
    
    Examples:
    - ctf_template("pwn", "buffer_overflow")
    - ctf_template("pwn", "rop")
    - ctf_template("crypto", "rsa")
    - ctf_template("web", "sqli")
    """
    payload = {"category": category, "primitive": primitive}
    try:
        r = requests.post(f"{HTTP_URL}/ctf/exploit_template", json=payload, headers=HEADERS_AUTH, timeout=30)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        return {"error": str(e)}

# ============== LISTENERS ==============

@MCP.tool()
def listener_start(port: int, type: str = "nc"):
    """
    Start a listener for reverse shells or callbacks.
    
    Types: nc (netcat), http (python http.server)
    
    Examples:
    - listener_start(4444, "nc")  # Start nc listener on port 4444
    - listener_start(8080, "http")  # Start HTTP server on port 8080
    """
    payload = {"port": port, "type": type}
    try:
        r = requests.post(f"{HTTP_URL}/listener/start", json=payload, headers=HEADERS_AUTH, timeout=30)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        return {"error": str(e)}

@MCP.tool()
def listener_stop(listener_id: str):
    """
    Stop a listener and get captured output.
    
    Example:
    - listener_stop("a1b2c3d4")
    """
    try:
        r = requests.post(f"{HTTP_URL}/listener/stop/{listener_id}", headers=HEADERS_AUTH, timeout=30)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        return {"error": str(e)}

@MCP.tool()
def listener_list():
    """List all active listeners."""
    try:
        r = requests.get(f"{HTTP_URL}/listener/list", headers=HEADERS_AUTH, timeout=10)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        return {"error": str(e)}

@MCP.tool()
def listener_output(listener_id: str):
    """
    Check listener output/connections without stopping.
    
    Example:
    - listener_output("a1b2c3d4")
    """
    try:
        r = requests.get(f"{HTTP_URL}/listener/output/{listener_id}", headers=HEADERS_AUTH, timeout=10)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        return {"error": str(e)}

if __name__ == "__main__":
    MCP.run()
