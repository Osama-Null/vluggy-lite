from fastapi import FastAPI, UploadFile, File, Header, HTTPException
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
import subprocess, shlex, os, json, time, yaml, uuid, re
from fastapi import Body
import requests

# ---------- Paths & constants ----------
APP_ROOT = os.path.dirname(os.path.abspath(__file__))
TOOLS_YAML = os.path.join(APP_ROOT, "tools.yaml")

# Use the docker-compose mounted paths
ART_DIR = "/opt/mcp-kali/artifacts"
LOG_DIR = "/opt/mcp-kali/logs"
os.makedirs(ART_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)

MAX_RETURN_BYTES = 5_000_000   # 5 MB response cap
SPILL_DIR = ART_DIR            # spill long outputs next to artifacts

# ---------- Env / runtime ----------
API_KEY = os.environ.get("MCP_API_KEY")
KALI_HOST = os.environ.get("KALI_HOST", "vluggy-kali-mcp")

# Allow-all toggle (defaults OFF unless set to 1/true/yes)
ALLOW_ALL = os.environ.get("VLUGGY_ALLOW_ALL", "0").lower() in ("1", "true", "yes")

# Directories considered safe for auto-allow resolution
SAFE_DIRS = (
    "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/",
    "/usr/local/bin/", "/opt/tools/"
)

# Eager discovery toggle (scan safe dirs and register everything at startup)
EAGER_DISCOVER = os.environ.get("VLUGGY_EAGER_DISCOVER", "0").lower() in ("1", "true", "yes")

PLANNER_URL = os.environ.get("PLANNER_URL", "http://vluggy-planner:5100")

# ---------- Config: tools.yaml (optional) ----------
TOOLS_YAML_FALLBACK = """
version: 1
default_policy:
  timeout_sec: 900
  environment:
    LC_ALL: C
tools:
  - { name: nmap,        path: /usr/bin/nmap,        arg_policy: free }
  - { name: feroxbuster, path: /usr/bin/feroxbuster, arg_policy: free }
  - { name: ffuf,        path: /usr/bin/ffuf,        arg_policy: free }
  - { name: sqlmap,      path: /usr/bin/sqlmap,      arg_policy: free }
  - { name: tshark,      path: /usr/bin/tshark,      arg_policy: free }
  - { name: whatweb,     path: /usr/bin/whatweb,     arg_policy: free }
  - { name: gobuster,    path: /usr/bin/gobuster,    arg_policy: free }
  - { name: nikto,       path: /usr/bin/nikto,       arg_policy: free }
  - { name: masscan,     path: /usr/bin/masscan,     arg_policy: free }
  - { name: hashid,      path: /usr/bin/hashid,      arg_policy: free }
denylist:
  - rm
  - dd
  - mkfs.*
  - wipe
  - poweroff|reboot|shutdown
  - :\(\){:|:&};:
"""

if os.path.exists(TOOLS_YAML):
    with open(TOOLS_YAML, "r", encoding="utf-8") as f:
        CFG = yaml.safe_load(f)
else:
    CFG = yaml.safe_load(TOOLS_YAML_FALLBACK)

ALLOW: Dict[str, Dict[str, Any]] = {t["name"]: t for t in CFG.get("tools", [])}

_raw_deny = CFG.get("denylist", []) or []
# normalize any non-strings (dicts, lists) to strings to avoid re.match TypeError
DENY: List[str] = []
for item in _raw_deny:
    if isinstance(item, str):
        DENY.append(item)
    elif isinstance(item, dict) and "pattern" in item and isinstance(item["pattern"], str):
        DENY.append(item["pattern"])
    else:
        # last resort: stringify so regex engine sees a string
        DENY.append(str(item))


# ---------- Models ----------
class ExecReq(BaseModel):
    tool: str
    args: Optional[str] = ""
    stdin: Optional[str] = None
    files: Optional[List[str]] = None
    metadata: Optional[Dict[str, Any]] = None

# ---------- App ----------
app = FastAPI(title="vluggy exec gateway")

def _scan_executables_in_kali(safe_dirs: List[str]) -> List[str]:
    """
    Returns absolute paths of executable files under safe dirs inside Kali.
    """
    try:
        # Build a find command across all safe dirs
        dirs = " ".join(shlex.quote(d.rstrip("/")) for d in safe_dirs)
        cmd = f'find {dirs} -maxdepth 1 -type f -perm -111 2>/dev/null'
        out = subprocess.run(
            ["docker", "exec", "-i", KALI_HOST, "sh", "-lc", cmd],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False
        )
        if out.returncode != 0:
            return []
        lines = [ln.strip() for ln in out.stdout.decode().splitlines() if ln.strip()]
        return lines
    except Exception:
        return []

def _basename(path: str) -> str:
    try:
        return os.path.basename(path).strip()
    except Exception:
        return ""

def bootstrap_allow_all() -> Dict[str, int]:
    """
    Eagerly populate ALLOW by scanning safe dirs for executables.
    Skips denylisted names and keeps first-seen path per tool name.
    """
    added = 0
    skipped = 0
    seen = set(ALLOW.keys())  # keep existing explicit tools
    paths = _scan_executables_in_kali(list(SAFE_DIRS))
    for p in paths:
        name = _basename(p)
        if not name or " " in name:
            skipped += 1
            continue
        if _denied(name):
            skipped += 1
            continue
        # Only trust paths under safe dirs (paranoia)
        if not _is_under_safe_dir(p):
            skipped += 1
            continue
        if name in seen:
            # If already present, don't overwrite existing explicit mapping
            continue
        ALLOW[name] = {"name": name, "path": p, "arg_policy": "free"}
        seen.add(name)
        added += 1
    return {"added": added, "skipped": skipped, "total": len(seen)}

# ---------- Helpers ----------
def _denied(name: str) -> bool:
    for pat in DENY:
        try:
            if isinstance(pat, str) and re.match(pat, name):
                return True
        except re.error:
            # ignore invalid regex patterns rather than crashing
            continue
    return False

def _sub_artifacts_in_args(args: str, files: Optional[List[str]]) -> str:
    """
    Replace {artifact:<name>} tokens with full path inside the container.
    Example: '-r {artifact:capture.pcap}' -> '-r /opt/mcp-kali/artifacts/capture.pcap'
    """
    if not args:
        return args
    def repl(m):
        fname = m.group(1)
        return os.path.join(ART_DIR, fname)
    return re.sub(r"\{artifact:([^}]+)\}", repl, args)

def _which_in_kali(binary: str) -> Optional[str]:
    """Return absolute path for a binary inside Kali container (or None)."""
    try:
        out = subprocess.run(
            ["docker", "exec", "-i", KALI_HOST, "which", binary],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=False
        )
        if out.returncode != 0:
            return None
        path = out.stdout.decode().strip()
        return path if path else None
    except Exception:
        return None

def _is_under_safe_dir(path: str) -> bool:
    if not path:
        return False
    # Normalize to consistent format + add trailing slash for prefix match
    rp = os.path.normpath(path)
    if not rp.endswith("/"):
        rp += "/"
    return any(rp.startswith(sd) for sd in SAFE_DIRS)

def _check_kali_container() -> bool:
    """Verify Kali container is running and accessible."""
    try:
        out = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", KALI_HOST],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, check=False
        )
        return out.returncode == 0 and b"true" in out.stdout.lower()
    except Exception:
        return False

def run_in_kali(tool: str, args: str, stdin: Optional[str]) -> Dict[str, Any]:
    MAX_ARGS_CHARS = 20_000
    if len(args or "") > MAX_ARGS_CHARS:
        raise HTTPException(400, f"args too long (> {MAX_ARGS_CHARS})")
    # Denylist always wins
    if _denied(tool):
        raise HTTPException(400, f"Tool '{tool}' is explicitly denied")

    # Check Kali container is running
    if not _check_kali_container():
        raise HTTPException(503, f"Kali container '{KALI_HOST}' is not running. Run: docker-compose up -d vluggy-kali-mcp")

    # If not explicitly allowed, consider auto-allow
    if tool not in ALLOW:
        if not ALLOW_ALL:
            raise HTTPException(400, f"Tool '{tool}' not allowed")
        resolved = _which_in_kali(tool)
        if not resolved:
            raise HTTPException(404, f"Tool '{tool}' not found in Kali")
        if not _is_under_safe_dir(resolved):
            raise HTTPException(400, f"Tool '{tool}' resolved to '{resolved}', which is outside safe dirs")
        # Denylist always wins
        if _denied(tool):
            raise HTTPException(400, f"Tool '{tool}' is explicitly denied")
        # Register dynamically as free-args
        ALLOW[tool] = {"name": tool, "path": resolved, "arg_policy": "free"}

    path = ALLOW[tool]["path"]
    argv = [path] + (shlex.split(args or ""))

    # Exec the tool inside the Kali container so we use Kali binaries
    docker_cmd = ["docker", "exec", "-i", KALI_HOST] + argv

    started = time.time()
    try:
        proc = subprocess.run(
            docker_cmd,
            input=(stdin.encode() if stdin else None),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=CFG.get("default_policy", {}).get("timeout_sec", 900),
            check=False,
        )
        duration = int((time.time() - started) * 1000)
        stdout_str = proc.stdout.decode("utf-8", errors="replace")
        stderr_str = proc.stderr.decode("utf-8", errors="replace")
        
        # Check for common network/DNS errors and add helpful context
        if proc.returncode != 0 and ("name resolution" in stderr_str.lower() or "resolve" in stderr_str.lower()):
            stderr_str += "\n[HINT: DNS resolution failed. Check container network and DNS settings.]"
        
        return {
            "tool": tool,
            "args": args,
            "exit_code": proc.returncode,
            "stdout": stdout_str,
            "stderr": stderr_str,
            "duration_ms": duration,
            "started_at": int(started),
        }
    except subprocess.TimeoutExpired:
        duration = int((time.time() - started) * 1000)
        return {
            "tool": tool,
            "args": args,
            "exit_code": -1,
            "stdout": "",
            "stderr": "Timeout",
            "duration_ms": duration,
            "started_at": int(started),
        }
    except Exception as e:
        duration = int((time.time() - started) * 1000)
        return {
            "tool": tool,
            "args": args,
            "exit_code": -2,
            "stdout": "",
            "stderr": f"Execution error: {str(e)}",
            "duration_ms": duration,
            "started_at": int(started),
        }

class PlannerReq(BaseModel):
    kind: str
    target: Optional[str] = None
    meta: Optional[Dict[str, Any]] = None
    files: Optional[List[str]] = None  # for artifact token convenience

@app.on_event("startup")
def _on_startup_bootstrap():
    if ALLOW_ALL and EAGER_DISCOVER:
        stats = bootstrap_allow_all()
        try:
            rid = f"bootstrap-{uuid.uuid4().hex}"
            with open(os.path.join(LOG_DIR, f"{rid}.json"), "w", encoding="utf-8") as f:
                json.dump({"bootstrap": stats}, f, indent=2)
        except Exception:
            pass

@app.get("/discover")
def discover():
    # returns tool names + resolved paths + --version (when fast)
    out = []
    for name, meta in ALLOW.items():
        path = meta["path"]
        ver = None
        try:
            pr = subprocess.run(["docker","exec","-i",KALI_HOST,path,"--version"],
                                stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=2)
            if pr.returncode == 0:
                ver = pr.stdout.decode(errors="replace").splitlines()[0][:200]
        except Exception:
            pass
        out.append({"name":name,"path":path,"version":ver})
    return {"count":len(out),"tools":sorted(out,key=lambda x:x["name"])}

@app.post("/plan_exec")
def plan_exec(req: PlannerReq, x_api_key: Optional[str] = Header(None), x_session_id: Optional[str] = Header(None)):
    if API_KEY and (x_api_key != API_KEY):
        raise HTTPException(401, "Invalid API key")

    # Ask planner
    r = requests.post(f"{PLANNER_URL}/plan", json=req.dict(), timeout=30)
    if r.status_code != 200:
        raise HTTPException(502, f"Planner error: {r.text}")
    plan = r.json().get("plan") or {}

    # Run with auto_help if planner asked
    result = run_in_kali(plan["tool"], _sub_artifacts_in_args(plan.get("args",""), req.files), None)
    meta = {"auto_help": bool(plan.get("auto_help", False))}

    # Optional auto-help retry
    if meta["auto_help"] and result.get("exit_code", 1) != 0:
        help_result = run_in_kali(plan["tool"], "--help", None)
        result["help_stdout"] = help_result.get("stdout","")
        result["help_stderr"] = help_result.get("stderr","")
        result["help_exit_code"] = help_result.get("exit_code",0)

    rid = uuid.uuid4().hex
    with open(os.path.join(LOG_DIR, f"{rid}.json"), "w", encoding="utf-8") as f:
        json.dump({"planner_req": req.dict(), "plan": plan, "result": result}, f, indent=2)

    # ✅ write summary to Supabase
    session_id = x_session_id or rid
    post_run_to_supabase(session_id, plan.get("tool"), plan.get("args",""), result)

    return {"request_id": rid, "plan": plan, "data": result}

# ---------- Endpoints ----------
@app.post("/exec")
def exec_endpoint(
    req: ExecReq,
    x_api_key: Optional[str] = Header(None),
    x_session_id: Optional[str] = Header(None),   # <-- add this
):
    # Auth
    if API_KEY and (x_api_key != API_KEY):
        raise HTTPException(401, "Invalid API key")

    # Expand artifact tokens in args
    req.args = _sub_artifacts_in_args(req.args or "", req.files)

    # Allow caller to request auto-help fallback via metadata
    auto_help = bool((req.metadata or {}).get("auto_help", False))

    # Run tool
    result = run_in_kali(req.tool, req.args or "", req.stdin)

    # Optional auto-help retry if command failed
    if auto_help and result.get("exit_code", 1) != 0:
        if "--help" not in (req.args or "") and "-h" not in (req.args or ""):
            help_result = run_in_kali(req.tool, "--help", None)
            result["help_stdout"] = help_result.get("stdout", "")
            result["help_stderr"] = help_result.get("stderr", "")
            result["help_exit_code"] = help_result.get("exit_code", 0)

    # Spill large outputs to files and trim response
    artifacts: Dict[str, str] = {}
    for k in ("stdout", "stderr"):
        data = result.get(k, "")
        if isinstance(data, str) and len(data.encode("utf-8", errors="replace")) > MAX_RETURN_BYTES:
            rid = uuid.uuid4().hex
            fname = f"{rid}.{k}.txt"
            fpath = os.path.join(SPILL_DIR, fname)
            with open(fpath, "w", encoding="utf-8", errors="replace") as fw:
                fw.write(data)
            artifacts[k] = fpath
            result[k] = data[:MAX_RETURN_BYTES] + "\n[TRUNCATED - full content saved as artifact]"
    if artifacts:
        result["artifacts"] = artifacts

    # Persist a log per request
    rid = str(uuid.uuid4())
    with open(os.path.join(LOG_DIR, f"{rid}.json"), "w", encoding="utf-8") as f:
        json.dump({"request": req.dict(), "result": result}, f, indent=2)

    # ✅ write summary to Supabase
    session_id = x_session_id or rid
    post_run_to_supabase(session_id, req.tool, req.args or "", result)

    return {"request_id": rid, "data": result}

def _excerpt(s, maxc=4000):
    s = s or ""
    return s if len(s) <= maxc else s[:maxc] + "…"

def post_run_to_supabase(session_id, tool, args, result):
    url = os.environ.get("SUPABASE_URL")
    key = os.environ.get("SUPABASE_KEY")
    table = os.environ.get("SUPABASE_RUNS_TABLE","runs")
    if not (url and key):
        return
    payload = [{
      "session_id": session_id,
      "tool": tool,
      "args": args,
      "exit_code": result.get("exit_code"),
      "duration_ms": result.get("duration_ms"),
      "stdout_excerpt": _excerpt(result.get("stdout","")),
      "stderr_excerpt": _excerpt(result.get("stderr","")),
      "artifacts": result.get("artifacts")
    }]
    try:
        requests.post(f"{url}/rest/v1/{table}",
            headers={"apikey":key,"Authorization":f"Bearer {key}","Content-Type":"application/json"},
            json=payload, timeout=5)
    except Exception:
        pass

@app.post("/upload")
def upload(file: UploadFile = File(...), x_api_key: Optional[str] = Header(None)):
    if API_KEY and (x_api_key != API_KEY):
        raise HTTPException(401, "Invalid API key")
    dest = os.path.join(ART_DIR, file.filename)
    with open(dest, "wb") as fw:
        fw.write(file.file.read())
    return {"ok": True, "artifact": file.filename, "path": dest}

@app.get("/tools")
def tools():
    # show explicit ALLOW plus a flag indicating allow-all mode
    return {
        "allow_all": ALLOW_ALL,
        "explicit": sorted(list(ALLOW.keys())),
        "safe_dirs": list(SAFE_DIRS),
    }

@app.post("/dcipher")
def dcipher(payload: Dict[str,Any] = Body(...), x_api_key: Optional[str] = Header(None)):
    if API_KEY and (x_api_key != API_KEY):
        raise HTTPException(401, "Invalid API key")
    # forward to your running D-CIPHER HTTP endpoint
    url = os.environ.get("DCIPHER_URL")
    if not url: raise HTTPException(500,"DCIPHER_URL unset")
    r = requests.post(f"{url}/execute", json=payload, timeout=300)
    return {"status": r.status_code, "data": r.json() if r.headers.get("content-type","").startswith("application/json") else r.text}

@app.get("/health")
def health():
    return {"ok": True}

# ---------- CTF Brain Endpoints ----------
class AnalyzeReq(BaseModel):
    description: str
    files: Optional[List[str]] = None
    url: Optional[str] = None

class SearchKBReq(BaseModel):
    query: str
    category: Optional[str] = None
    primitives: Optional[List[str]] = None
    limit: int = 10

@app.post("/ctf/analyze")
def ctf_analyze(req: AnalyzeReq, x_api_key: Optional[str] = Header(None)):
    """
    Analyze a CTF challenge and get solving strategy.
    Uses pattern matching and the CTF Brain to identify:
    - Challenge category (web, pwn, crypto, etc.)
    - Exploit primitives (sqli, rop, padding_oracle, etc.)
    - Suggested tools
    - Kill chain steps
    - Similar writeups from knowledge base
    """
    if API_KEY and (x_api_key != API_KEY):
        raise HTTPException(401, "Invalid API key")
    
    try:
        # Import brain module (lazy load to avoid startup delay)
        import sys
        sys.path.insert(0, "/opt/ingestor/app")
        from brain import CTFBrain
        
        brain = CTFBrain()
        analysis = brain.analyze_challenge(
            description=req.description,
            files=req.files,
            url=req.url
        )
        
        return {
            "category": analysis.category,
            "confidence": analysis.confidence,
            "primitives": analysis.primitives,
            "suggested_tools": analysis.suggested_tools,
            "kill_chain": analysis.kill_chain,
            "hints": analysis.hints,
            "attack_vectors": analysis.attack_vectors,
            "similar_writeups": analysis.similar_writeups[:5] if analysis.similar_writeups else []
        }
    except ImportError:
        # Fallback if brain module not available
        return {
            "error": "CTF Brain not available. Run ingestor container first.",
            "category": "unknown",
            "primitives": [],
            "suggested_tools": [],
            "hints": ["Run the ingestor to enable CTF Brain analysis"]
        }
    except Exception as e:
        raise HTTPException(500, f"Analysis failed: {str(e)}")

@app.post("/ctf/search")
def ctf_search(req: SearchKBReq, x_api_key: Optional[str] = Header(None)):
    """
    Search the CTF knowledge base using semantic similarity.
    Requires Supabase to be configured with the ctf_knowledge table.
    """
    if API_KEY and (x_api_key != API_KEY):
        raise HTTPException(401, "Invalid API key")
    
    try:
        import sys
        sys.path.insert(0, "/opt/ingestor/app")
        from embedder import SemanticSearch
        
        search = SemanticSearch()
        results = search.search(
            query=req.query,
            category=req.category,
            primitives=req.primitives,
            limit=req.limit
        )
        
        return {
            "query": req.query,
            "count": len(results),
            "results": results
        }
    except ImportError:
        return {
            "error": "Semantic search not available. Configure Supabase and run ingestor.",
            "query": req.query,
            "count": 0,
            "results": []
        }
    except Exception as e:
        raise HTTPException(500, f"Search failed: {str(e)}")

@app.post("/ctf/exploit_template")
def ctf_exploit_template(
    category: str = Body(...),
    primitive: str = Body(...),
    x_api_key: Optional[str] = Header(None)
):
    """
    Get a code template for a specific exploit type.
    """
    if API_KEY and (x_api_key != API_KEY):
        raise HTTPException(401, "Invalid API key")
    
    try:
        import sys
        sys.path.insert(0, "/opt/ingestor/app")
        from brain import CTFBrain
        
        brain = CTFBrain()
        template = brain.get_exploit_template(category, primitive)
        
        return {
            "category": category,
            "primitive": primitive,
            "template": template
        }
    except ImportError:
        # Fallback templates
        templates = {
            "pwn": "from pwn import *\np = process('./binary')\n# Add exploit here\np.interactive()",
            "web": "import requests\n# Add exploit here",
            "crypto": "from Crypto.Util.number import *\n# Add exploit here",
        }
        return {
            "category": category,
            "primitive": primitive,
            "template": templates.get(category, "# No template available")
        }
    except Exception as e:
        raise HTTPException(500, f"Template generation failed: {str(e)}")

# ---------- Listener Management ----------
# Store active listeners: {id: {"proc": Popen, "type": str, "port": int, "output": str}}
ACTIVE_LISTENERS: Dict[str, Dict[str, Any]] = {}

class ListenerReq(BaseModel):
    port: int
    type: str = "nc"  # nc, http

@app.post("/listener/start")
def listener_start(req: ListenerReq, x_api_key: Optional[str] = Header(None)):
    """Start a listener (nc or http) on specified port."""
    if API_KEY and (x_api_key != API_KEY):
        raise HTTPException(401, "Invalid API key")
    
    listener_id = str(uuid.uuid4())[:8]
    
    if req.type == "nc":
        cmd = ["docker", "exec", "-d", KALI_HOST, "nc", "-lvnp", str(req.port)]
    elif req.type == "http":
        cmd = ["docker", "exec", "-d", KALI_HOST, "python3", "-m", "http.server", str(req.port)]
    else:
        raise HTTPException(400, f"Unknown listener type: {req.type}")
    
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        ACTIVE_LISTENERS[listener_id] = {
            "proc": proc,
            "type": req.type,
            "port": req.port,
            "started_at": time.time(),
            "output": ""
        }
        return {"id": listener_id, "port": req.port, "type": req.type, "status": "started"}
    except Exception as e:
        raise HTTPException(500, f"Failed to start listener: {e}")

@app.post("/listener/stop/{listener_id}")
def listener_stop(listener_id: str, x_api_key: Optional[str] = Header(None)):
    """Stop a listener and get captured output."""
    if API_KEY and (x_api_key != API_KEY):
        raise HTTPException(401, "Invalid API key")
    
    if listener_id not in ACTIVE_LISTENERS:
        raise HTTPException(404, f"Listener {listener_id} not found")
    
    listener = ACTIVE_LISTENERS[listener_id]
    port = listener["port"]
    
    # Kill the process in Kali container
    subprocess.run(
        ["docker", "exec", KALI_HOST, "pkill", "-f", f":{port}"],
        capture_output=True, timeout=5
    )
    
    # Get any output
    try:
        stdout, stderr = listener["proc"].communicate(timeout=1)
        output = stdout.decode() + stderr.decode()
    except:
        output = listener.get("output", "")
    
    del ACTIVE_LISTENERS[listener_id]
    return {"id": listener_id, "status": "stopped", "output": output}

@app.get("/listener/list")
def listener_list(x_api_key: Optional[str] = Header(None)):
    """List all active listeners."""
    if API_KEY and (x_api_key != API_KEY):
        raise HTTPException(401, "Invalid API key")
    
    return {
        "count": len(ACTIVE_LISTENERS),
        "listeners": [
            {"id": lid, "port": l["port"], "type": l["type"], "uptime_sec": int(time.time() - l["started_at"])}
            for lid, l in ACTIVE_LISTENERS.items()
        ]
    }

@app.get("/listener/output/{listener_id}")
def listener_output(listener_id: str, x_api_key: Optional[str] = Header(None)):
    """Check listener output without stopping."""
    if API_KEY and (x_api_key != API_KEY):
        raise HTTPException(401, "Invalid API key")
    
    if listener_id not in ACTIVE_LISTENERS:
        raise HTTPException(404, f"Listener {listener_id} not found")
    
    # Try to get output from nc listener
    listener = ACTIVE_LISTENERS[listener_id]
    port = listener["port"]
    
    # Check if anything connected by looking at netstat
    result = subprocess.run(
        ["docker", "exec", KALI_HOST, "ss", "-tn", f"sport = :{port}"],
        capture_output=True, timeout=5
    )
    connections = result.stdout.decode()
    
    return {
        "id": listener_id,
        "port": port,
        "type": listener["type"],
        "connections": connections,
        "uptime_sec": int(time.time() - listener["started_at"])
    }

@app.post("/debug/rescan")
def debug_rescan(x_api_key: Optional[str] = Header(None)):
    if API_KEY and (x_api_key != API_KEY):
        raise HTTPException(401, "Invalid API key")
    if not ALLOW_ALL:
        raise HTTPException(400, "ALLOW_ALL is disabled; rescan requires it.")
    stats = bootstrap_allow_all()
    return {"ok": True, "stats": stats, "explicit_count": len(ALLOW)}
