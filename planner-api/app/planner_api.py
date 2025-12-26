from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional, Dict, Any

app = FastAPI(title="vluggy planner")

class PlanReq(BaseModel):
    kind: str                 # one of: ip, web, pcap, hash, file
    target: Optional[str] = None
    meta: Optional[Dict[str, Any]] = None

# Minimal routing logic (you can swap to HexStrike/PentestThinking later)
def choose_tool(req: PlanReq):
    k = (req.kind or "").lower()
    if k == "ip":
        # let the tool figure flags via --help on failure
        return {"tool": "nmap", "args": f"{req.target or ''}".strip(), "auto_help": True}
    if k == "web":
        # start with light fingerprint; planner may iterate later
        return {"tool": "whatweb", "args": f"{req.target or ''}".strip(), "auto_help": True}
    if k == "pcap":
        # default to TCP conv; caller can iterate other stats
        return {"tool": "tshark", "args": f"-r {{artifact:{req.target}}} -q -z conv,tcp", "auto_help": False}
    if k == "hash":
        return {"tool": "hashid", "args": f"{req.target or ''}".strip(), "auto_help": True}
    if k == "file":
        # generic triage example
        return {"tool": "file", "args": f"{{artifact:{req.target}}}", "auto_help": True}
    # planner_api.py
    if k == "ssh":
        user = (req.meta or {}).get("user","root")
        key  = (req.meta or {}).get("key")  # artifact name
        host = req.target or ""
        cmd  = (req.meta or {}).get("cmd","id")
        args = f"-o StrictHostKeyChecking=no {user}@{host} '{cmd}'"
        if key: args = f"-i {{artifact:{key}}} " + args
        return {"tool":"ssh","args":args,"auto_help":False}
    raise HTTPException(400, f"Unknown kind '{req.kind}'")

@app.post("/plan")
def plan(req: PlanReq):
    plan = choose_tool(req)
    return {"ok": True, "plan": plan}
