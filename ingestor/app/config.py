"""
CTF Brain Configuration
Sources, patterns, and primitives for CTF knowledge base
"""

# CTF Writeup Sources (deep crawl targets)
CTF_SOURCES = {
    "ctftime": {
        "base_url": "https://ctftime.org",
        "writeups_url": "https://ctftime.org/writeups",
        "event_pattern": r"/event/\d+",
        "writeup_pattern": r"/writeup/\d+",
        "max_depth": 3,
        "rate_limit": 1.0,  # seconds between requests
    },
    "hacktricks": {
        "base_url": "https://book.hacktricks.xyz",
        "sitemap": "https://book.hacktricks.xyz/sitemap.xml",
        "max_depth": 4,
        "rate_limit": 0.5,
    },
    "hacktricks_cloud": {
        "base_url": "https://cloud.hacktricks.xyz",
        "sitemap": "https://cloud.hacktricks.xyz/sitemap.xml",
        "max_depth": 4,
        "rate_limit": 0.5,
    },
    "payloads_all_the_things": {
        "base_url": "https://github.com/swisskyrepo/PayloadsAllTheThings",
        "raw_base": "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master",
        "max_depth": 3,
        "rate_limit": 0.3,
    },
    "gtfobins": {
        "base_url": "https://gtfobins.github.io",
        "max_depth": 2,
        "rate_limit": 0.5,
    },
    "lolbas": {
        "base_url": "https://lolbas-project.github.io",
        "max_depth": 2,
        "rate_limit": 0.5,
    },
    "hackerone_reports": {
        "base_url": "https://hackerone.com/hacktivity",
        "max_depth": 2,
        "rate_limit": 2.0,
    },
    "exploit_notes": {
        "base_url": "https://exploit-notes.hdks.org",
        "max_depth": 3,
        "rate_limit": 0.5,
    },
    "0xdf_writeups": {
        "base_url": "https://0xdf.gitlab.io",
        "max_depth": 3,
        "rate_limit": 0.5,
    },
    "ippsec_rocks": {
        "base_url": "https://ippsec.rocks",
        "max_depth": 2,
        "rate_limit": 1.0,
    },
}

# CTF Categories and their primitives
CTF_CATEGORIES = {
    "web": {
        "primitives": [
            "sqli", "xss", "ssti", "ssrf", "idor", "xxe", 
            "deserialization", "lfi", "rfi", "rce", "auth_bypass",
            "jwt", "oauth", "cors", "csrf", "crlf", "open_redirect",
            "nosql_injection", "graphql", "websocket", "prototype_pollution"
        ],
        "tools": ["sqlmap", "burpsuite", "ffuf", "feroxbuster", "nikto", "wfuzz"],
        "keywords": ["cookie", "session", "header", "parameter", "form", "api", "endpoint"]
    },
    "pwn": {
        "primitives": [
            "buffer_overflow", "stack_overflow", "heap_overflow", "use_after_free",
            "format_string", "rop", "ret2libc", "ret2win", "shellcode",
            "got_overwrite", "plt", "canary_bypass", "aslr_bypass", "pie_bypass",
            "one_gadget", "house_of_force", "tcache_poison", "fastbin_dup"
        ],
        "tools": ["pwntools", "gdb", "gef", "pwndbg", "ropper", "one_gadget", "checksec"],
        "keywords": ["binary", "elf", "libc", "stack", "heap", "malloc", "free", "puts", "gets"]
    },
    "crypto": {
        "primitives": [
            "rsa", "aes", "xor", "padding_oracle", "cbc_bit_flip", "ecb_mode",
            "nonce_reuse", "weak_prng", "lsb_oracle", "hastad_broadcast",
            "wiener", "boneh_durfee", "coppersmith", "bleichenbacher",
            "lattice", "dlp", "ecdsa", "dsa_nonce_reuse"
        ],
        "tools": ["sage", "z3", "factordb", "rsactftool", "hashcat", "john"],
        "keywords": ["encrypt", "decrypt", "key", "iv", "nonce", "prime", "modulus", "exponent"]
    },
    "reversing": {
        "primitives": [
            "static_analysis", "dynamic_analysis", "decompilation", "unpacking",
            "anti_debug", "obfuscation", "vm_protection", "license_check",
            "keygen", "patch", "angr", "symbolic_execution"
        ],
        "tools": ["ghidra", "ida", "radare2", "x64dbg", "gdb", "ltrace", "strace"],
        "keywords": ["assembly", "disassembly", "function", "strcmp", "check", "validate"]
    },
    "forensics": {
        "primitives": [
            "memory_dump", "disk_image", "pcap_analysis", "file_carving",
            "steganography", "metadata", "deleted_files", "timeline",
            "registry", "logs", "browser_artifacts", "malware_analysis"
        ],
        "tools": ["volatility", "autopsy", "binwalk", "foremost", "wireshark", "tshark", "exiftool"],
        "keywords": ["memory", "image", "packet", "capture", "hidden", "embedded", "extract"]
    },
    "misc": {
        "primitives": [
            "osint", "encoding", "esoteric", "jail_escape", "pyjail",
            "sandbox_escape", "race_condition", "timing_attack"
        ],
        "tools": ["cyberchef", "dcode"],
        "keywords": ["decode", "encode", "escape", "sandbox", "jail", "restricted"]
    }
}

# Pattern detection rules (regex patterns to identify primitives)
PRIMITIVE_PATTERNS = {
    # Web
    "sqli": [
        r"sql\s*inject", r"union\s+select", r"' or '1'='1", r"sqlmap",
        r"blind sql", r"error.based", r"time.based", r"boolean.based"
    ],
    "xss": [
        r"cross.site\s*script", r"<script>", r"onerror=", r"javascript:",
        r"reflected\s*xss", r"stored\s*xss", r"dom\s*xss"
    ],
    "ssti": [
        r"template\s*inject", r"\{\{.*\}\}", r"jinja2?", r"twig", r"freemarker",
        r"__class__", r"__mro__", r"__subclasses__"
    ],
    "ssrf": [
        r"server.side\s*request", r"ssrf", r"internal\s*service",
        r"localhost", r"127\.0\.0\.1", r"metadata", r"169\.254\.169\.254"
    ],
    "deserialization": [
        r"deserializ", r"unserialize", r"pickle", r"yaml\.load",
        r"__reduce__", r"ysoserial", r"gadget\s*chain"
    ],
    "jwt": [
        r"jwt", r"json\s*web\s*token", r"alg.*none", r"hs256", r"rs256",
        r"jwk", r"kid\s*inject"
    ],
    
    # Pwn
    "buffer_overflow": [
        r"buffer\s*overflow", r"stack\s*overflow", r"bof", r"overflow",
        r"gets\(", r"strcpy\(", r"sprintf\("
    ],
    "format_string": [
        r"format\s*string", r"%n", r"%x", r"%p", r"printf\s*vuln"
    ],
    "rop": [
        r"return.oriented", r"rop\s*chain", r"gadget", r"pop\s*rdi",
        r"ret2", r"ropper"
    ],
    "heap": [
        r"heap\s*(exploit|overflow|vuln)", r"use.after.free", r"uaf",
        r"double\s*free", r"tcache", r"fastbin", r"house\s*of"
    ],
    
    # Crypto
    "rsa": [
        r"rsa", r"modulus", r"exponent", r"factorization", r"coppersmith",
        r"wiener", r"hastad", r"common\s*modulus"
    ],
    "padding_oracle": [
        r"padding\s*oracle", r"cbc", r"pkcs", r"padding\s*error"
    ],
    "xor": [
        r"xor\s*(cipher|encrypt|key)", r"single.byte\s*xor", r"repeating\s*key"
    ],
    
    # Reversing
    "keygen": [
        r"keygen", r"license\s*check", r"serial\s*number", r"validate\s*key"
    ],
    "anti_debug": [
        r"anti.debug", r"ptrace", r"isdebuggerpresent", r"int\s*3"
    ],
    
    # Forensics
    "memory_forensics": [
        r"memory\s*(dump|forensic)", r"volatility", r"memdump", r"hiberfil"
    ],
    "pcap": [
        r"pcap", r"packet\s*capture", r"wireshark", r"tcpdump", r"network\s*traffic"
    ],
    "steganography": [
        r"stegan", r"hidden\s*data", r"lsb", r"steghide", r"zsteg", r"binwalk"
    ],
}

# Kill-chain templates for each category
KILL_CHAINS = {
    "web_rce": [
        "reconnaissance",
        "identify_vulnerability_class",
        "craft_payload",
        "bypass_filters",
        "achieve_rce",
        "privilege_escalation",
        "capture_flag"
    ],
    "pwn_shellcode": [
        "binary_analysis",
        "find_vulnerability",
        "control_eip_rip",
        "defeat_protections",
        "build_exploit",
        "get_shell",
        "capture_flag"
    ],
    "crypto_decrypt": [
        "identify_algorithm",
        "find_weakness",
        "extract_parameters",
        "mathematical_attack",
        "recover_key_or_plaintext",
        "capture_flag"
    ],
    "forensics_extract": [
        "identify_artifact_type",
        "extract_data",
        "decode_or_decrypt",
        "analyze_content",
        "find_hidden_data",
        "capture_flag"
    ]
}

# Embedding configuration
EMBEDDING_CONFIG = {
    "model": "sentence-transformers/all-MiniLM-L6-v2",
    "dimension": 384,
    "chunk_size": 1500,
    "chunk_overlap": 200,
}

# Supabase table schema
SUPABASE_SCHEMA = {
    "table": "ctf_knowledge",
    "columns": {
        "id": "text primary key",
        "source": "text",
        "url": "text",
        "title": "text",
        "content": "text",
        "category": "text",  # web, pwn, crypto, reversing, forensics, misc
        "primitives": "text[]",  # array of detected primitives
        "tools": "text[]",  # tools mentioned
        "difficulty": "text",  # easy, medium, hard
        "ctf_name": "text",  # if from a CTF
        "ctf_year": "integer",
        "embedding": "vector(384)",
        "created_at": "timestamptz default now()",
        "crawl_depth": "integer",
    }
}
