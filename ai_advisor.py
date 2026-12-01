"""
Educational AI OSINT Advisor (Dual-Mode: Live Gemini/OpenAI API + Built-in Local OSINT Knowledge Engine).
Always enforces an educational, defensive framing and avoids targeting specific third-party organizations.
"""

import json
import os
import re
from typing import Any, Dict, List, Optional

import requests

from query_engine import build_google_dork
from templates_data import OPERATOR_DOCS


# Local semantic knowledge base for zero-API-key operation on Render
KNOWLEDGE_ARCHETYPES = [
    {
        "id": "backups",
        "keywords": ["backup", "bak", "archive", "zip", "tar", "old", "snapshot", "dump", "copy"],
        "title": "Exposed Backup & Archive Files",
        "fields": {
            "site": "example.com",
            "filetypes": ["bak", "sql", "zip", "gz", "old"],
            "inurl": "backup, archive, old, dump",
            "inurl_mode": "OR",
        },
        "why_misconfiguration": (
            "Backup archives (.bak, .zip, .tar.gz, .sql) are frequently created manually inside web-accessible "
            "directories prior to upgrades. Because web servers do not execute backup extensions, requesting them "
            "downloads raw source code, credentials, or database contents directly."
        ),
        "remediation": [
            "Move all backups outside public web document roots (/var/www, /public_html).",
            "Configure Nginx/Apache to explicitly deny HTTP access to .bak, .old, .sql, .swp, and archive extensions.",
            "Automate encrypted backups directly to private object storage (S3/GCS) with public access blocked.",
        ],
    },
    {
        "id": "env_secrets",
        "keywords": ["env", "secret", "password", "key", "token", "credential", "config", "dotenv", "api key"],
        "title": "Exposed Environment & Configuration Files",
        "fields": {
            "site": "example.com",
            "inurl": ".env, config, settings",
            "inurl_mode": "OR",
            "intext": "DB_PASSWORD, APP_KEY, SECRET_KEY, API_KEY",
            "intext_mode": "OR",
        },
        "why_misconfiguration": (
            "Modern web frameworks store database passwords and API tokens in .env or YAML/INI files. If a web "
            "server points its document root at the project root instead of /public (or fails to block dotfiles), "
            "search crawlers index plain-text secrets."
        ),
        "remediation": [
            "Point the web server document root exclusively to the /public or /dist subdirectory.",
            "Add server rules denying all dotfiles (e.g., Nginx: location ~ /\\. { deny all; }).",
            "Inject production secrets via platform environment variables (e.g., Render Environment Variables) rather than files on disk.",
        ],
    },
    {
        "id": "login_admin",
        "keywords": ["login", "admin", "panel", "dashboard", "portal", "cpanel", "wordpress", "wp-admin", "console", "sso"],
        "title": "Exposed Administrative & Login Panels",
        "fields": {
            "site": "example.com",
            "inurl": "admin, login, dashboard, wp-admin, cpanel",
            "inurl_mode": "OR",
            "intitle": "login, admin, dashboard, sign in",
            "intitle_mode": "OR",
        },
        "why_misconfiguration": (
            "Publicly indexed management consoles expand an organization's external attack surface. Even when "
            "authentication is present, internet exposure invites credential stuffing, phishing clones, and zero-day exploitation."
        ),
        "remediation": [
            "Place administrative panels behind a corporate VPN, Zero-Trust Access proxy, or IP allowlist.",
            "Enforce phishing-resistant MFA (WebAuthn/FIDO2) and strict brute-force rate limits.",
            "Apply X-Robots-Tag: noindex headers to authentication routes so they stay out of search indexes.",
        ],
    },
    {
        "id": "directories",
        "keywords": ["directory", "directories", "index of", "autoindex", "folder", "listing", "browse", "uploads"],
        "title": "Open Directory Listings (Autoindex Misconfiguration)",
        "fields": {
            "site": "example.com",
            "intitle": "index of",
            "intext": "Parent Directory",
            "exclusions": "inurl:mirror",
        },
        "why_misconfiguration": (
            "When a directory lacks an index.html/index.php file and auto-indexing is enabled, the web server "
            "renders a navigable listing of every file inside—revealing unlinked documents, scripts, and backups."
        ),
        "remediation": [
            "Disable directory listing globally (Apache: Options -Indexes; Nginx: autoindex off;).",
            "Audit upload and asset folders to ensure no sensitive customer files are stored in public paths.",
        ],
    },
    {
        "id": "documents",
        "keywords": ["pdf", "doc", "docx", "excel", "xlsx", "csv", "spreadsheet", "confidential", "internal", "invoice", "pii", "report"],
        "title": "Exposed Internal Documents & Spreadsheets",
        "fields": {
            "site": "example.com",
            "filetypes": ["pdf", "xlsx", "docx", "csv"],
            "intext": "confidential, internal use only, proprietary",
            "intext_mode": "OR",
        },
        "why_misconfiguration": (
            "Documents uploaded to CMS media libraries or unauthenticated static folders are crawled automatically "
            "if linked anywhere. Even deleted files may remain in search caches until removed."
        ),
        "remediation": [
            "Host internal documents exclusively behind authenticated portals with RBAC controls.",
            "Strip author/system metadata from externally published PDFs and spreadsheets.",
            "Use Google Search Console URL removal tools immediately after remediating accidental exposures.",
        ],
    },
    {
        "id": "logs_debug",
        "keywords": ["log", "logs", "error", "stack", "trace", "debug", "exception", "warning", "phpinfo", "swagger", "api"],
        "title": "Exposed Logs, Debug Output & API Specs",
        "fields": {
            "site": "example.com",
            "filetypes": ["log", "txt"],
            "intext": "Traceback, Fatal error, Exception, SQL syntax",
            "intext_mode": "OR",
        },
        "why_misconfiguration": (
            "Leaving DEBUG=True enabled or writing application logs inside web roots leaks internal filesystem "
            "paths, framework versions, SQL schema details, and sometimes bearer tokens."
        ),
        "remediation": [
            "Disable verbose error rendering in production (DEBUG=False / display_errors=Off).",
            "Write logs strictly outside web roots or stream them to centralized private log management.",
            "Gate interactive Swagger/OpenAPI/GraphiQL consoles behind internal authentication.",
        ],
    },
    {
        "id": "database",
        "keywords": ["sql", "database", "db", "mysql", "postgres", "phpmyadmin", "adminer", "mongo", "sqlite"],
        "title": "Database Dumps & Web DB Consoles",
        "fields": {
            "site": "example.com",
            "filetypes": ["sql"],
            "intext": "CREATE TABLE, INSERT INTO, SQL Dump",
            "intext_mode": "OR",
        },
        "why_misconfiguration": (
            "Raw SQL exports or web-accessible database UIs represent critical data-exposure hazards, often "
            "revealing complete schemas, user tables, and password hashes."
        ),
        "remediation": [
            "Never place .sql exports inside web-served directories.",
            "Bind database web consoles to localhost and access strictly via SSH tunnels or private bastions.",
            "Rotate database credentials and audit access logs if any dump was ever publicly reachable.",
        ],
    },
    {
        "id": "cloud_subdomains",
        "keywords": ["cloud", "s3", "bucket", "azure", "gcp", "subdomain", "staging", "dev", "uat", "shadow", "footprint"],
        "title": "Shadow-IT Subdomains & Staging Footprint Audit",
        "fields": {
            "site": "example.com",
            "inurl": "staging, dev, uat, test, beta",
            "inurl_mode": "OR",
            "exclude_sites": "www.example.com",
        },
        "why_misconfiguration": (
            "Excluding the primary www host exposes forgotten staging, testing, and legacy subdomains that "
            "frequently run unpatched dependencies, relaxed auth, or debug instrumentation."
        ),
        "remediation": [
            "Maintain a live subdomain inventory and retire dangling DNS/CNAME entries.",
            "Restrict staging/dev environments to corporate VPNs and apply X-Robots-Tag: noindex.",
            "Enable Block Public Access on cloud object storage buckets by default.",
        ],
    },
    {
        "id": "git_source",
        "keywords": ["git", "source", "repo", "commit", "docker", "yaml", "ci", "jenkins", "pipeline"],
        "title": "Exposed Version Control (.git) & DevOps Artifacts",
        "fields": {
            "site": "example.com",
            "inurl": ".git, docker-compose, jenkins",
            "inurl_mode": "OR",
            "intitle": "index of, Dashboard [Jenkins]",
            "intitle_mode": "OR",
        },
        "why_misconfiguration": (
            "Deploying raw git working trees to web roots lets anyone fetch .git/HEAD and reconstruct proprietary "
            "source code and historical secrets."
        ),
        "remediation": [
            "Deploy clean build artifacts rather than raw repository checkouts.",
            "Explicitly deny access to /.git, /.svn, and /.hg at the reverse proxy or CDN layer.",
        ],
    },
]

DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|org|net|edu|gov|io|co|in|uk|de|app|dev|ai)\b", re.IGNORECASE)


def _detect_third_party_target(text: str) -> Optional[str]:
    """Detect if the prompt mentions a real-looking domain other than safe placeholder domains."""
    safe_placeholders = {"example.com", "example.org", "example.net", "yourdomain.com", "test.local", "localhost"}
    for match in DOMAIN_RE.findall(text or ""):
        if match.lower() not in safe_placeholders:
            return match
    return None


def _call_gemini_api(prompt: str) -> Optional[Dict[str, Any]]:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None
    model = os.environ.get("GEMINI_MODEL", "gemini-2.0-flash").strip()
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.25,
            "responseMimeType": "application/json",
        },
    }
    try:
        resp = requests.post(url, json=payload, timeout=15)
        resp.raise_for_status()
        data = resp.json()
        raw_text = data["candidates"][0]["content"]["parts"][0]["text"]
        return json.loads(raw_text)
    except Exception:
        return None


def _call_openai_api(system_prompt: str, user_prompt: str) -> Optional[Dict[str, Any]]:
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        return None
    model = os.environ.get("OPENAI_MODEL", "gpt-4o-mini").strip()
    url = "https://api.openai.com/v1/chat/completions"
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    payload = {
        "model": model,
        "temperature": 0.25,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=15)
        resp.raise_for_status()
        raw_text = resp.json()["choices"][0]["message"]["content"]
        return json.loads(raw_text)
    except Exception:
        return None


def suggest_dork_from_intent(intent: str, current_fields: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Convert a plain-language educational OSINT learning goal into structured dork operators
    and a security-hygiene explanation. Never targets unauthorized third-party organizations.
    """
    cleaned_intent = (intent or "").strip()
    if not cleaned_intent:
        return {
            "error": "Please describe what exposure pattern you want to learn about (e.g., 'exposed backup files')."
        }

    detected_domain = _detect_third_party_target(cleaned_intent)
    sanitized_intent = DOMAIN_RE.sub("example.com", cleaned_intent) if detected_domain else cleaned_intent
    ethical_notice = (
        f"Educational Guardrail: Replaced specific domain '{detected_domain}' with placeholder 'example.com'. "
        "Only substitute your own organization's domain or a system you have signed authorization to assess."
        if detected_domain
        else "Educational Framing: Generated using placeholder scope 'example.com'. Replace with your authorized target domain before running."
    )

    system_instruction = (
        "You are an educational cybersecurity and defensive OSINT instructor. "
        "Given a student's plain-language description of an exposure pattern to study, return strict JSON with keys: "
        '"title" (string), '
        '"summary" (string, 2 concise sentences), '
        '"suggested_fields" (object with optional keys: site, filetypes (list of ext strings), intitle, intitle_mode, inurl, inurl_mode, intext, intext_mode, exact_phrases, exclude_sites, exclusions), '
        '"why_misconfiguration" (string explaining why this pattern signals misconfiguration), '
        '"remediation" (list of 3 concrete defensive hardening steps). '
        "ALWAYS set site to 'example.com' (never target real third-party companies). Maintain strictly defensive/educational tone."
    )

    # Try live LLM if configured
    ai_json = None
    engine_used = "local-osint-engine"

    if os.environ.get("GEMINI_API_KEY"):
        ai_json = _call_gemini_api(f"{system_instruction}\n\nStudent learning topic: {sanitized_intent}")
        if ai_json:
            engine_used = "gemini-api"
    elif os.environ.get("OPENAI_API_KEY"):
        ai_json = _call_openai_api(system_instruction, f"Student learning topic: {sanitized_intent}")
        if ai_json:
            engine_used = "openai-api"

    if ai_json and isinstance(ai_json, dict) and isinstance(ai_json.get("suggested_fields"), dict):
        fields = ai_json["suggested_fields"]
        fields["site"] = "example.com"
        built = build_google_dork(fields)
        return {
            "engine": engine_used,
            "title": ai_json.get("title", "Suggested Educational Dork Pattern"),
            "summary": ai_json.get("summary", ""),
            "suggested_fields": fields,
            "built": built,
            "why_misconfiguration": ai_json.get("why_misconfiguration", ""),
            "remediation": ai_json.get("remediation", []),
            "ethical_notice": ethical_notice,
        }

    # Built-in Local OSINT Knowledge Engine (deterministic, instant, works without API keys)
    tokens = set(re.findall(r"[a-z0-9_.+-]+", sanitized_intent.lower()))
    best_match = None
    best_score = 0
    for arch in KNOWLEDGE_ARCHETYPES:
        score = 0
        for kw in arch["keywords"]:
            if kw in sanitized_intent.lower():
                score += 3 if " " in kw else 2
            elif kw in tokens:
                score += 2
        if score > best_score:
            best_score = score
            best_match = arch

    if not best_match:
        # Compose a clean general educational audit pattern
        keywords = [w for w in re.findall(r"[a-zA-Z]{4,}", sanitized_intent.lower()) if w not in {
            "find", "search", "show", "learn", "about", "exposed", "files", "pages", "example", "check", "audit", "how", "what"
        }][:3]
        inurl_guess = ", ".join(keywords) if keywords else "admin, backup, config"
        fields = {
            "site": "example.com",
            "inurl": inurl_guess,
            "inurl_mode": "OR",
            "exclude_sites": "www.example.com",
        }
        built = build_google_dork(fields)
        return {
            "engine": "local-osint-engine",
            "title": f"Custom Exposure Audit: {sanitized_intent[:60]}",
            "summary": (
                "Constructed a scoped defensive reconnaissance pattern combining domain anchoring (site:), "
                "URL keyword targeting (inurl:), and primary-site exclusion (-site:) to inspect public footprint exposure."
            ),
            "suggested_fields": fields,
            "built": built,
            "why_misconfiguration": (
                "Combining site: scoping with descriptive path keywords (inurl:) highlights endpoints or files that "
                "were unintentionally indexed without authentication or noindex directives."
            ),
            "remediation": [
                "Audit indexed pages using Google Search Console to verify only intentional public assets appear.",
                "Apply X-Robots-Tag: noindex on internal portals and pre-production hosts.",
                "Enforce authentication and least-privilege access controls on non-public paths.",
            ],
            "ethical_notice": ethical_notice,
        }

    fields = dict(best_match["fields"])
    built = build_google_dork(fields)
    return {
        "engine": "local-osint-engine",
        "title": best_match["title"],
        "summary": (
            f"Matched your educational objective to the '{best_match['title']}' OSINT pattern. "
            "Review the suggested operators and defensive notes below before loading into the builder."
        ),
        "suggested_fields": fields,
        "built": built,
        "why_misconfiguration": best_match["why_misconfiguration"],
        "remediation": best_match["remediation"],
        "ethical_notice": ethical_notice,
    }


def explain_dork_pattern(query: str, active_operators: Optional[List[str]] = None) -> Dict[str, Any]:
    """
    Explain in context why a given Google dork pattern is a known indicator of misconfiguration,
    breaking down every operator used and offering defensive security hygiene guidance.
    """
    q = (query or "").strip()
    if not q:
        return {"error": "Build or enter a query first so the advisor can analyze its security context."}

    ops = active_operators or []
    # Also auto-detect operators from raw query string
    op_patterns = {
        "site": r"\bsite:",
        "filetype": r"\b(?:filetype|ext):",
        "intitle": r"\b(?:all)?intitle:",
        "inurl": r"\b(?:all)?inurl:",
        "intext": r"\b(?:all)?intext:",
        "date_range": r"\b(?:after|before):",
        "exclusion": r"(?:^|\s)-\S+",
        "exact_phrase": r'"[^"]+"',
        "related": r"\brelated:",
    }
    for op_key, regex in op_patterns.items():
        if re.search(regex, q, re.IGNORECASE) and op_key not in ops:
            ops.append(op_key)

    # Check live LLM option
    system_instruction = (
        "You are a defensive cybersecurity instructor explaining an educational Google Dork query. "
        "Return strict JSON with keys: "
        '"risk_signal" (Low/Medium/High/Critical), '
        '"context_explanation" (2-3 crisp sentences explaining what exposure this pattern uncovers and why it signals misconfiguration), '
        '"defensive_actions" (list of 3 concise remediation steps). '
        "Never instruct exploitation; frame purely around security hygiene and authorized self-assessment."
    )
    ai_json = None
    engine_used = "local-osint-engine"
    if os.environ.get("GEMINI_API_KEY"):
        ai_json = _call_gemini_api(f"{system_instruction}\n\nQuery to analyze: {q}")
        if ai_json:
            engine_used = "gemini-api"
    elif os.environ.get("OPENAI_API_KEY"):
        ai_json = _call_openai_api(system_instruction, f"Query to analyze: {q}")
        if ai_json:
            engine_used = "openai-api"

    breakdown = []
    for op_key in ops:
        doc = OPERATOR_DOCS.get(op_key)
        if doc:
            breakdown.append(
                {
                    "operator": op_key,
                    "title": doc["title"],
                    "what_it_reveals": doc["what_it_reveals"],
                    "remediation": doc["remediation"],
                }
            )

    if ai_json and isinstance(ai_json, dict) and ai_json.get("context_explanation"):
        return {
            "engine": engine_used,
            "query": q,
            "risk_signal": ai_json.get("risk_signal", "Medium"),
            "context_explanation": ai_json["context_explanation"],
            "operator_breakdown": breakdown,
            "defensive_actions": ai_json.get("defensive_actions", []),
        }

    # Intelligent local contextual synthesis
    ql = q.lower()
    risk_signal = "Info"
    findings: List[str] = []
    actions: List[str] = []

    if any(k in ql for k in [".env", "db_password", ".git", "wp-config", "phpmyadmin", "filetype:sql"]):
        risk_signal = "Critical"
        findings.append(
            "This pattern targets high-impact configuration files, credential variables, version control metadata, or raw SQL dumps. "
            "Public indexing of these artifacts signals a severe deployment or web-server hardening flaw."
        )
        actions.append("Block dotfiles and backup/SQL extensions at the web server or CDN layer immediately.")
        actions.append("Rotate any exposed database passwords, API keys, or session secrets and audit access logs.")
    elif any(k in ql for k in ["index of", "admin", "login", "backup", "filetype:bak", "filetype:log", "confidential"]):
        risk_signal = "High"
        findings.append(
            "This pattern surfaces unhardened directories, administrative panels, internal documents, or diagnostic logs. "
            "When discoverable via search engines, these assets unnecessarily expand an organization's public attack surface."
        )
        actions.append("Disable directory auto-indexing and restrict admin interfaces behind VPN or Zero-Trust SSO.")
        actions.append("Move internal documents and logs out of public document roots.")
    elif any(k in ql for k in ["staging", "dev", "swagger", "traceback", "sql syntax", "filetype:pdf", "filetype:xlsx"]):
        risk_signal = "Medium"
        findings.append(
            "This query inspects pre-production hosts, interactive API docs, verbose error outputs, or indexed documents "
            "that commonly leak architecture details, versions, or metadata."
        )
        actions.append("Disable debug error outputs in production and apply X-Robots-Tag: noindex to staging hosts.")
    else:
        findings.append(
            "This structured query narrows Google's index using targeted search operators to inspect a domain's publicly visible footprint."
        )

    if "site:" not in ql:
        findings.append(
            "Note: No site: boundary is currently set—add site:yourdomain.com before running to keep reconnaissance strictly inside authorized scope."
        )
        actions.append("Anchor every assessment query with an authorized site: operator and retain written scope approval.")
    else:
        actions.append("Schedule periodic defensive self-audits in Google Search Console to detect accidental indexing early.")

    return {
        "engine": "local-osint-engine",
        "query": q,
        "risk_signal": risk_signal,
        "context_explanation": " ".join(findings),
        "operator_breakdown": breakdown,
        "defensive_actions": actions,
    }
