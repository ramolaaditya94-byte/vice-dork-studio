"""
Categorized Google Dork Template Library & Educational Operator Reference.
Designed strictly for authorized OSINT training, exposure awareness, and defensive hygiene.
"""

OPERATOR_DOCS = {
    "site": {
        "syntax": "site:example.com",
        "title": "Domain & Subdomain Scoping (site:)",
        "category": "Scope Control",
        "what_it_reveals": (
            "Restricts Google results exclusively to a specific domain, subdomain, URL path, or top-level domain "
            "(e.g., site:example.com or site:*.example.com -site:www.example.com for subdomain discovery)."
        ),
        "security_hygiene": (
            "Always anchor OSINT queries with site: to stay strictly inside authorized scope. Defenders use it to "
            "audit forgotten staging, dev, or shadow-IT subdomains indexed publicly."
        ),
        "remediation": (
            "Maintain an authoritative asset inventory, restrict staging hosts via VPN/IP allowlists, and apply "
            "X-Robots-Tag: noindex headers on non-public subdomains."
        ),
    },
    "filetype": {
        "syntax": "filetype:pdf / filetype:sql",
        "title": "Document & Artifact Filtering (filetype:)",
        "category": "Asset Discovery",
        "what_it_reveals": (
            "Matches indexed files by extension such as PDF, XLSX, DOCX, SQL, LOG, XML, ENV, or BAK. "
            "Often uncovers inadvertently published internal reports, backups, or metadata-rich documents."
        ),
        "security_hygiene": (
            "Search engines crawl publicly reachable file links even when no navigation menu links to them. "
            "Unintended file indexing is one of the highest-impact passive exposure vectors."
        ),
        "remediation": (
            "Store sensitive files outside web roots, enforce authenticated download endpoints, strip EXIF/author "
            "metadata from public PDFs, and block backup extensions (.bak, .sql, .old) at the web server level."
        ),
    },
    "intitle": {
        "syntax": 'intitle:"index of"',
        "title": "HTML Title Tag Matching (intitle:)",
        "category": "Service Fingerprinting",
        "what_it_reveals": (
            "Searches specifically inside the HTML <title> element. Highly effective for identifying open directory "
            "listings, default web server pages, admin dashboards, and monitoring consoles."
        ),
        "security_hygiene": (
            "Default application titles immediately fingerprint technology stacks and expose administrative panels "
            "to automated reconnaissance."
        ),
        "remediation": (
            "Disable directory listing (Apache: Options -Indexes; Nginx: autoindex off;), place admin consoles behind "
            "SSO/VPN, and remove default server splash pages."
        ),
    },
    "inurl": {
        "syntax": "inurl:/admin/login",
        "title": "URL Path & Parameter Targeting (inurl:)",
        "category": "Endpoint Mapping",
        "what_it_reveals": (
            "Filters pages whose URL path or query parameters contain specific keywords such as admin, config, "
            "backup, swagger, phpmyadmin, or debug parameters."
        ),
        "security_hygiene": (
            "Predictable administrative routes, exposed API documentation, or sensitive URL tokens can leak "
            "application structure and attack surface."
        ),
        "remediation": (
            "Avoid putting secrets or session tokens in URL query strings, disable Swagger/GraphiQL in production, "
            "and enforce network-level isolation for management paths."
        ),
    },
    "intext": {
        "syntax": 'intext:"DB_PASSWORD"',
        "title": "Page Body Content Matching (intext:)",
        "category": "Leak Detection",
        "what_it_reveals": (
            "Searches within the visible body text of indexed pages—ideal for spotting verbose stack traces, "
            "SQL error strings, leaked configuration keys, or internal confidentiality footers."
        ),
        "security_hygiene": (
            "Verbose error messages and debug dumps leak internal file paths, framework versions, and database "
            "schemas to anyone querying search indexes."
        ),
        "remediation": (
            "Disable debug mode in production (DEBUG=False), return generic error pages (HTTP 500/404), and "
            "implement automated secret scanning in CI/CD pipelines."
        ),
    },
    "exact_phrase": {
        "syntax": '"Confidential - Internal Use Only"',
        "title": "Exact Phrase Matching (\"...\")",
        "category": "Precision Filtering",
        "what_it_reveals": (
            "Forces Google to match the exact sequence of words verbatim, eliminating synonym expansion and noise "
            "when auditing specific banners, classification headers, or error strings."
        ),
        "security_hygiene": (
            "Internal document watermarks or classification labels ('Internal Only', 'Do Not Distribute') frequently "
            "reveal documents accidentally uploaded to public portals."
        ),
        "remediation": (
            "Implement Data Loss Prevention (DLP) policies and review public document buckets periodically using "
            "exact-phrase self-audits."
        ),
    },
    "date_range": {
        "syntax": "after:2025-01-01 before:2026-12-31",
        "title": "Temporal Bounding (after: / before:)",
        "category": "Timeline Analysis",
        "what_it_reveals": (
            "Limits results to pages indexed or published within a specific date window—crucial for spotting "
            "recent accidental exposures after a deployment or legacy forgotten files."
        ),
        "security_hygiene": (
            "Recent spikes in newly indexed files often trace back to a misconfigured deployment pipeline or "
            "newly opened S3/storage permission."
        ),
        "remediation": (
            "Run scheduled post-release footprint checks and monitor Google Search Console indexing alerts."
        ),
    },
    "exclusion": {
        "syntax": "-site:www.example.com -inurl:blog",
        "title": "Noise Reduction & Negative Scoping (-)",
        "category": "Refinement",
        "what_it_reveals": (
            "Excludes specified domains, paths, file extensions, or keywords. Essential for peeling away known "
            "marketing sites (e.g., -site:www.example.com) to uncover lesser-known subdomains."
        ),
        "security_hygiene": (
            "Filtering out primary production domains reveals forgotten test, UAT, legacy, or regional portals "
            "that rarely receive timely security patches."
        ),
        "remediation": (
            "Decommission unused DNS records promptly to prevent subdomain takeovers and shadow-IT sprawl."
        ),
    },
    "related": {
        "syntax": "related:example.com",
        "title": "Related Domain Discovery (related:)",
        "category": "Ecosystem Mapping",
        "what_it_reveals": (
            "Surfaces domains Google considers topically or structurally similar to a reference domain."
        ),
        "security_hygiene": (
            "Useful in threat-intelligence context to understand brand lookalikes, ecosystem peers, or sister sites."
        ),
        "remediation": (
            "Monitor typosquatting and brand impersonation domains as part of external attack surface management."
        ),
    },
    "keywords": {
        "syntax": "password OR credentials OR token",
        "title": "Boolean Logic & Wildcards (OR / *)",
        "category": "Query Composition",
        "what_it_reveals": (
            "Combines multiple indicators using uppercase OR and wildcard placeholders (*) to broaden exposure "
            "checks without running dozens of separate manual searches."
        ),
        "security_hygiene": (
            "Broad boolean queries mirror how automated OSINT recon tools sweep public footprints for low-hanging "
            "misconfigurations."
        ),
        "remediation": (
            "Proactively run defensive dork audits against your own domains during quarterly security reviews."
        ),
    },
}


DORK_CATEGORIES = [
    {"id": "all", "name": "All Templates", "icon": "layers"},
    {"id": "documents", "name": "Exposed Documents", "icon": "file-text"},
    {"id": "login_panels", "name": "Login & Admin Panels", "icon": "lock"},
    {"id": "directories", "name": "Open Directories", "icon": "folder-open"},
    {"id": "configs", "name": "Config & Env Files", "icon": "settings"},
    {"id": "databases", "name": "Database & Backups", "icon": "database"},
    {"id": "logs_errors", "name": "Logs, Errors & Debug", "icon": "terminal"},
    {"id": "cloud_footprint", "name": "Cloud & Subdomain Audit", "icon": "cloud"},
]


DORK_TEMPLATES = [
    # --- 1. EXPOSED DOCUMENTS ---
    {
        "id": "doc-confidential-pdf",
        "title": "Confidential & Internal PDF Documents",
        "category": "documents",
        "risk": "High",
        "tags": ["PDF", "DLP", "Classification"],
        "fields": {
            "site": "example.com",
            "filetypes": ["pdf"],
            "intext": "confidential, internal use only, not for distribution",
            "intext_mode": "OR",
            "exclusions": "inurl:privacy, inurl:terms",
        },
        "what_it_reveals": (
            "Identifies PDF files hosted on the authorized domain that contain internal classification watermarks "
            "or restriction disclaimers, indicating documents potentially uploaded to a public directory by mistake."
        ),
        "why_it_matters": (
            "Internal architecture diagrams, HR policies, financial projections, or vendor contracts often carry "
            "confidentiality headers. Once indexed, cached copies can persist even after deletion."
        ),
        "remediation": (
            "Move internal documents behind authenticated portals (SharePoint/Google Workspace/Intranet), "
            "configure X-Robots-Tag: noindex, and submit urgent URL removal requests in Google Search Console."
        ),
    },
    {
        "id": "doc-spreadsheets-exports",
        "title": "Publicly Indexed Spreadsheets & Data Exports",
        "category": "documents",
        "risk": "High",
        "tags": ["XLSX", "CSV", "PII Risk"],
        "fields": {
            "site": "example.com",
            "filetypes": ["xlsx", "xls", "csv"],
            "intext": "email, phone, employee, roster",
            "intext_mode": "OR",
        },
        "what_it_reveals": (
            "Surfaces spreadsheets and CSV exports containing structured tabular data such as contact lists, "
            "inventories, budgets, or user exports."
        ),
        "why_it_matters": (
            "Accidental public hosting of CSV/XLSX files is a leading cause of unintentional PII leakage and "
            "phishing target-list harvesting."
        ),
        "remediation": (
            "Disallow public direct-file access to upload/export directories, require signed short-lived URLs for "
            "report downloads, and block indexing of /exports/ paths."
        ),
    },
    {
        "id": "doc-presentations-specs",
        "title": "Architecture Decks & Technical Word Docs",
        "category": "documents",
        "risk": "Medium",
        "tags": ["DOCX", "PPTX", "Metadata"],
        "fields": {
            "site": "example.com",
            "filetypes": ["docx", "pptx"],
            "intext": "architecture, roadmap, internal, diagram",
            "intext_mode": "OR",
        },
        "what_it_reveals": (
            "Locates Word documents and PowerPoint decks detailing network layouts, internal tooling, or project "
            "roadmaps—often containing hidden author usernames and software versions in document metadata."
        ),
        "why_it_matters": (
            "Metadata leaks internal naming conventions, Active Directory usernames, and software versions that "
            "aid social engineering and reconnaissance."
        ),
        "remediation": (
            "Scrub document properties before publishing external collateral and convert public materials to "
            "sanitized PDFs."
        ),
    },
    {
        "id": "doc-invoice-financial",
        "title": "Billing, Invoice & Procurement Artifacts",
        "category": "documents",
        "risk": "High",
        "tags": ["PDF", "Finance", "Invoice"],
        "fields": {
            "site": "example.com",
            "filetypes": ["pdf", "xlsx"],
            "inurl": "invoice, billing, receipt, statement",
            "inurl_mode": "OR",
        },
        "what_it_reveals": (
            "Finds publicly reachable invoice or billing documents stored in predictable URL structures without "
            "session validation."
        ),
        "why_it_matters": (
            "Predictable invoice paths frequently suffer from IDOR (Insecure Direct Object Reference) and expose "
            "customer names, addresses, and vendor banking info."
        ),
        "remediation": (
            "Serve customer invoices strictly through authenticated API endpoints with authorization checks and "
            "non-guessable UUIDs."
        ),
    },

    # --- 2. LOGIN & ADMIN PANELS ---
    {
        "id": "login-admin-portals",
        "title": "Exposed Administrative & CMS Login Panels",
        "category": "login_panels",
        "risk": "High",
        "tags": ["Admin", "Auth", "Attack Surface"],
        "fields": {
            "site": "example.com",
            "inurl": "admin, wp-admin, administrator, cpanel, dashboard",
            "inurl_mode": "OR",
            "intitle": "login, sign in, admin",
            "intitle_mode": "OR",
        },
        "what_it_reveals": (
            "Enumerates publicly indexed administrative portals, CMS dashboards, and control panels across an "
            "organization's web footprint."
        ),
        "why_it_matters": (
            "Internet-exposed admin interfaces become immediate targets for credential stuffing, brute force, "
            "and unpatched CMS exploits."
        ),
        "remediation": (
            "Restrict administrative interfaces to corporate VPN or Zero-Trust proxies (e.g., Cloudflare Access), "
            "enforce MFA, and implement strict rate limiting."
        ),
    },
    {
        "id": "login-db-web-interfaces",
        "title": "Web Database Management Consoles (phpMyAdmin / Adminer)",
        "category": "login_panels",
        "risk": "Critical",
        "tags": ["phpMyAdmin", "Adminer", "Database"],
        "fields": {
            "site": "example.com",
            "intitle": "phpMyAdmin, Adminer, pgAdmin",
            "intitle_mode": "OR",
            "inurl": "phpmyadmin, adminer, dbadmin",
            "inurl_mode": "OR",
        },
        "what_it_reveals": (
            "Detects publicly reachable web-based SQL administration tools such as phpMyAdmin, Adminer, or pgAdmin."
        ),
        "why_it_matters": (
            "Direct web exposure of database consoles dramatically increases risk of total data compromise if "
            "weak credentials or known CVEs exist."
        ),
        "remediation": (
            "Never expose database admin UIs to the public internet. Bind them to localhost and access exclusively "
            "via SSH tunneling or private VPC bastion hosts."
        ),
    },
    {
        "id": "login-devops-dashboards",
        "title": "Exposed DevOps, CI/CD & Monitoring Dashboards",
        "category": "login_panels",
        "risk": "Critical",
        "tags": ["Jenkins", "Grafana", "Kibana", "CI/CD"],
        "fields": {
            "site": "example.com",
            "intitle": "Dashboard [Jenkins], Grafana, Kibana, GitLab",
            "intitle_mode": "OR",
        },
        "what_it_reveals": (
            "Locates publicly indexed engineering infrastructure including Jenkins build servers, Grafana metrics, "
            "Kibana logs, and self-hosted Git portals."
        ),
        "why_it_matters": (
            "CI/CD and telemetry panels can leak build secrets, deployment pipelines, internal hostnames, or even "
            "permit remote code execution if misconfigured."
        ),
        "remediation": (
            "Move all internal DevOps tooling onto private networks, disable anonymous Grafana/Jenkins read access, "
            "and mandate hardware-backed SSO."
        ),
    },
    {
        "id": "login-webmail-vpn",
        "title": "Corporate Webmail, SSO & Remote Access Portals",
        "category": "login_panels",
        "risk": "Medium",
        "tags": ["VPN", "OWA", "Webmail", "Perimeter"],
        "fields": {
            "site": "example.com",
            "inurl": "owa, webmail, vpn, remote, sso",
            "inurl_mode": "OR",
            "intitle": "Outlook, Webmail, Login, Portal",
            "intitle_mode": "OR",
        },
        "what_it_reveals": (
            "Maps employee-facing remote access gateways, Exchange/OWA portals, and VPN endpoints."
        ),
        "why_it_matters": (
            "Remote access appliances are frequent targets for password spraying and perimeter zero-day vulnerabilities."
        ),
        "remediation": (
            "Enforce phishing-resistant MFA (FIDO2/WebAuthn), enable account lockout protections, and apply vendor "
            "security patches immediately."
        ),
    },

    # --- 3. OPEN DIRECTORIES ---
    {
        "id": "dir-index-of-general",
        "title": "Open Directory Listings (Index of /)",
        "category": "directories",
        "risk": "High",
        "tags": ["Autoindex", "Apache", "Nginx"],
        "fields": {
            "site": "example.com",
            "intitle": "index of",
            "intext": "Parent Directory",
        },
        "what_it_reveals": (
            "Discovers web server directories where automatic directory indexing is enabled, exposing raw file "
            "trees, scripts, and unlinked assets."
        ),
        "why_it_matters": (
            "Directory browsing reveals hidden files, old archives, and internal folder structures that were never "
            "intended to be browsable."
        ),
        "remediation": (
            "Disable directory listing globally (Apache: Options -Indexes; Nginx: autoindex off; IIS: disable "
            "Directory Browsing)."
        ),
    },
    {
        "id": "dir-backup-folders",
        "title": "Open Backup & Archive Directories",
        "category": "directories",
        "risk": "Critical",
        "tags": ["Backups", "Archives", "Index Of"],
        "fields": {
            "site": "example.com",
            "intitle": "index of",
            "inurl": "backup, backups, old, archive, temp",
            "inurl_mode": "OR",
        },
        "what_it_reveals": (
            "Targets browsable folders specifically named backup, old, or archive that often contain zipped "
            "source code or pre-migration snapshots."
        ),
        "why_it_matters": (
            "Old site snapshots routinely include hardcoded credentials, legacy vulnerable code, and database exports."
        ),
        "remediation": (
            "Never store backups inside web-accessible document roots; use encrypted off-server object storage "
            "with lifecycle retention policies."
        ),
    },
    {
        "id": "dir-uploads-media",
        "title": "Exposed User Uploads & Attachments Folders",
        "category": "directories",
        "risk": "Medium",
        "tags": ["Uploads", "WordPress", "Storage"],
        "fields": {
            "site": "example.com",
            "intitle": "index of",
            "inurl": "uploads, wp-content/uploads, attachments, files",
            "inurl_mode": "OR",
        },
        "what_it_reveals": (
            "Exposes browsable upload directories where users or staff submit resumes, ID scans, or support attachments."
        ),
        "why_it_matters": (
            "Sensitive user-submitted attachments placed in an auto-indexed directory become publicly downloadable "
            "by anyone."
        ),
        "remediation": (
            "Disable autoindex, disable script execution in upload folders, and store sensitive uploads in private "
            "buckets accessed via signed URLs."
        ),
    },

    # --- 4. CONFIG & ENV FILES ---
    {
        "id": "cfg-env-files",
        "title": "Exposed Environment Variable Files (.env)",
        "category": "configs",
        "risk": "Critical",
        "tags": [".env", "Secrets", "Credentials"],
        "fields": {
            "site": "example.com",
            "inurl": ".env",
            "intext": "DB_PASSWORD, APP_KEY, AWS_SECRET_ACCESS_KEY, MAIL_PASSWORD",
            "intext_mode": "OR",
        },
        "what_it_reveals": (
            "Checks whether framework environment files (.env used by Laravel, Node, Django, Flask) are publicly "
            "readable and indexed."
        ),
        "why_it_matters": (
            "An exposed .env file typically contains database credentials, API keys, SMTP secrets, and signing keys—"
            "constituting an immediate high-severity breach."
        ),
        "remediation": (
            "Deny HTTP access to all dotfiles (location ~ /\\. { deny all; }), keep .env outside public web roots, "
            "and immediately rotate any exposed secrets."
        ),
    },
    {
        "id": "cfg-git-exposure",
        "title": "Exposed Git Repository Metadata (.git)",
        "category": "configs",
        "risk": "Critical",
        "tags": [".git", "Source Leak", "DevOps"],
        "fields": {
            "site": "example.com",
            "inurl": ".git",
            "intitle": "index of",
        },
        "what_it_reveals": (
            "Identifies web roots where the hidden .git directory was deployed to production and left readable."
        ),
        "why_it_matters": (
            "Readable .git directories allow reconstruction of proprietary source code and full commit histories "
            "(including previously deleted credentials)."
        ),
        "remediation": (
            "Deploy built artifacts rather than raw git checkouts, and configure web servers to return HTTP 404/403 "
            "for all /.git paths."
        ),
    },
    {
        "id": "cfg-xml-yaml-conf",
        "title": "Server & Container Configuration Files (XML / YAML / CONF)",
        "category": "configs",
        "risk": "High",
        "tags": ["Docker", "Web.config", "YAML"],
        "fields": {
            "site": "example.com",
            "filetypes": ["xml", "yaml", "yml", "conf", "ini"],
            "inurl": "config, docker-compose, web.config, settings",
            "inurl_mode": "OR",
        },
        "what_it_reveals": (
            "Finds indexed configuration manifests such as web.config, docker-compose.yml, application.yml, or "
            "custom .ini/.conf files."
        ),
        "why_it_matters": (
            "Config manifests reveal internal service ports, connection strings, third-party integrations, and "
            "authentication settings."
        ),
        "remediation": (
            "Exclude config extensions from static asset serving rules and inject secrets at runtime via a secrets "
            "manager (AWS Secrets Manager, Vault, Render Env Vars)."
        ),
    },
    {
        "id": "cfg-wp-config-bak",
        "title": "Backup Copies of CMS Config Files (wp-config.php.bak)",
        "category": "configs",
        "risk": "Critical",
        "tags": ["WordPress", "Backup", "PHP"],
        "fields": {
            "site": "example.com",
            "inurl": "wp-config",
            "filetypes": ["bak", "old", "txt", "swp"],
        },
        "what_it_reveals": (
            "Detects unexecuted backup or editor swap copies of server-side config files served as plain text."
        ),
        "why_it_matters": (
            "While .php files execute server-side, renamed copies (.bak, .txt, .swp) are served raw as plain text, "
            "exposing database passwords verbatim."
        ),
        "remediation": (
            "Audit production directories for .bak/.old/.swp artifacts and add web server deny rules for backup extensions."
        ),
    },

    # --- 5. DATABASE & BACKUPS ---
    {
        "id": "db-sql-dumps",
        "title": "Exposed SQL Database Dumps (.sql)",
        "category": "databases",
        "risk": "Critical",
        "tags": ["SQL", "Data Leak", "MySQL/Postgres"],
        "fields": {
            "site": "example.com",
            "filetypes": ["sql"],
            "intext": "INSERT INTO, CREATE TABLE, phpMyAdmin SQL Dump",
            "intext_mode": "OR",
        },
        "what_it_reveals": (
            "Surfaces raw SQL dump files indexed in web directories containing table schemas and inserted records."
        ),
        "why_it_matters": (
            "SQL dumps frequently contain hashed passwords, customer PII, and session records—causing catastrophic "
            "data exposure."
        ),
        "remediation": (
            "Remove SQL dumps from web hosts immediately, automate encrypted backups directly to isolated storage, "
            "and block .sql downloads in Nginx/Apache."
        ),
    },
    {
        "id": "db-compressed-archives",
        "title": "Exposed Site Archives & Backup Tarballs",
        "category": "databases",
        "risk": "High",
        "tags": ["ZIP", "TAR.GZ", "Site Backup"],
        "fields": {
            "site": "example.com",
            "filetypes": ["zip", "gz", "bak", "tar"],
            "inurl": "backup, dump, db, site, full",
            "inurl_mode": "OR",
        },
        "what_it_reveals": (
            "Identifies compressed backup bundles left in publicly accessible web directories after migrations or "
            "manual maintenance."
        ),
        "why_it_matters": (
            "Full site archives bundle source code, config files, and SQL dumps together in a single downloadable file."
        ),
        "remediation": (
            "Eliminate manual in-place backups inside /var/www; use automated CI/CD artifact stores and immutable "
            "cloud snapshots."
        ),
    },

    # --- 6. LOGS, ERRORS & DEBUG ---
    {
        "id": "log-application-logs",
        "title": "Publicly Accessible Application & Server Logs (.log)",
        "category": "logs_errors",
        "risk": "High",
        "tags": ["Logs", "Tokens", "Debug"],
        "fields": {
            "site": "example.com",
            "filetypes": ["log"],
            "intext": "error, exception, stack trace, password, token",
            "intext_mode": "OR",
        },
        "what_it_reveals": (
            "Locates indexed .log files generated by web frameworks, cron jobs, or deployment scripts."
        ),
        "why_it_matters": (
            "Application logs routinely capture session identifiers, API tokens, internal IP addresses, and SQL queries."
        ),
        "remediation": (
            "Write logs strictly outside the web root (e.g., /var/log/ or centralized log drains like Datadog/ELK) "
            "and sanitize sensitive fields before logging."
        ),
    },
    {
        "id": "log-verbose-stack-traces",
        "title": "Verbose Framework Stack Traces & SQL Errors",
        "category": "logs_errors",
        "risk": "Medium",
        "tags": ["Stack Trace", "PHP", "SQL Error"],
        "fields": {
            "site": "example.com",
            "intext": "SQL syntax, Fatal error, Traceback (most recent call last), Warning: mysql",
            "intext_mode": "OR",
        },
        "what_it_reveals": (
            "Uncovers live endpoints returning unfiltered database syntax errors, PHP warnings, or Python/Java tracebacks."
        ),
        "why_it_matters": (
            "Stack traces reveal absolute filesystem paths, dependency versions, and potential input-validation flaws "
            "such as injection points."
        ),
        "remediation": (
            "Set display_errors=Off / DEBUG=False in production, route exceptions to private error trackers (Sentry), "
            "and display generic HTTP error pages."
        ),
    },
    {
        "id": "log-swagger-api-docs",
        "title": "Exposed API Documentation (Swagger / OpenAPI / GraphiQL)",
        "category": "logs_errors",
        "risk": "Medium",
        "tags": ["Swagger", "API", "OpenAPI"],
        "fields": {
            "site": "example.com",
            "inurl": "swagger, api-docs, openapi.json, graphiql",
            "inurl_mode": "OR",
            "intitle": "Swagger UI, OpenAPI, GraphiQL",
            "intitle_mode": "OR",
        },
        "what_it_reveals": (
            "Discovers publicly indexed interactive API specifications documenting internal endpoints, schemas, and "
            "request parameters."
        ),
        "why_it_matters": (
            "While public APIs intentionally publish docs, internal microservice Swagger UIs expose administrative "
            "endpoints and undocumented parameters."
        ),
        "remediation": (
            "Disable interactive Swagger/GraphiQL endpoints in production builds or gate them behind internal "
            "authentication."
        ),
    },
    {
        "id": "log-phpinfo-diagnostics",
        "title": "Exposed Diagnostic & phpinfo() Pages",
        "category": "logs_errors",
        "risk": "High",
        "tags": ["phpinfo", "Diagnostics", "Misconfig"],
        "fields": {
            "site": "example.com",
            "intitle": "phpinfo()",
            "intext": "PHP Version",
        },
        "what_it_reveals": (
            "Finds leftover developer diagnostic pages (phpinfo.php, info.php, test.php) exposing environment "
            "variables, loaded modules, and OS details."
        ),
        "why_it_matters": (
            "phpinfo() pages frequently dump server environment variables (including API keys) and exact interpreter "
            "versions."
        ),
        "remediation": (
            "Delete all temporary diagnostic scripts before deployment and enforce automated pre-deploy linting."
        ),
    },

    # --- 7. CLOUD & SUBDOMAIN AUDIT ---
    {
        "id": "cloud-subdomain-enum",
        "title": "Shadow-IT & Non-WWW Subdomain Discovery",
        "category": "cloud_footprint",
        "risk": "Info",
        "tags": ["Subdomains", "Attack Surface", "Recon"],
        "fields": {
            "site": "example.com",
            "exclude_sites": "www.example.com",
        },
        "what_it_reveals": (
            "Uses negative site scoping (-site:www.example.com) to isolate staging, dev, legacy, and regional "
            "subdomains indexed by Google."
        ),
        "why_it_matters": (
            "Non-primary subdomains (dev., staging., beta., old.) often lack WAF coverage, run outdated software, "
            "or use weak test credentials."
        ),
        "remediation": (
            "Continuously audit DNS records, restrict non-production subdomains to private networks, and remove "
            "dangling CNAME records."
        ),
    },
    {
        "id": "cloud-s3-storage-audit",
        "title": "Public Cloud Storage Bucket Reference Audit",
        "category": "cloud_footprint",
        "risk": "High",
        "tags": ["AWS S3", "Azure Blob", "GCS"],
        "fields": {
            "site": "s3.amazonaws.com, storage.googleapis.com, blob.core.windows.net",
            "intext": "example.com",
        },
        "what_it_reveals": (
            "Audits whether publicly indexed cloud storage buckets reference your organization's authorized domain "
            "or brand identifier."
        ),
        "why_it_matters": (
            "Misconfigured public-read object storage buckets remain a top cause of large-scale accidental data exposure."
        ),
        "remediation": (
            "Enable account-level Block Public Access (AWS S3), enforce least-privilege IAM bucket policies, and "
            "monitor storage ACLs with CSPM tools."
        ),
    },
    {
        "id": "cloud-staging-dev-envs",
        "title": "Indexed Staging, UAT & Dev Environments",
        "category": "cloud_footprint",
        "risk": "Medium",
        "tags": ["Staging", "Dev", "UAT"],
        "fields": {
            "site": "example.com",
            "inurl": "staging, dev, uat, sandbox, test",
            "inurl_mode": "OR",
            "exclude_sites": "www.example.com",
        },
        "what_it_reveals": (
            "Highlights pre-production environments accidentally indexed by search engines."
        ),
        "why_it_matters": (
            "Staging environments frequently mirror production schemas with relaxed authentication, debug banners, "
            "or test accounts."
        ),
        "remediation": (
            "Protect all non-prod environments with HTTP Basic Auth or VPN, and send X-Robots-Tag: noindex, nofollow."
        ),
    },
]
