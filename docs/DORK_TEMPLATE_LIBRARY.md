# Dork Template Library & Security Hygiene Reference

**Project 6: Web Panel for Advanced Google Dorking (TSN Security Internship Program)**

> **Authorized Use Notice:** Every template below uses the placeholder domain `example.com`. Replace `example.com` exclusively with domains you own or hold signed written authorization to assess.

---

## 1. Core Google Search Operators Reference

| Operator | Example Syntax | Category | What It Reveals | Key Defensive Remediation |
| :--- | :--- | :--- | :--- | :--- |
| `site` | `site:example.com` | Scope Control | Restricts Google results exclusively to a specific domain, subdomain, URL path, or top-level domain (e.g., site:example.com or site:*.example.com -site:www.example.com for subdomain discovery). | Maintain an authoritative asset inventory, restrict staging hosts via VPN/IP allowlists, and apply X-Robots-Tag: noindex headers on non-public subdomains. |
| `filetype` | `filetype:pdf / filetype:sql` | Asset Discovery | Matches indexed files by extension such as PDF, XLSX, DOCX, SQL, LOG, XML, ENV, or BAK. Often uncovers inadvertently published internal reports, backups, or metadata-rich documents. | Store sensitive files outside web roots, enforce authenticated download endpoints, strip EXIF/author metadata from public PDFs, and block backup extensions (.bak, .sql, .old) at the web server level. |
| `intitle` | `intitle:"index of"` | Service Fingerprinting | Searches specifically inside the HTML <title> element. Highly effective for identifying open directory listings, default web server pages, admin dashboards, and monitoring consoles. | Disable directory listing (Apache: Options -Indexes; Nginx: autoindex off;), place admin consoles behind SSO/VPN, and remove default server splash pages. |
| `inurl` | `inurl:/admin/login` | Endpoint Mapping | Filters pages whose URL path or query parameters contain specific keywords such as admin, config, backup, swagger, phpmyadmin, or debug parameters. | Avoid putting secrets or session tokens in URL query strings, disable Swagger/GraphiQL in production, and enforce network-level isolation for management paths. |
| `intext` | `intext:"DB_PASSWORD"` | Leak Detection | Searches within the visible body text of indexed pages—ideal for spotting verbose stack traces, SQL error strings, leaked configuration keys, or internal confidentiality footers. | Disable debug mode in production (DEBUG=False), return generic error pages (HTTP 500/404), and implement automated secret scanning in CI/CD pipelines. |
| `exact_phrase` | `"Confidential - Internal Use Only"` | Precision Filtering | Forces Google to match the exact sequence of words verbatim, eliminating synonym expansion and noise when auditing specific banners, classification headers, or error strings. | Implement Data Loss Prevention (DLP) policies and review public document buckets periodically using exact-phrase self-audits. |
| `date_range` | `after:2025-01-01 before:2026-12-31` | Timeline Analysis | Limits results to pages indexed or published within a specific date window—crucial for spotting recent accidental exposures after a deployment or legacy forgotten files. | Run scheduled post-release footprint checks and monitor Google Search Console indexing alerts. |
| `exclusion` | `-site:www.example.com -inurl:blog` | Refinement | Excludes specified domains, paths, file extensions, or keywords. Essential for peeling away known marketing sites (e.g., -site:www.example.com) to uncover lesser-known subdomains. | Decommission unused DNS records promptly to prevent subdomain takeovers and shadow-IT sprawl. |
| `related` | `related:example.com` | Ecosystem Mapping | Surfaces domains Google considers topically or structurally similar to a reference domain. | Monitor typosquatting and brand impersonation domains as part of external attack surface management. |
| `keywords` | `password OR credentials OR token` | Query Composition | Combines multiple indicators using uppercase OR and wildcard placeholders (*) to broaden exposure checks without running dozens of separate manual searches. | Proactively run defensive dork audits against your own domains during quarterly security reviews. |

---

## 2. Categorized Educational Dork Templates

### Exposed Documents (4 Templates)

#### Confidential & Internal PDF Documents (`High Exposure Risk`)
- **Compiled Query:** `site:example.com filetype:pdf (intext:confidential OR intext:"internal use only" OR intext:"not for distribution") -inurl:privacy -inurl:terms`
- **Tags:** PDF, DLP, Classification
- **What It Reveals:** Identifies PDF files hosted on the authorized domain that contain internal classification watermarks or restriction disclaimers, indicating documents potentially uploaded to a public directory by mistake.
- **Why It Matters for Security Hygiene:** Internal architecture diagrams, HR policies, financial projections, or vendor contracts often carry confidentiality headers. Once indexed, cached copies can persist even after deletion.
- **Defensive Remediation:** Move internal documents behind authenticated portals (SharePoint/Google Workspace/Intranet), configure X-Robots-Tag: noindex, and submit urgent URL removal requests in Google Search Console.

#### Publicly Indexed Spreadsheets & Data Exports (`High Exposure Risk`)
- **Compiled Query:** `site:example.com (filetype:xlsx OR filetype:xls OR filetype:csv) (intext:email OR intext:phone OR intext:employee OR intext:roster)`
- **Tags:** XLSX, CSV, PII Risk
- **What It Reveals:** Surfaces spreadsheets and CSV exports containing structured tabular data such as contact lists, inventories, budgets, or user exports.
- **Why It Matters for Security Hygiene:** Accidental public hosting of CSV/XLSX files is a leading cause of unintentional PII leakage and phishing target-list harvesting.
- **Defensive Remediation:** Disallow public direct-file access to upload/export directories, require signed short-lived URLs for report downloads, and block indexing of /exports/ paths.

#### Architecture Decks & Technical Word Docs (`Medium Exposure Risk`)
- **Compiled Query:** `site:example.com (filetype:docx OR filetype:pptx) (intext:architecture OR intext:roadmap OR intext:internal OR intext:diagram)`
- **Tags:** DOCX, PPTX, Metadata
- **What It Reveals:** Locates Word documents and PowerPoint decks detailing network layouts, internal tooling, or project roadmaps—often containing hidden author usernames and software versions in document metadata.
- **Why It Matters for Security Hygiene:** Metadata leaks internal naming conventions, Active Directory usernames, and software versions that aid social engineering and reconnaissance.
- **Defensive Remediation:** Scrub document properties before publishing external collateral and convert public materials to sanitized PDFs.

#### Billing, Invoice & Procurement Artifacts (`High Exposure Risk`)
- **Compiled Query:** `site:example.com (filetype:pdf OR filetype:xlsx) (inurl:invoice OR inurl:billing OR inurl:receipt OR inurl:statement)`
- **Tags:** PDF, Finance, Invoice
- **What It Reveals:** Finds publicly reachable invoice or billing documents stored in predictable URL structures without session validation.
- **Why It Matters for Security Hygiene:** Predictable invoice paths frequently suffer from IDOR (Insecure Direct Object Reference) and expose customer names, addresses, and vendor banking info.
- **Defensive Remediation:** Serve customer invoices strictly through authenticated API endpoints with authorization checks and non-guessable UUIDs.

### Login & Admin Panels (4 Templates)

#### Exposed Administrative & CMS Login Panels (`High Exposure Risk`)
- **Compiled Query:** `site:example.com (intitle:login OR intitle:"sign in" OR intitle:admin) (inurl:admin OR inurl:wp-admin OR inurl:administrator OR inurl:cpanel OR inurl:dashboard)`
- **Tags:** Admin, Auth, Attack Surface
- **What It Reveals:** Enumerates publicly indexed administrative portals, CMS dashboards, and control panels across an organization's web footprint.
- **Why It Matters for Security Hygiene:** Internet-exposed admin interfaces become immediate targets for credential stuffing, brute force, and unpatched CMS exploits.
- **Defensive Remediation:** Restrict administrative interfaces to corporate VPN or Zero-Trust proxies (e.g., Cloudflare Access), enforce MFA, and implement strict rate limiting.

#### Web Database Management Consoles (phpMyAdmin / Adminer) (`Critical Exposure Risk`)
- **Compiled Query:** `site:example.com (intitle:phpMyAdmin OR intitle:Adminer OR intitle:pgAdmin) (inurl:phpmyadmin OR inurl:adminer OR inurl:dbadmin)`
- **Tags:** phpMyAdmin, Adminer, Database
- **What It Reveals:** Detects publicly reachable web-based SQL administration tools such as phpMyAdmin, Adminer, or pgAdmin.
- **Why It Matters for Security Hygiene:** Direct web exposure of database consoles dramatically increases risk of total data compromise if weak credentials or known CVEs exist.
- **Defensive Remediation:** Never expose database admin UIs to the public internet. Bind them to localhost and access exclusively via SSH tunneling or private VPC bastion hosts.

#### Exposed DevOps, CI/CD & Monitoring Dashboards (`Critical Exposure Risk`)
- **Compiled Query:** `site:example.com (intitle:"Dashboard [Jenkins]" OR intitle:Grafana OR intitle:Kibana OR intitle:GitLab)`
- **Tags:** Jenkins, Grafana, Kibana, CI/CD
- **What It Reveals:** Locates publicly indexed engineering infrastructure including Jenkins build servers, Grafana metrics, Kibana logs, and self-hosted Git portals.
- **Why It Matters for Security Hygiene:** CI/CD and telemetry panels can leak build secrets, deployment pipelines, internal hostnames, or even permit remote code execution if misconfigured.
- **Defensive Remediation:** Move all internal DevOps tooling onto private networks, disable anonymous Grafana/Jenkins read access, and mandate hardware-backed SSO.

#### Corporate Webmail, SSO & Remote Access Portals (`Medium Exposure Risk`)
- **Compiled Query:** `site:example.com (intitle:Outlook OR intitle:Webmail OR intitle:Login OR intitle:Portal) (inurl:owa OR inurl:webmail OR inurl:vpn OR inurl:remote OR inurl:sso)`
- **Tags:** VPN, OWA, Webmail, Perimeter
- **What It Reveals:** Maps employee-facing remote access gateways, Exchange/OWA portals, and VPN endpoints.
- **Why It Matters for Security Hygiene:** Remote access appliances are frequent targets for password spraying and perimeter zero-day vulnerabilities.
- **Defensive Remediation:** Enforce phishing-resistant MFA (FIDO2/WebAuthn), enable account lockout protections, and apply vendor security patches immediately.

### Open Directories (3 Templates)

#### Open Directory Listings (Index of /) (`High Exposure Risk`)
- **Compiled Query:** `site:example.com intitle:"index of" intext:"Parent Directory"`
- **Tags:** Autoindex, Apache, Nginx
- **What It Reveals:** Discovers web server directories where automatic directory indexing is enabled, exposing raw file trees, scripts, and unlinked assets.
- **Why It Matters for Security Hygiene:** Directory browsing reveals hidden files, old archives, and internal folder structures that were never intended to be browsable.
- **Defensive Remediation:** Disable directory listing globally (Apache: Options -Indexes; Nginx: autoindex off; IIS: disable Directory Browsing).

#### Open Backup & Archive Directories (`Critical Exposure Risk`)
- **Compiled Query:** `site:example.com intitle:"index of" (inurl:backup OR inurl:backups OR inurl:old OR inurl:archive OR inurl:temp)`
- **Tags:** Backups, Archives, Index Of
- **What It Reveals:** Targets browsable folders specifically named backup, old, or archive that often contain zipped source code or pre-migration snapshots.
- **Why It Matters for Security Hygiene:** Old site snapshots routinely include hardcoded credentials, legacy vulnerable code, and database exports.
- **Defensive Remediation:** Never store backups inside web-accessible document roots; use encrypted off-server object storage with lifecycle retention policies.

#### Exposed User Uploads & Attachments Folders (`Medium Exposure Risk`)
- **Compiled Query:** `site:example.com intitle:"index of" (inurl:uploads OR inurl:wp-content/uploads OR inurl:attachments OR inurl:files)`
- **Tags:** Uploads, WordPress, Storage
- **What It Reveals:** Exposes browsable upload directories where users or staff submit resumes, ID scans, or support attachments.
- **Why It Matters for Security Hygiene:** Sensitive user-submitted attachments placed in an auto-indexed directory become publicly downloadable by anyone.
- **Defensive Remediation:** Disable autoindex, disable script execution in upload folders, and store sensitive uploads in private buckets accessed via signed URLs.

### Config & Env Files (4 Templates)

#### Exposed Environment Variable Files (.env) (`Critical Exposure Risk`)
- **Compiled Query:** `site:example.com inurl:.env (intext:DB_PASSWORD OR intext:APP_KEY OR intext:AWS_SECRET_ACCESS_KEY OR intext:MAIL_PASSWORD)`
- **Tags:** .env, Secrets, Credentials
- **What It Reveals:** Checks whether framework environment files (.env used by Laravel, Node, Django, Flask) are publicly readable and indexed.
- **Why It Matters for Security Hygiene:** An exposed .env file typically contains database credentials, API keys, SMTP secrets, and signing keys—constituting an immediate high-severity breach.
- **Defensive Remediation:** Deny HTTP access to all dotfiles (location ~ /\. { deny all; }), keep .env outside public web roots, and immediately rotate any exposed secrets.

#### Exposed Git Repository Metadata (.git) (`Critical Exposure Risk`)
- **Compiled Query:** `site:example.com intitle:"index of" inurl:.git`
- **Tags:** .git, Source Leak, DevOps
- **What It Reveals:** Identifies web roots where the hidden .git directory was deployed to production and left readable.
- **Why It Matters for Security Hygiene:** Readable .git directories allow reconstruction of proprietary source code and full commit histories (including previously deleted credentials).
- **Defensive Remediation:** Deploy built artifacts rather than raw git checkouts, and configure web servers to return HTTP 404/403 for all /.git paths.

#### Server & Container Configuration Files (XML / YAML / CONF) (`High Exposure Risk`)
- **Compiled Query:** `site:example.com (filetype:xml OR filetype:yaml OR filetype:yml OR filetype:conf OR filetype:ini) (inurl:config OR inurl:docker-compose OR inurl:web.config OR inurl:settings)`
- **Tags:** Docker, Web.config, YAML
- **What It Reveals:** Finds indexed configuration manifests such as web.config, docker-compose.yml, application.yml, or custom .ini/.conf files.
- **Why It Matters for Security Hygiene:** Config manifests reveal internal service ports, connection strings, third-party integrations, and authentication settings.
- **Defensive Remediation:** Exclude config extensions from static asset serving rules and inject secrets at runtime via a secrets manager (AWS Secrets Manager, Vault, Render Env Vars).

#### Backup Copies of CMS Config Files (wp-config.php.bak) (`Critical Exposure Risk`)
- **Compiled Query:** `site:example.com (filetype:bak OR filetype:old OR filetype:txt OR filetype:swp) inurl:wp-config`
- **Tags:** WordPress, Backup, PHP
- **What It Reveals:** Detects unexecuted backup or editor swap copies of server-side config files served as plain text.
- **Why It Matters for Security Hygiene:** While .php files execute server-side, renamed copies (.bak, .txt, .swp) are served raw as plain text, exposing database passwords verbatim.
- **Defensive Remediation:** Audit production directories for .bak/.old/.swp artifacts and add web server deny rules for backup extensions.

### Database & Backups (2 Templates)

#### Exposed SQL Database Dumps (.sql) (`Critical Exposure Risk`)
- **Compiled Query:** `site:example.com filetype:sql (intext:"INSERT INTO" OR intext:"CREATE TABLE" OR intext:"phpMyAdmin SQL Dump")`
- **Tags:** SQL, Data Leak, MySQL/Postgres
- **What It Reveals:** Surfaces raw SQL dump files indexed in web directories containing table schemas and inserted records.
- **Why It Matters for Security Hygiene:** SQL dumps frequently contain hashed passwords, customer PII, and session records—causing catastrophic data exposure.
- **Defensive Remediation:** Remove SQL dumps from web hosts immediately, automate encrypted backups directly to isolated storage, and block .sql downloads in Nginx/Apache.

#### Exposed Site Archives & Backup Tarballs (`High Exposure Risk`)
- **Compiled Query:** `site:example.com (filetype:zip OR filetype:gz OR filetype:bak OR filetype:tar) (inurl:backup OR inurl:dump OR inurl:db OR inurl:site OR inurl:full)`
- **Tags:** ZIP, TAR.GZ, Site Backup
- **What It Reveals:** Identifies compressed backup bundles left in publicly accessible web directories after migrations or manual maintenance.
- **Why It Matters for Security Hygiene:** Full site archives bundle source code, config files, and SQL dumps together in a single downloadable file.
- **Defensive Remediation:** Eliminate manual in-place backups inside /var/www; use automated CI/CD artifact stores and immutable cloud snapshots.

### Logs, Errors & Debug (4 Templates)

#### Publicly Accessible Application & Server Logs (.log) (`High Exposure Risk`)
- **Compiled Query:** `site:example.com filetype:log (intext:error OR intext:exception OR intext:"stack trace" OR intext:password OR intext:token)`
- **Tags:** Logs, Tokens, Debug
- **What It Reveals:** Locates indexed .log files generated by web frameworks, cron jobs, or deployment scripts.
- **Why It Matters for Security Hygiene:** Application logs routinely capture session identifiers, API tokens, internal IP addresses, and SQL queries.
- **Defensive Remediation:** Write logs strictly outside the web root (e.g., /var/log/ or centralized log drains like Datadog/ELK) and sanitize sensitive fields before logging.

#### Verbose Framework Stack Traces & SQL Errors (`Medium Exposure Risk`)
- **Compiled Query:** `site:example.com (intext:"SQL syntax" OR intext:"Fatal error" OR intext:"Traceback (most recent call last)" OR intext:"Warning: mysql")`
- **Tags:** Stack Trace, PHP, SQL Error
- **What It Reveals:** Uncovers live endpoints returning unfiltered database syntax errors, PHP warnings, or Python/Java tracebacks.
- **Why It Matters for Security Hygiene:** Stack traces reveal absolute filesystem paths, dependency versions, and potential input-validation flaws such as injection points.
- **Defensive Remediation:** Set display_errors=Off / DEBUG=False in production, route exceptions to private error trackers (Sentry), and display generic HTTP error pages.

#### Exposed API Documentation (Swagger / OpenAPI / GraphiQL) (`Medium Exposure Risk`)
- **Compiled Query:** `site:example.com (intitle:"Swagger UI" OR intitle:OpenAPI OR intitle:GraphiQL) (inurl:swagger OR inurl:api-docs OR inurl:openapi.json OR inurl:graphiql)`
- **Tags:** Swagger, API, OpenAPI
- **What It Reveals:** Discovers publicly indexed interactive API specifications documenting internal endpoints, schemas, and request parameters.
- **Why It Matters for Security Hygiene:** While public APIs intentionally publish docs, internal microservice Swagger UIs expose administrative endpoints and undocumented parameters.
- **Defensive Remediation:** Disable interactive Swagger/GraphiQL endpoints in production builds or gate them behind internal authentication.

#### Exposed Diagnostic & phpinfo() Pages (`High Exposure Risk`)
- **Compiled Query:** `site:example.com intitle:"phpinfo()" intext:"PHP Version"`
- **Tags:** phpinfo, Diagnostics, Misconfig
- **What It Reveals:** Finds leftover developer diagnostic pages (phpinfo.php, info.php, test.php) exposing environment variables, loaded modules, and OS details.
- **Why It Matters for Security Hygiene:** phpinfo() pages frequently dump server environment variables (including API keys) and exact interpreter versions.
- **Defensive Remediation:** Delete all temporary diagnostic scripts before deployment and enforce automated pre-deploy linting.

### Cloud & Subdomain Audit (3 Templates)

#### Shadow-IT & Non-WWW Subdomain Discovery (`Info Exposure Risk`)
- **Compiled Query:** `site:example.com -site:www.example.com`
- **Tags:** Subdomains, Attack Surface, Recon
- **What It Reveals:** Uses negative site scoping (-site:www.example.com) to isolate staging, dev, legacy, and regional subdomains indexed by Google.
- **Why It Matters for Security Hygiene:** Non-primary subdomains (dev., staging., beta., old.) often lack WAF coverage, run outdated software, or use weak test credentials.
- **Defensive Remediation:** Continuously audit DNS records, restrict non-production subdomains to private networks, and remove dangling CNAME records.

#### Public Cloud Storage Bucket Reference Audit (`High Exposure Risk`)
- **Compiled Query:** `(site:s3.amazonaws.com OR site:storage.googleapis.com OR site:blob.core.windows.net) intext:example.com`
- **Tags:** AWS S3, Azure Blob, GCS
- **What It Reveals:** Audits whether publicly indexed cloud storage buckets reference your organization's authorized domain or brand identifier.
- **Why It Matters for Security Hygiene:** Misconfigured public-read object storage buckets remain a top cause of large-scale accidental data exposure.
- **Defensive Remediation:** Enable account-level Block Public Access (AWS S3), enforce least-privilege IAM bucket policies, and monitor storage ACLs with CSPM tools.

#### Indexed Staging, UAT & Dev Environments (`Medium Exposure Risk`)
- **Compiled Query:** `site:example.com (inurl:staging OR inurl:dev OR inurl:uat OR inurl:sandbox OR inurl:test) -site:www.example.com`
- **Tags:** Staging, Dev, UAT
- **What It Reveals:** Highlights pre-production environments accidentally indexed by search engines.
- **Why It Matters for Security Hygiene:** Staging environments frequently mirror production schemas with relaxed authentication, debug banners, or test accounts.
- **Defensive Remediation:** Protect all non-prod environments with HTTP Basic Auth or VPN, and send X-Robots-Tag: noindex, nofollow.
