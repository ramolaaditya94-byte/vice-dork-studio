# Responsible OSINT & Ethical Google Dorking Guide

**Project 6: Web Panel for Advanced Google Dorking — Deliverable 3**  
**Prepared for:** TSN Security Internship Program

---

## 1. What Is Search-Based Reconnaissance (Google Dorking)?

Search engines continuously crawl and index publicly reachable web assets—HTML pages, PDFs, spreadsheets, directory trees, API specs, and misconfigured server files. **Google Dorking** (also known as *Google Hacking* or *Search-Based OSINT*) is the disciplined use of advanced search operators (`site:`, `filetype:`, `intitle:`, `inurl:`, `intext:`, `after:`, `before:`, `-`) to filter a search engine's public index with precision.

From a defensive engineering perspective, Google Dorking is one of the fastest, zero-impact ways to answer a critical security question:

> *"What internal assets, documents, portals, or configuration mistakes of our own organization are currently visible to the public internet?"*

---

## 2. Scope, Legal Boundaries & Ethical Rules

Passive search engine queries operate on publicly indexed information, yet **intent, authorization, and post-discovery actions** define the boundary between responsible security assessment and unauthorized intrusion:

1. **Mandatory Written Authorization (`site:` Scoping):**  
   Always scope investigative queries to domains you own or hold a **signed Scope & Authorization Note** to assess. Never run exposure-hunting queries targeting uninvolved third-party organizations.
2. **Observe Only — Never Exploit:**  
   Discovering an exposed login page, open directory, or `.env` snippet via search does **not** grant permission to interact with it. Never attempt default credentials, download private customer data, enumerate hidden endpoints, or alter files.
3. **Minimize Data Collection & Handling:**  
   If an authorized assessment reveals sensitive documents or PII, record only the URL, timestamp, operator used, and high-level classification—never retain bulk copies of personal data on student laptops.
4. **Respect Search Engine Terms of Service:**  
   Execute targeted manual queries or use the official **Google Custom Search JSON API**. Avoid automated high-volume scraping that violates search provider rate limits.
5. **Coordinated & Responsible Reporting:**  
   Report confirmed exposures promptly to the authorized asset owner or mentor along with actionable remediation steps (such as server hardening rules and Google Search Console URL removal instructions).

---

## 3. Common Misconfiguration Patterns & Defensive Hygiene

| Exposure Pattern | Root Cause | Primary Defensive Controls |
| :--- | :--- | :--- |
| **Open Directories (`intitle:"index of"`)** | Web server auto-indexing enabled on folders lacking an index file | Apache `Options -Indexes`; Nginx `autoindex off;` |
| **Exposed `.env` / `.git` Files** | Document root pointed at project root instead of `/public`; dotfiles not denied | Deny rules for `/\.` paths; inject secrets via platform env vars (e.g., Render) |
| **Indexed Internal PDFs / XLSX** | Sensitive documents uploaded to public CMS/upload paths | Move behind authenticated SSO/RBAC portals; strip metadata; send `X-Robots-Tag: noindex` |
| **Exposed Admin / DB Consoles** | phpMyAdmin, Jenkins, Grafana, or CMS logins exposed to `0.0.0.0` | Restrict to corporate VPN / Zero-Trust Access; enforce FIDO2/WebAuthn MFA |
| **Verbose Logs & Stack Traces** | `DEBUG=True` or log files written inside web roots | Set `DEBUG=False`; ship logs to private centralized log storage |
| **Shadow-IT Subdomains** | Forgotten `dev.`, `staging.`, or `uat.` DNS records indexed publicly | Maintain live asset inventory; retire dangling DNS; require auth on non-prod hosts |

---

## 4. Incident Remediation Workflow (When Exposure Is Found)

1. **Contain Immediately:** Remove the exposed file from the public web root or restrict network access (VPN/auth/deny rule).
2. **Rotate Secrets:** If `.env`, config files, logs, or SQL dumps were publicly indexed, treat every credential/key inside as compromised and rotate immediately.
3. **Purge Search Caches:** Submit expedited URL removal requests through **Google Search Console** so cached snippets disappear promptly.
4. **Fix the Pipeline:** Add CI/CD checks (secret scanning, web-server config tests) and schedule recurring authorized self-audits to prevent regressions.

---

## 5. Sample Signed Scope & Authorization Note (Internship Template)

Per the TSN Security Internship Program closing guidance, mentors and interns should complete a scope authorization note prior to any live assessment:

```text
======================================================================
TSN SECURITY — EDUCATIONAL OSINT SCOPE & AUTHORIZATION NOTE
======================================================================
Intern Name:            ______________________________________________
Mentor / Authorizer:    ______________________________________________
Authorized Domain(s):   ______________________________________________
Assessment Window:      Start: YYYY-MM-DD    End: YYYY-MM-DD
Permitted Activities:   Passive search-engine OSINT queries (Google
                        Dorking / Custom Search API) scoped strictly
                        to the authorized domain(s) listed above.
Prohibited Activities:  Active scanning, credential testing, payload
                        injection, bulk PII downloads, or out-of-scope
                        third-party targeting.

Intern Signature:       ______________________   Date: _______________
Mentor Signature:       ______________________   Date: _______________
======================================================================
```
