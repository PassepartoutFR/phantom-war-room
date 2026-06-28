"""Wordlists inspirées de Nuclei, Nikto, dirsearch, OWASP."""

# Chemins sensibles — fusion nuclei-templates/exposures + fuzzdb
SENSITIVE_PATHS = [
    # Secrets & config
    "/.env", "/.env.local", "/.env.production", "/.env.backup",
    "/.git/config", "/.git/HEAD", "/.svn/entries",
    "/.htaccess", "/.htpasswd", "/web.config",
    "/config.php", "/wp-config.php", "/configuration.php",
    "/backup.sql", "/dump.sql", "/database.sql", "/db.sql",
    "/phpinfo.php", "/info.php", "/test.php",
    # Admin & debug
    "/admin", "/administrator", "/wp-admin", "/debug",
    "/server-status", "/server-info", "/status", "/healthz",
    # API docs (validés par contenu)
    "/api/swagger", "/swagger", "/swagger.json", "/swagger-ui.html",
    "/openapi.json", "/api-docs", "/v2/api-docs", "/v3/api-docs",
    "/redoc", "/docs",
    # GraphQL
    "/graphql", "/graphiql", "/api/graphql",
    # Frameworks (Nuclei-style)
    "/actuator", "/actuator/env", "/actuator/health", "/actuator/mappings",
    "/metrics", "/prometheus", "/_profiler",
    "/console", "/trace", "/elmah.axd",
    "/jenkins", "/hudson",
    "/.aws/credentials", "/id_rsa", "/id_rsa.pub",
    "/crossdomain.xml", "/clientaccesspolicy.xml",
    "/WEB-INF/web.xml", "/META-INF/MANIFEST.MF",
    "/.DS_Store", "/thumbs.db",
    "/docker-compose.yml", "/Dockerfile",
    "/package.json", "/composer.json",
    # CMS
    "/readme.html", "/license.txt", "/xmlrpc.php",
    "/.well-known/security.txt",
]

# Params courants pour open redirect / injection (OWASP WSTG)
REDIRECT_PARAMS = ["url", "redirect", "next", "return", "returnUrl", "dest", "destination", "redir", "continue", "goto"]
INJECTABLE_PARAMS = ["id", "q", "search", "query", "page", "file", "path", "name", "user", "email", "cat", "item"]

# Payloads injection
XSS_PROBES = [
    '<phantom"xss>',
    '"><svg/onload=alert(1)>',
    "'-alert(1)-'",
]
SQLI_PROBES = ["'", "1' OR '1'='1", "1 AND 1=1", "' OR 1=1--"]
LFI_PROBES = ["../../../etc/passwd", "..\\..\\..\\windows\\win.ini", "....//....//etc/passwd"]
SSTI_PROBES = ["{{7*7}}", "${7*7}", "<%= 7*7 %>"]

# Regex secrets — style TruffleHog / GitLeaks
SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key", "critical"),
    (r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"][a-zA-Z0-9_\-]{16,}", "API Key hardcodée", "high"),
    (r"(?i)(secret|password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{8,}", "Secret/Password hardcodé", "high"),
    (r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "JWT token exposé", "high"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Clé privée PEM", "critical"),
    (r"ghp_[A-Za-z0-9]{36}", "GitHub Personal Access Token", "critical"),
    (r"xox[baprs]-[A-Za-z0-9\-]{10,}", "Slack Token", "critical"),
    (r"sk_live_[A-Za-z0-9]{24,}", "Stripe Live Key", "critical"),
]

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS absent", "A05:2021"),
    ("x-frame-options", "X-Frame-Options absent", "A05:2021"),
    ("x-content-type-options", "X-Content-Type-Options absent", "A05:2021"),
    ("content-security-policy", "CSP absent", "A03:2021"),
    ("referrer-policy", "Referrer-Policy absent", "A05:2021"),
    ("permissions-policy", "Permissions-Policy absent", "A05:2021"),
    ("cross-origin-opener-policy", "COOP absent", "A05:2021"),
    ("cross-origin-embedder-policy", "COEP absent", "A05:2021"),
]

SQL_ERRORS = [
    "sql syntax", "mysql_fetch", "sqlite3", "postgresql", "ora-",
    "unclosed quotation", "odbc sql server", "sqlstate", "syntax error",
    "warning: mysql", "valid mysql result", "pg_query", "sqlite_exception",
]

OPENAPI_MARKERS = ["swagger", "openapi", '"paths"', '"info"', "schemes"]
GRAPHQL_INTROSPECTION = '{"query":"{ __schema { types { name } } }"}'