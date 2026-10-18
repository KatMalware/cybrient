"""Built-in content-discovery wordlist for the ffuf tool.

Kept deliberately modest (~250 high-signal paths) so a scan stays fast and
offline with no SecLists dependency. Point the tool at a larger wordlist via
the `wordlist` argument when you have one (e.g. SecLists
raft-medium-directories.txt).
"""

COMMON_PATHS = [
    # --- admin / management ---
    "admin", "administrator", "admin.php", "admin/login", "admin/index.php",
    "wp-admin", "wp-login.php", "administration", "manage", "manager",
    "management", "console", "dashboard", "panel", "cpanel", "controlpanel",
    "adminpanel", "superadmin", "root", "sysadmin",
    # --- auth ---
    "login", "logout", "signin", "signup", "register", "auth", "oauth",
    "sso", "saml", "token", "session", "password", "forgot-password",
    "reset-password", "account", "accounts", "profile", "user", "users",
    "me", "whoami",
    # --- api ---
    "api", "api/v1", "api/v2", "api/v3", "apis", "rest", "graphql", "graphiql",
    "api-docs", "swagger", "swagger-ui", "swagger.json", "openapi.json",
    "v1", "v2", "v3", "api/users", "api/user", "api/admin", "api/login",
    "api/products", "api/orders", "api/health", "api/status", "api/config",
    "api/internal", "api/private", "api/debug", "api/export",
    # --- config / secrets ---
    "config", "config.php", "config.json", "config.yml", "config.yaml",
    "configuration", "settings", "settings.py", ".env", ".env.local",
    ".env.production", "env", "credentials", "secret", "secrets", "keys",
    "api-keys", ".git", ".git/config", ".gitignore", ".svn", ".hg",
    ".htaccess", ".htpasswd", "web.config", "app.config", "appsettings.json",
    "wp-config.php", "database.yml", "docker-compose.yml", "Dockerfile",
    # --- backups / dumps ---
    "backup", "backups", "backup.zip", "backup.sql", "backup.tar.gz",
    "db.sql", "dump.sql", "database.sql", "data.sql", "db_backup",
    "old", "bak", "backup.bak", "site.zip", "www.zip", "archive.zip",
    "export", "exports", "dump",
    # --- dev / debug / test ---
    "test", "tests", "testing", "dev", "development", "debug", "debugging",
    "staging", "stage", "demo", "sandbox", "beta", "tmp", "temp", "trace",
    "phpinfo.php", "info.php", "test.php", "debug.php", "status", "health",
    "healthz", "metrics", "actuator", "actuator/health", "actuator/env",
    "server-status", "server-info", "_profiler", "__debug__",
    # --- upload / files ---
    "upload", "uploads", "files", "file", "media", "assets", "static",
    "images", "img", "downloads", "download", "documents", "docs", "data",
    "storage", "attachments", "public", "private", "shared", "tmp/uploads",
    # --- common app routes ---
    "home", "index", "index.php", "index.html", "main", "default",
    "search", "contact", "about", "help", "faq", "support", "feedback",
    "comments", "comment", "posts", "post", "blog", "news", "articles",
    "products", "product", "cart", "checkout", "order", "orders", "basket",
    "payment", "payments", "invoice", "invoices", "billing", "subscription",
    # --- infra / ops ---
    "robots.txt", "sitemap.xml", "crossdomain.xml", "humans.txt",
    "security.txt", ".well-known/security.txt", ".well-known",
    "ping", "version", "build", "info", "readme", "README.md", "changelog",
    "license", "monitor", "monitoring", "logs", "log", "error_log",
    "access_log", "errors", "error", "elmah.axd", "jmx-console",
    # --- misc sensitive ---
    "internal", "intranet", "portal", "secure", "restricted", "hidden",
    "secret-admin", "backend", "back-end", "server", "system", "setup",
    "install", "installer", "installation", "wizard", "migrate", "migration",
    "cron", "cronjob", "scheduler", "queue", "worker", "jobs",
    "webhook", "webhooks", "callback", "callbacks", "notify",
    "redirect", "proxy", "fetch", "load", "import", "sync",
]
