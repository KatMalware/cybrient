"""
Information Disclosure Payload Dataset
For authorized security testing only.
"""

# Sensitive file paths to probe
SENSITIVE_PATHS = [
    # Version control
    "/.git/HEAD",
    "/.git/config",
    "/.gitignore",
    "/.svn/entries",
    "/.hg/hgrc",
    # Environment files
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.env.development",
    "/.env.backup",
    # Config files
    "/config.php",
    "/config.yml",
    "/config.json",
    "/config.xml",
    "/wp-config.php",
    "/web.config",
    "/application.yml",
    "/application.properties",
    # Backup files
    "/backup.sql",
    "/backup.zip",
    "/backup.tar.gz",
    "/db.sql",
    "/database.sql",
    "/dump.sql",
    # Log files
    "/error.log",
    "/access.log",
    "/debug.log",
    "/app.log",
    # PHP info
    "/phpinfo.php",
    "/info.php",
    "/test.php",
    # API documentation
    "/swagger.json",
    "/swagger-ui.html",
    "/api-docs",
    "/api/swagger.json",
    "/v1/api-docs",
    "/v2/api-docs",
    "/openapi.json",
    # Admin panels
    "/admin",
    "/admin/",
    "/administrator",
    "/wp-admin",
    "/cpanel",
    "/phpmyadmin",
    # Node.js specific
    "/package.json",
    "/package-lock.json",
    "/npm-debug.log",
    "/node_modules/",
    # Other sensitive
    "/robots.txt",
    "/sitemap.xml",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",
    "/.htaccess",
    "/.htpasswd",
    "/server-status",
    "/server-info",
    # Juice Shop specific
    "/ftp",
    "/ftp/",
    "/encryptionkeys",
    "/rest/admin/application-version",
    "/rest/admin/application-configuration",
    "/api/SecurityQuestions/",
    "/assets/public/images/padding/",
    "/main.js",
    "/main.js.map",
]

# Indicators of sensitive information disclosure
INDICATORS = {
    "git": [".git", "ref:", "HEAD"],
    "env": ["DB_PASSWORD", "SECRET_KEY", "API_KEY", "AWS_SECRET", "DATABASE_URL"],
    "config": ["password", "secret", "key", "token", "credential"],
    "stack_trace": [
        "Traceback", "at line", "stack trace",
        "Exception in", "Error:", "FATAL",
        "TypeError", "ReferenceError", "SyntaxError",
        "NullPointerException", "StackOverflowError",
    ],
    "server_info": [
        "X-Powered-By", "Server:", "X-AspNet-Version",
        "X-Runtime", "X-Debug-Token",
    ],
    "source_code": [
        "<?php", "<%@", "import ", "require(",
        "console.log", "function(", "module.exports",
    ],
}

# Headers to check for information leakage
LEAK_HEADERS = [
    "X-Powered-By",
    "Server",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Runtime",
    "X-Debug-Token",
    "X-Debug-Token-Link",
    "X-Generator",
    "X-Request-Id",
]
