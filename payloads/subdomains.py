"""Subdomain enumeration data.

A compact wordlist of common subdomain labels for active DNS brute-forcing, and
a small multi-part public-suffix list so the registrable base domain can be
derived without pulling in a full public-suffix dependency.
"""

# Common subdomain labels (kept compact so active DNS scans stay quick).
COMMON_SUBDOMAINS = [
    "www", "mail", "webmail", "smtp", "pop", "imap", "ns1", "ns2", "mx",
    "ftp", "sftp", "vpn", "remote", "gateway", "proxy",
    "api", "api-dev", "api-staging", "apis", "graphql", "rest",
    "dev", "development", "staging", "stage", "test", "testing", "qa", "uat",
    "preprod", "prod", "production", "sandbox", "demo", "beta", "alpha",
    "admin", "administrator", "panel", "cpanel", "portal", "dashboard",
    "secure", "login", "auth", "sso", "oauth", "accounts", "id",
    "app", "apps", "web", "mobile", "m",
    "shop", "store", "checkout", "pay", "payment", "billing",
    "blog", "news", "forum", "community", "support", "help", "docs", "wiki",
    "status", "health", "monitor",
    "cdn", "static", "assets", "img", "images", "media", "files", "download",
    "uploads", "storage", "s3", "backup", "old", "new", "legacy",
    "git", "gitlab", "github", "jenkins", "ci", "cd", "jira", "confluence",
    "db", "database", "mysql", "postgres", "redis", "mongo",
    "grafana", "prometheus", "kibana", "elastic", "logs", "metrics",
    "internal", "intranet", "corp", "vpn2", "mail2", "ns3",
]

# Multi-part suffixes (longest-match wins). Extend as needed.
MULTI_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "org.nz", "net.nz", "govt.nz",
    "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in",
    "com.br", "net.br", "org.br", "gov.br",
    "co.za", "org.za", "net.za", "gov.za",
    "com.sg", "edu.sg", "gov.sg",
    "com.mx", "org.mx", "gob.mx",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.hk", "org.hk", "gov.hk",
    "co.kr", "or.kr", "go.kr",
    "com.tr", "org.tr", "gov.tr",
}
