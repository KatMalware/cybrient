"""Technology fingerprint signatures.

Pure data consumed by tools/fingerprint.py. Each signature maps an observable
(response header, Set-Cookie name, or body/HTML substring) to a technology and
a category. A regex with one capturing group yields a version when present.

Signature tuples:
    HEADER_SIGNATURES:  (tech, category, header_name_lower, version_regex|None)
    COOKIE_SIGNATURES:  (tech, category, cookie_name_regex)
    BODY_SIGNATURES:    (tech, category, body_regex)
"""

# ---- Response headers ----
HEADER_SIGNATURES = [
    ("PHP", "language", "x-powered-by", r"php/([\d.]+)"),
    ("ASP.NET", "framework", "x-powered-by", r"asp\.net"),
    ("ASP.NET", "framework", "x-aspnet-version", r"([\d.]+)"),
    ("ASP.NET MVC", "framework", "x-aspnetmvc-version", r"([\d.]+)"),
    ("Express", "framework", "x-powered-by", r"express"),
    ("Next.js", "framework", "x-powered-by", r"next\.js"),
    ("Rails", "framework", "x-runtime", None),
    ("Drupal", "cms", "x-drupal-cache", None),
    ("Drupal", "cms", "x-generator", r"drupal\s*([\d.]+)?"),
    ("WordPress", "cms", "x-powered-by", r"w3\s*total\s*cache"),
    ("Varnish", "cache", "via", r"varnish"),
    ("LiteSpeed", "server", "x-turbo-charged-by", r"litespeed"),
    ("Cloudflare", "cdn", "server", r"cloudflare"),
    ("Cloudflare", "cdn", "cf-ray", None),
    ("nginx", "server", "server", r"nginx/?([\d.]+)?"),
    ("Apache", "server", "server", r"apache/?([\d.]+)?"),
    ("IIS", "server", "server", r"microsoft-iis/?([\d.]+)?"),
    ("Gunicorn", "server", "server", r"gunicorn/?([\d.]+)?"),
    ("Werkzeug", "server", "server", r"werkzeug/?([\d.]+)?"),
    ("Kestrel", "server", "server", r"kestrel"),
    ("OpenResty", "server", "server", r"openresty/?([\d.]+)?"),
    ("Tomcat", "server", "server", r"(?:apache-)?coyote|tomcat"),
    ("Akamai", "cdn", "server", r"akamai"),
    ("Fastly", "cdn", "x-served-by", r"cache-"),
    ("AMP", "security", "x-amz-cf-id", None),
]

# ---- Set-Cookie names ----
COOKIE_SIGNATURES = [
    ("PHP", "language", r"^phpsessid$"),
    ("Java/JSP", "language", r"^jsessionid$"),
    ("ASP.NET", "framework", r"^asp\.net_sessionid$"),
    ("ASP.NET", "framework", r"^\.aspxauth$"),
    ("Laravel", "framework", r"^laravel_session$"),
    ("Laravel", "framework", r"^xsrf-token$"),
    ("Django", "framework", r"^(?:sessionid|csrftoken)$"),
    ("Rails", "framework", r"_session_id$"),
    ("Express/Node", "framework", r"^connect\.sid$"),
    ("CodeIgniter", "framework", r"^ci_session$"),
    ("Flask", "framework", r"^session$"),
    ("Symfony", "framework", r"^sf_redirect$|^symfony$"),
    ("WordPress", "cms", r"^wordpress_|^wp-settings"),
]

# ---- Body / HTML substrings (searched case-insensitively) ----
BODY_SIGNATURES = [
    ("WordPress", "cms", r"/wp-(?:content|includes)/"),
    ("WordPress", "cms", r'name=["\']generator["\'] content=["\']wordpress\s*([\d.]+)?'),
    ("Drupal", "cms", r"drupal\.settings|/sites/(?:all|default)/"),
    ("Joomla", "cms", r"/media/jui/|joomla!"),
    ("Magento", "cms", r"mage/cookies|magento"),
    ("Shopify", "cms", r"cdn\.shopify\.com|shopify"),
    ("Next.js", "framework", r"__next_data__|/_next/static/"),
    ("Nuxt.js", "framework", r"__nuxt__|/_nuxt/"),
    ("React", "frontend", r"data-reactroot|react(?:-dom)?(?:\.production)?\.min\.js"),
    ("Angular", "frontend", r"ng-version=|ng-app"),
    ("Vue.js", "frontend", r"data-v-[0-9a-f]{8}|vue(?:\.runtime)?(?:\.min)?\.js"),
    ("jQuery", "frontend", r"jquery[.-]([\d.]+)?(?:\.min)?\.js"),
    ("Bootstrap", "frontend", r"bootstrap[.-]([\d.]+)?(?:\.min)?\.(?:js|css)"),
    ("Rails", "framework", r'csrf-param["\'] content=["\']authenticity_token'),
    ("Laravel", "framework", r"laravel|csrf-token"),
    ("Django", "framework", r"csrfmiddlewaretoken"),
]
