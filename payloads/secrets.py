"""High-confidence secret / credential regex patterns for leakage detection."""

# name -> regex. Kept high-signal to limit false positives.
PATTERNS = {
    "aws_access_key_id": r"AKIA[0-9A-Z]{16}",
    "aws_secret_access_key": r"(?i)aws(.{0,20})?(secret|private).{0,20}[=:][^\s\"']{30,45}",
    "google_api_key": r"AIza[0-9A-Za-z\-_]{35}",
    "google_oauth": r"ya29\.[0-9A-Za-z\-_]+",
    "slack_token": r"xox[baprs]-[0-9A-Za-z-]{10,48}",
    "slack_webhook": r"https://hooks\.slack\.com/services/T[0-9A-Za-z_]+/B[0-9A-Za-z_]+/[0-9A-Za-z_]+",
    "github_token": r"gh[pousr]_[0-9A-Za-z]{36}",
    "stripe_live_secret": r"sk_live_[0-9A-Za-z]{24,}",
    "stripe_pub": r"pk_live_[0-9A-Za-z]{24,}",
    "rsa_private_key": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    "jwt": r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "generic_api_key": r"(?i)(api[_-]?key|apikey|secret|token)[\"']?\s*[:=]\s*[\"'][0-9a-zA-Z\-_]{20,}[\"']",
    "twilio_sid": r"AC[0-9a-fA-F]{32}",
    "mailgun_key": r"key-[0-9a-zA-Z]{32}",
    "firebase_url": r"https://[a-z0-9\-]+\.firebaseio\.com",
}
