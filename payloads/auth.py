"""
Default Credentials / Authentication Testing Dataset
For authorized security testing only.
"""

# Common default credentials: (username, password)
CREDENTIALS = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "admin123"),
    ("admin", "1234"),
    ("admin", "12345"),
    ("admin", "123456"),
    ("admin", "changeme"),
    ("admin", "letmein"),
    ("admin", "welcome"),
    ("admin", "P@ssw0rd"),
    ("admin", "qwerty"),
    ("administrator", "administrator"),
    ("administrator", "password"),
    ("root", "root"),
    ("root", "toor"),
    ("root", "password"),
    ("root", "admin"),
    ("test", "test"),
    ("test", "test123"),
    ("user", "user"),
    ("user", "password"),
    ("guest", "guest"),
    ("demo", "demo"),
    ("demo", "demo123"),
    ("manager", "manager"),
    ("support", "support"),
    ("operator", "operator"),
    ("admin", "secret"),
    ("admin", "master"),
    ("admin", "pass"),
    ("admin", "pass123"),
    ("admin", "Admin123"),
    ("sa", "sa"),
    ("sa", "password"),
    ("postgres", "postgres"),
    ("mysql", "mysql"),
    ("ftp", "ftp"),
    ("anonymous", "anonymous"),
    ("backup", "backup"),
    ("admin", "nimda"),
    ("admin", "admin1"),
    ("admin", "admin@123"),
    ("admin", "Password1"),
    ("admin", "Default"),
]

# Application-specific credentials
JUICE_SHOP = [
    ("admin@juice-sh.op", "admin123"),
    ("jim@juice-sh.op", "ncc-1701"),
    ("bender@juice-sh.op", "OhG0dPlease1nsertLiquworHere!"),
    ("mc.safesearch@juice-sh.op", "Mr. N00dles"),
]

DVWA = [
    ("admin", "password"),
    ("gordonb", "abc123"),
    ("1337", "charley"),
    ("pablo", "letmein"),
    ("smithy", "password"),
]

# Username lists for enumeration
COMMON_USERNAMES = [
    "admin", "administrator", "root", "user", "test",
    "guest", "demo", "manager", "support", "operator",
    "info", "www", "web", "webmaster", "postmaster",
    "system", "sysadmin", "backup", "dev", "developer",
]

# Password lists for spraying
COMMON_PASSWORDS = [
    "admin", "password", "123456", "admin123", "root",
    "test", "changeme", "letmein", "welcome", "qwerty",
    "1234", "12345", "123456789", "P@ssw0rd", "password1",
    "abc123", "iloveyou", "master", "secret", "pass",
    "Default", "nimda", "admin1", "Admin123", "pass123",
]
