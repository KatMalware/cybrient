"""CORS probe origins used to test reflection and trust misconfig."""

# Origins to send; each tuple is (origin_sent, description).
TEST_ORIGINS = [
    ("https://evil-cybrient-test.com", "arbitrary external origin reflection"),
    ("null", "null origin trust"),
    ("https://evil-cybrient-test.com.target", "suffix-match bypass"),
    ("http://localhost.evil-cybrient-test.com", "prefix/substring trust"),
]
