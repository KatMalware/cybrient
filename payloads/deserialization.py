"""Insecure deserialization detection signals.

Pure black-box detection is inferential: we look for serialized-object blobs in
places the client controls (cookies, query/body params, hidden fields) and for
deserialization-stack errors when a blob is corrupted. Finding a client-supplied
serialized object is itself a strong "insecure deserialization surface" signal.
"""

# name -> list of substrings that mark a serialized blob of that platform.
# Both raw and base64-encoded markers are included.
SERIALIZED_SIGNATURES = {
    "java": [
        "rO0AB",          # base64 of AC ED 00 05 (Java ObjectStream magic)
        "\xac\xed\x00\x05",
        "aced0005",       # hex
    ],
    "php": [
        'O:',             # O:8:"stdClass": — object
        "a:",             # a:2:{ — array (weaker; needs the {})
        "s:",             # s:5:" — string (weaker)
    ],
    "python_pickle": [
        "gASV",           # base64 of 80 04 95 (pickle proto 4)
        "gAN9",           # base64 of 80 03 (pickle proto 3)
        "\x80\x04",
        "\x80\x03",
        "ccopy_reg",
        "c__builtin__",
    ],
    "dotnet": [
        "AAEAAAD/////",   # BinaryFormatter header (base64)
    ],
    "ruby": [
        "\x04\x08",       # Marshal magic
        "BAg",            # base64 of 04 08
    ],
    "nodejs": [
        "_$$ND_FUNC$$_",  # node-serialize RCE marker
        "_$$ND_FUNC$$",
    ],
}

# PHP serialized objects are only convincing with the structural braces/quotes.
PHP_STRUCTURAL = ['O:', ':"', '";', '{', '}']

# Errors that strongly imply a deserializer blew up on our corrupted input.
ERROR_SIGNATURES = [
    "java.io.streamcorruptedexception",
    "java.io.invalidclassexception",
    "java.io.optionaldataexception",
    "classnotfoundexception",
    "readobject",
    "unserialize()",
    "unserialize(",
    "picklingerror",
    "unpicklingerror",
    "_pickle.unpicklingerror",
    "marshal data too short",
    "typeerror: incorrect padding",
    "binaryformatter",
    "cannot deserialize",
    "deserializ",
]
