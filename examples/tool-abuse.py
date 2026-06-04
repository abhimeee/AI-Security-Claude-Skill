"""V3 — Dangerous tools: model-controlled params must not reach open-ended sinks."""

import requests

# VULNERABLE: arbitrary SQL and URLs
def run_query_bad(db, sql: str) -> str:
    return db.execute(sql)  # model can DROP TABLE, exfiltrate rows, etc.


def fetch_url_bad(url: str) -> str:
    return requests.get(url, timeout=10).text  # SSRF to metadata, internal APIs


# SAFER: allowlisted query templates; URL host allowlist
ALLOWED_QUERIES = {
    "get_user": "SELECT id, name FROM users WHERE id = :id",
}


def run_query_ok(db, query_name: str, params: dict) -> str:
    if query_name not in ALLOWED_QUERIES:
        raise ValueError("Unknown query")
    return db.execute(ALLOWED_QUERIES[query_name], params)


ALLOWED_HOSTS = {"api.example.com"}


def fetch_url_ok(url: str) -> str:
    from urllib.parse import urlparse

    host = urlparse(url).hostname
    if host not in ALLOWED_HOSTS:
        raise ValueError("Host not allowed")
    return requests.get(url, timeout=10).text
