"""Fingerprinting de technologies — serveur, framework, CMS, bibliothèques.

Combine en-têtes HTTP, cookies, meta generator et signatures JS pour
identifier les technologies *et leur version*. La version permet ensuite
le mapping vers des CVE concrètes (cve_db).
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional

# (regex sur la valeur du header Server / X-Powered-By → (product, name))
_SERVER_RE = re.compile(r"([A-Za-z][\w\-]*)/(\d+[\d.]*)")

# Cookies → framework (sans version)
_COOKIE_TECH = [
    ("phpsessid", "php", "PHP"),
    ("jsessionid", "java", "Java/JSP"),
    ("asp.net_sessionid", "asp.net", "ASP.NET"),
    ("aspsessionid", "asp", "Classic ASP"),
    ("laravel_session", "laravel", "Laravel"),
    ("ci_session", "codeigniter", "CodeIgniter"),
    ("symfony", "symfony", "Symfony"),
    ("django", "django", "Django"),
    ("connect.sid", "express", "Express/Node"),
    ("wordpress_", "wordpress", "WordPress"),
    ("wp-settings", "wordpress", "WordPress"),
]

_GENERATOR_RE = re.compile(
    r"""<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']""", re.I
)


def _product_from_name(name: str) -> str:
    n = name.lower()
    for token in ("apache", "nginx", "openresty", "iis", "litespeed",
                  "php", "wordpress", "drupal", "joomla", "express",
                  "tomcat", "jetty", "node"):
        if token in n:
            return token
    return n.split("/")[0].strip()


JS_LIB_PRODUCTS = {
    "jquery": "jquery", "jquery ui": "jquery-ui", "bootstrap": "bootstrap",
    "angularjs": "angularjs", "lodash": "lodash", "handlebars": "handlebars",
    "moment.js": "moment.js", "vue": "vue", "dompurify": "dompurify",
}


def fingerprint(
    headers: Dict[str, str], cookies: List[str], body: str
) -> List[Dict]:
    """Retourne une liste de {name, version, product, source, category}."""
    techs: List[Dict] = []
    seen: set = set()

    def add(name: str, version: str, product: str, source: str, category: str) -> None:
        key = f"{product}:{version}"
        if key in seen:
            return
        seen.add(key)
        techs.append({
            "name": name, "version": version, "product": product,
            "source": source, "category": category,
        })

    h = {k.lower(): v for k, v in (headers or {}).items()}

    # Server + X-Powered-By → produit + version
    for hdr, cat in (("server", "server"), ("x-powered-by", "framework")):
        val = h.get(hdr, "")
        for m in _SERVER_RE.finditer(val):
            name, version = m.group(1), m.group(2)
            add(name, version, _product_from_name(name), hdr, cat)
        # X-Powered-By sans version (Express, PHP)
        if val and not _SERVER_RE.search(val):
            add(val, "", _product_from_name(val), hdr, cat)

    for hdr in ("x-aspnet-version", "x-aspnetmvc-version"):
        if h.get(hdr):
            add(f"ASP.NET {h[hdr]}", h[hdr], "asp.net", hdr, "framework")

    if "x-drupal-cache" in h or "x-generator" in h and "drupal" in h.get("x-generator", "").lower():
        add("Drupal", "", "drupal", "header", "cms")

    # Cookies → framework/CMS
    cookie_blob = " ".join(cookies or []).lower()
    for needle, product, name in _COOKIE_TECH:
        if needle in cookie_blob:
            add(name, "", product, "cookie", "cms" if product in ("wordpress",) else "framework")

    # meta generator (accepte la ponctuation, ex. "Joomla! 4.4")
    for gen in _GENERATOR_RE.findall(body or ""):
        m = re.match(r"([A-Za-z][^0-9]*?)\s*([\d.]+)?$", gen.strip())
        if m:
            name = m.group(1).strip()
            version = (m.group(2) or "").strip()
            add(name, version, _product_from_name(name), "meta-generator", "cms")

    # Bibliothèques JS (réutilise les signatures du détecteur outdated)
    try:
        from detectors.advanced import JS_LIBRARIES
        sample = (body or "")[:400_000]
        for lib_name, rx, _safe, _sev, _note in JS_LIBRARIES:
            m = rx.search(sample)
            if m:
                product = JS_LIB_PRODUCTS.get(lib_name.lower(), lib_name.lower())
                add(lib_name, m.group(1), product, "js-signature", "library")
    except Exception:
        pass

    return techs
