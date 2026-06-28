"""Résolution DNS + géolocalisation IP (ip-api.com, usage non-commercial)."""

from __future__ import annotations

import socket
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import aiohttp


def _extract_host(url_or_host: str) -> str:
    if "://" in url_or_host:
        host = urlparse(url_or_host).hostname or url_or_host
    else:
        host = url_or_host.split("/")[0]
    return (host or "").strip("[]")


async def resolve_geo(url_or_host: str) -> Dict[str, Any]:
    host = _extract_host(url_or_host)
    if not host:
        return {"host": "", "error": "invalid_host"}

    if host in ("localhost", "127.0.0.1", "::1"):
        return {
            "host": host,
            "ip": "127.0.0.1",
            "country": "Local",
            "country_code": "LOC",
            "region": "Loopback",
            "city": "localhost",
            "lat": 48.8566,
            "lon": 2.3522,
            "isp": "Localhost",
            "org": "PHANTOM Scanner",
            "asn": "",
            "is_local": True,
        }

    ip: Optional[str] = None
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        return {"host": host, "error": "dns_failed"}

    fields = (
        "status,message,country,countryCode,regionName,city,lat,lon,isp,org,as,query"
    )
    try:
        timeout = aiohttp.ClientTimeout(total=6)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(
                f"http://ip-api.com/json/{ip}?fields={fields}",
            ) as resp:
                data = await resp.json()
                if data.get("status") == "success":
                    return {
                        "host": host,
                        "ip": data.get("query", ip),
                        "country": data.get("country", ""),
                        "country_code": data.get("countryCode", ""),
                        "region": data.get("regionName", ""),
                        "city": data.get("city", ""),
                        "lat": data.get("lat", 0),
                        "lon": data.get("lon", 0),
                        "isp": data.get("isp", ""),
                        "org": data.get("org", ""),
                        "asn": data.get("as", ""),
                        "is_local": False,
                    }
    except Exception:
        pass

    return {"host": host, "ip": ip, "error": "geo_lookup_failed"}