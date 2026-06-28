"""Templates de détection style Nuclei — paths + matchers contenu."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class DetectionTemplate:
    id: str
    name: str
    path: str
    severity: str
    category: str
    owasp: str
    matchers: List[str] = field(default_factory=list)
    matcher_type: str = "word"  # word | regex
    status: List[int] = field(default_factory=lambda: [200, 201])
    method: str = "GET"
    tags: List[str] = field(default_factory=list)
    evidence: str = ""


# Inspiré nuclei-templates/exposures, misconfigurations, technologies
NUCLEI_TEMPLATES: List[DetectionTemplate] = [
    DetectionTemplate(
        id="spring-actuator-env",
        name="Spring Actuator /env",
        path="/actuator/env",
        severity="critical",
        category="misconfiguration",
        owasp="A05:2021",
        matchers=["propertySources", "systemProperties"],
        evidence="Spring Boot Actuator /env exposé — secrets JVM/env",
        tags=["spring", "actuator", "nuclei"],
    ),
    DetectionTemplate(
        id="spring-actuator-health",
        name="Spring Actuator /health",
        path="/actuator/health",
        severity="medium",
        category="information-disclosure",
        owasp="A05:2021",
        matchers=['"status"', "UP", "DOWN"],
        evidence="Spring Actuator health endpoint exposé",
        tags=["spring", "actuator"],
    ),
    DetectionTemplate(
        id="swagger-json",
        name="Swagger/OpenAPI JSON",
        path="/swagger.json",
        severity="medium",
        category="information-disclosure",
        owasp="A05:2021",
        matchers=['"swagger"', '"openapi"', '"paths"'],
        evidence="Spécification OpenAPI exposée",
        tags=["api", "swagger"],
    ),
    DetectionTemplate(
        id="openapi-v3",
        name="OpenAPI v3",
        path="/v3/api-docs",
        severity="medium",
        category="information-disclosure",
        owasp="A05:2021",
        matchers=['"openapi"', '"paths"'],
        evidence="Documentation OpenAPI v3 exposée",
        tags=["api", "openapi"],
    ),
    DetectionTemplate(
        id="graphql-endpoint",
        name="GraphQL endpoint",
        path="/graphql",
        severity="info",
        category="discovery",
        owasp="A05:2021",
        matchers=["graphql", "__schema", "query"],
        evidence="Endpoint GraphQL détecté",
        tags=["graphql"],
    ),
    DetectionTemplate(
        id="phpmyadmin",
        name="phpMyAdmin",
        path="/phpmyadmin/",
        severity="high",
        category="misconfiguration",
        owasp="A05:2021",
        matchers=["phpMyAdmin", "pma_username"],
        evidence="Interface phpMyAdmin exposée",
        tags=["php", "database"],
    ),
    DetectionTemplate(
        id="jenkins",
        name="Jenkins",
        path="/jenkins/",
        severity="high",
        category="misconfiguration",
        owasp="A05:2021",
        matchers=["Dashboard [Jenkins]", "jenkins-head"],
        evidence="Jenkins dashboard exposé",
        tags=["jenkins", "ci"],
    ),
    DetectionTemplate(
        id="docker-compose",
        name="docker-compose.yml",
        path="/docker-compose.yml",
        severity="critical",
        category="sensitive-data",
        owasp="A02:2021",
        matchers=["services:", "version:", "image:"],
        evidence="Fichier docker-compose.yml exposé",
        tags=["docker", "secrets"],
    ),
    DetectionTemplate(
        id="package-json",
        name="package.json exposé",
        path="/package.json",
        severity="low",
        category="information-disclosure",
        owasp="A05:2021",
        matchers=['"name"', '"dependencies"', '"version"'],
        evidence="package.json accessible — dépendances visibles",
        tags=["nodejs"],
    ),
    DetectionTemplate(
        id="security-txt",
        name="security.txt",
        path="/.well-known/security.txt",
        severity="info",
        category="discovery",
        owasp="A05:2021",
        matchers=["Contact:", "Policy:", "Acknowledgments:"],
        evidence="security.txt présent (bonne pratique)",
        tags=["well-known"],
    ),
    DetectionTemplate(
        id="robots-txt",
        name="robots.txt",
        path="/robots.txt",
        severity="info",
        category="discovery",
        owasp="A05:2021",
        matchers=["User-agent:", "Disallow:", "Allow:"],
        evidence="robots.txt — chemins potentiellement sensibles listés",
        tags=["recon"],
    ),
    DetectionTemplate(
        id="elmah",
        name="ELMAH error log",
        path="/elmah.axd",
        severity="high",
        category="information-disclosure",
        owasp="A05:2021",
        matchers=["Error Log for", "ELMAH", "Application_Error"],
        evidence="ELMAH error log exposé",
        tags=["dotnet", "errors"],
    ),
    DetectionTemplate(
        id="server-status",
        name="Apache server-status",
        path="/server-status",
        severity="high",
        category="information-disclosure",
        owasp="A05:2021",
        matchers=["Apache Server Status", "Server Version", "Total Accesses"],
        evidence="Apache mod_status exposé",
        tags=["apache"],
    ),
    DetectionTemplate(
        id="prometheus",
        name="Prometheus metrics",
        path="/metrics",
        severity="medium",
        category="information-disclosure",
        owasp="A05:2021",
        matchers=["# HELP", "# TYPE", "process_"],
        evidence="Métriques Prometheus exposées",
        tags=["prometheus", "monitoring"],
    ),
    DetectionTemplate(
        id="source-map",
        name="Source map exposée",
        path="/static/js/main.js.map",
        severity="medium",
        category="information-disclosure",
        owasp="A05:2021",
        matchers=['"sources"', '"mappings"', '"sourcesContent"'],
        evidence="Source map JS exposée — code source récupérable",
        tags=["frontend", "sourcemap"],
    ),
    DetectionTemplate(
        id="wp-config",
        name="wp-config.php",
        path="/wp-config.php",
        severity="critical",
        category="sensitive-data",
        owasp="A02:2021",
        matchers=["DB_NAME", "DB_USER", "DB_PASSWORD"],
        evidence="Configuration WordPress exposée",
        tags=["wordpress"],
    ),
    DetectionTemplate(
        id="git-head",
        name=".git/HEAD",
        path="/.git/HEAD",
        severity="critical",
        category="sensitive-data",
        owasp="A02:2021",
        matchers=["ref: refs/"],
        evidence="Dépôt Git partiellement exposé (.git/HEAD)",
        tags=["git"],
    ),
    DetectionTemplate(
        id="env-file",
        name=".env exposé",
        path="/.env",
        severity="critical",
        category="sensitive-data",
        owasp="A02:2021",
        matchers=["=", "DB_", "SECRET", "KEY", "PASSWORD", "TOKEN"],
        matcher_type="word",
        evidence="Fichier .env exposé",
        tags=["env", "secrets"],
    ),
]