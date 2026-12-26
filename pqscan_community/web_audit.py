"""Read-only, scoped source and deployment configuration audit.

Matches are static references, not evidence that a code path runs or a server
uses the setting. No source text or secret values are copied to the report.
"""

import hashlib
import json
import io
import stat
import zipfile
import zlib
import re
from pathlib import Path, PurePosixPath
from typing import NamedTuple

SCHEMA = "pqscan.source-audit/1"
MAX_UPLOAD_BYTES = 1024 * 1024
MAX_UNPACKED_BYTES = 4 * 1024 * 1024
MAX_FILE_BYTES = 256 * 1024
MAX_FILES = 100
MAX_FINDINGS = 200


class Limits(NamedTuple):
    upload_bytes: int = MAX_UPLOAD_BYTES
    unpacked_bytes: int = MAX_UNPACKED_BYTES
    files: int = MAX_FILES
    findings: int = MAX_FINDINGS


DEFAULT_LIMITS = Limits()
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "vendor", "dist", "build",
             "target", "__pycache__", ".tox", ".mypy_cache", "coverage",
             "tests", "test", "fixtures", "examples"}
SOURCE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".go"}
CONFIG_EXT = {".tf", ".hcl", ".yaml", ".yml", ".conf", ".cfg", ".cnf"}


def _rule(rule_id, category, algorithm, pattern, *, kind="source", cbom_key=None):
    return (rule_id, category, algorithm, re.compile(pattern, re.I), kind, cbom_key)


SOURCE_RULES = [
    _rule("source.rsa", "classical-public-key", "RSA", r"\b(?:rsa\.generate_private_key|RSA\.generate|rsa\.GenerateKey|generateKeyPairSync\s*\(\s*['\"]rsa['\"]|generateKeyPair\s*\(\s*['\"]rsa['\"])"),
    _rule("source.ecdsa", "classical-public-key", "ECDSA", r"\b(?:ec\.generate_private_key|ecdsa\.GenerateKey|generateKeyPairSync\s*\(\s*['\"]ec['\"]|generateKeyPair\s*\(\s*['\"]ec['\"]|ecdsa\.Sign)"),
    _rule("source.x25519", "classical-public-key", "X25519", r"\b(?:X25519PrivateKey\.generate|ecdh\.X25519\s*\(|generateKeyPairSync\s*\(\s*['\"]x25519['\"]|generateKeyPair\s*\(\s*['\"]x25519['\"])", cbom_key="x25519"),
    *[_rule(f"source.ml-kem-{size}", "post-quantum-reference", f"ML-KEM-{size}",
            rf"\bML[-_]?KEM[-_]?{size}\b", cbom_key=f"ml-kem-{size}")
      for size in (512, 768, 1024)],
    *[_rule(f"source.ml-dsa-{size}", "post-quantum-reference", f"ML-DSA-{size}",
            rf"\bML[-_]?DSA[-_]?{size}\b", cbom_key=f"ml-dsa-{size}")
      for size in (44, 65, 87)],
    _rule("source.ed25519", "classical-public-key", "Ed25519", r"\b(?:Ed25519PrivateKey\.generate|ed25519\.GenerateKey|generateKeyPairSync\s*\(\s*['\"]ed25519['\"])", cbom_key="ed25519"),
    _rule("source.ecb", "weak-mode-reference", "ECB", r"\b(?:modes\.ECB\s*\(|AES\.MODE_ECB\b|aes[-_]?(?:128|192|256)[-_]ecb\b)"),
    _rule("source.des", "weak-cipher-reference", "DES", r"\b(?:des\.NewCipher\s*\(|DES\.new\s*\(|createCipheriv\s*\(\s*['\"](?:des|des-ede3)[-'\"])", cbom_key=None),
]

CONFIG_RULES = [
    _rule("config.old-tls", "legacy-tls-setting", "TLS below 1.2", r"\b(?:ssl_protocols|SSLProtocol)\b[^#;]*\b(?:SSLv[23]|TLSv1(?:\.0|\.1)?)(?![.\d])\b|\b(?:ssl-min-ver|MinProtocol|TLSMinVersion|minimum_tls_version|min_tls_version)\s*[:= ]\s*['\"]?(?:TLSv?1(?:[._]?[01])?|1[._][01])\b", kind="config"),
    _rule("config.weak-cipher", "weak-cipher-setting", "Weak TLS cipher", r"\b(?:ssl_ciphers|SSLCipherSuite|ssl-default-bind-ciphers|ssl-default-server-ciphers)\b[^#;]*(?:RC4|3DES|DES-CBC3|\bNULL\b|\bEXPORT\b)", kind="config"),
    _rule("config.verify-off", "certificate-validation-disabled", "TLS certificate verification disabled", r"\b(?:proxy_ssl_verify\s+off|insecure_skip_tls_verify\s*=\s*true|verify\s+none|ssl_verify\s*[:=]\s*false)\b", kind="config"),
    _rule("config.ingress-no-redirect", "unencrypted-transport-allowed", "HTTPS redirect disabled", r"nginx\.ingress\.kubernetes\.io/(?:ssl|force-ssl)-redirect[\"']?\s*:\s*[\"']?false\b", kind="config"),
]


def _kind(path):
    name = path.name.lower()
    if path.suffix.lower() in SOURCE_EXT:
        return "source"
    if path.suffix.lower() in CONFIG_EXT or name in {"dockerfile", "haproxy", ".htaccess", "sshd_config"}:
        return "config"
    return None


def _candidate_lines(content):
    for number, raw in enumerate(content.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", "//", "/*", "*")):
            continue
        yield number, raw


def _old_tls_enabled(line):
    directive = re.search(r"\b(?:ssl_protocols|SSLProtocol)\b\s+([^;#]+)", line, re.I)
    if directive:
        return any(re.fullmatch(r"(?:SSLv[23]|TLSv1(?:\.0|\.1)?)", token.lstrip("+"), re.I)
                   for token in directive.group(1).split()
                   if not token.startswith(("-", "!")))
    return True  # minimum-version rules use their explicit value match


def _weak_cipher_enabled(line):
    directive = re.search(r"\b(?:ssl_ciphers|SSLCipherSuite|ssl-default-bind-ciphers|ssl-default-server-ciphers)\b\s+([^;#]+)", line, re.I)
    if not directive:
        return False
    return any(re.search(r"(?:^|[-_])(RC4|3DES|DES-CBC3|NULL|EXPORT)(?:$|[-_])", token, re.I)
               for token in re.split(r"[:\s,]+", directive.group(1))
               if token and not token.startswith(("!", "-")))


class InvalidAudit(ValueError):
    """The uploaded archive is unsafe or cannot be audited."""


def _host_findings(name, lines):
    """Host settings are only observations from uploaded files."""
    lower = PurePosixPath(name).name.lower()
    if lower not in {"sshd_config", "openssl.cnf", "openssl.conf"}:
        return []
    out = []
    for number, line in lines:
        if lower == "sshd_config":
            match = re.match(r"\s*(KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms)\s+(.+)", line, re.I)
            if not match:
                continue
            # A leading '-' removes algorithms; '+', '^' and plain lists add them.
            value = match[2].split("#", 1)[0].strip()
            if value.startswith("-"):
                continue
            tokens = [token.lstrip("+^") for token in value.split(",")]
            if match[1].lower() == "kexalgorithms" and any(
                token in {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"}
                for token in tokens):
                out.append({"file": name, "line": number, "rule": "host.ssh-legacy-kex",
                            "setting": "Legacy SSH key exchange enabled", "evidence": "static-reference"})
            if match[1].lower() != "kexalgorithms" and "ssh-rsa" in tokens:
                out.append({"file": name, "line": number, "rule": "host.ssh-rsa-sha1",
                            "setting": "SSH RSA/SHA-1 allowed", "evidence": "static-reference"})
        elif re.search(r"@SECLEVEL\s*=\s*[01]\b", line, re.I):
            out.append({"file": name, "line": number, "rule": "host.openssl-low-security",
                        "setting": "OpenSSL security level set below 2", "evidence": "static-reference"})
    return out


def _cloud_advice(name, content):
    """Identify explicit cloud key settings without reading or returning key IDs."""
    out = []
    lines = content.splitlines()
    if name.lower().endswith((".tf", ".hcl")):
        for index, line in enumerate(lines):
            match = re.match(r'\s*resource\s+"(aws_s3_bucket_server_side_encryption_configuration|aws_db_instance|aws_ebs_volume|google_storage_bucket)"\s+"([A-Za-z0-9_-]+)"\s*\{', line)
            if not match:
                continue
            depth, end = 0, index
            for end in range(index, min(len(lines), index + 200)):
                depth += lines[end].count("{") - lines[end].count("}")
                if depth <= 0:
                    break
            block = "\n".join(lines[index:end + 1])
            if match[1] == "aws_s3_bucket_server_side_encryption_configuration":
                if re.search(r'sse_algorithm\s*=\s*"AES256"', block):
                    custody = "provider-managed"
                elif re.search(r'sse_algorithm\s*=\s*"aws:kms"', block):
                    custody = ("customer-managed-in-provider-kms" if re.search(r"kms_master_key_id\s*=", block)
                               else "provider-managed")
                else:
                    continue
            elif match[1] in {"aws_db_instance", "aws_ebs_volume"}:
                if not re.search(r"(?:storage_encrypted|encrypted)\s*=\s*true", block):
                    continue
                custody = ("customer-managed-in-provider-kms" if re.search(r"kms_key_id\s*=", block)
                           else "provider-managed")
            else:
                if not re.search(r"encryption\s*\{|default_kms_key_name\s*=", block):
                    continue
                custody = "customer-managed-in-provider-kms" if "default_kms_key_name" in block else "provider-managed"
            out.append({"file": name, "line": index + 1, "resource": match[1] + "." + match[2],
                        "custody": custody, "advice": "Review who controls encryption keys and whether client-side encryption is required.",
                        "evidence": "static-reference"})
    elif name.lower().endswith((".yaml", ".yml", ".json", ".template")) and "SSEAlgorithm" in content:
        for index, line in enumerate(lines):
            if re.search(r'SSEAlgorithm["\']?\s*[:=]\s*["\']?AES256', line):
                out.append({"file": name, "line": index + 1, "resource": "cloudformation-s3-encryption",
                            "custody": "provider-managed", "advice": "Review key custody and whether client-side encryption is required.",
                            "evidence": "static-reference"})
    return out


def analyze_zip(data, limits=DEFAULT_LIMITS):
    """Audit a bounded ZIP entirely in memory; no file extraction or execution."""
    if not data or len(data) > limits.upload_bytes:
        raise InvalidAudit(f"Choose a ZIP file of at most {limits.upload_bytes >> 20} MiB.")
    report = {"schema": SCHEMA, "scope": "uploaded-zip",
              "coverage": {"files_scanned": 0, "files_skipped": 0,
                           "excluded_directories": 0, "lines_skipped_too_long": 0,
                           "skip_reasons": {}, "truncated": False},
              "config_findings": [], "source_inventory": [],
              "host_findings": [], "cloud_key_advice": [],
              "omitted_findings": 0,
              "assurance": "Static uploaded-file references and advice only. No match does not establish safety; no runtime, network, authentication, or policy proof."}
    coverage = report["coverage"]

    def skipped(reason):
        coverage["files_skipped"] += 1
        reasons = coverage["skip_reasons"]
        reasons[reason] = reasons.get(reason, 0) + 1

    def append(bucket, finding):
        if sum(len(report[k]) for k in ("config_findings", "source_inventory", "host_findings", "cloud_key_advice")) < limits.findings:
            report[bucket].append(finding)
        else:
            report["omitted_findings"] += 1

    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
        if len(infos) > limits.files:
            raise InvalidAudit(f"The ZIP contains more than {limits.files} entries.")
        total = 0
        seen = set()
        for info in infos:
            name = info.filename
            path = PurePosixPath(name)
            if (not name or name.startswith("/") or "\\" in name or "\x00" in name
                    or any(part in {"..", "."} for part in path.parts)
                    or name in seen or stat.S_ISLNK(info.external_attr >> 16)):
                raise InvalidAudit("The ZIP contains an unsafe path, link or duplicate name.")
            seen.add(name)
            if info.is_dir():
                continue
            total += info.file_size
            if total > limits.unpacked_bytes:
                raise InvalidAudit(f"The ZIP expands beyond the {limits.unpacked_bytes >> 20} MiB limit.")
            if any(part in SKIP_DIRS or (part.startswith(".") and part != ".github")
                   for part in path.parts[:-1]):
                skipped("excluded-directory")
                continue
            kind = _kind(Path(name))
            if kind is None:
                skipped("unsupported-type")
                continue
            if info.file_size > MAX_FILE_BYTES:
                skipped("over-size-limit")
                continue
            raw = archive.open(info).read(MAX_FILE_BYTES + 1)
            if len(raw) > MAX_FILE_BYTES:
                skipped("over-size-limit")
                continue
            try:
                content = raw.decode("utf-8")
            except UnicodeError:
                skipped("non-utf8-or-binary")
                continue
            if "\x00" in content:
                skipped("non-utf8-or-binary")
                continue
            coverage["files_scanned"] += 1
            bucket = "source_inventory" if kind == "source" else "config_findings"
            rules = SOURCE_RULES if kind == "source" else CONFIG_RULES
            lines = list(_candidate_lines(content))
            for line_no, line in lines:
                if len(line) > 4000:
                    coverage["lines_skipped_too_long"] += 1
                    continue
                for rule_id, category, algorithm, pattern, _, cbom_key in rules:
                    if not pattern.search(line):
                        continue
                    if rule_id == "config.old-tls" and not _old_tls_enabled(line):
                        continue
                    if rule_id == "config.weak-cipher" and not _weak_cipher_enabled(line):
                        continue
                    finding = {"file": name, "line": line_no, "rule": rule_id,
                               "category": category, "algorithm": algorithm,
                               "evidence": "static-reference"}
                    if cbom_key:
                        finding["cbom_key"] = cbom_key
                    append(bucket, finding)
            if kind == "config":
                for finding in _host_findings(name, lines):
                    append("host_findings", finding)
                for finding in _cloud_advice(name, content):
                    append("cloud_key_advice", finding)
        archive.close()
    except (zipfile.BadZipFile, EOFError, RuntimeError, NotImplementedError,
            zlib.error) as exc:
        raise InvalidAudit("The ZIP is malformed or encrypted.") from exc
    return report


def synthetic_example_zip():
    """Small demonstration bundle containing only illustrative settings."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("src/crypto.py", "key = x25519.X25519PrivateKey.generate()\nkem = ML_KEM_768\n")
        archive.writestr("deploy/nginx.conf", "ssl_protocols TLSv1 TLSv1.2;\nproxy_ssl_verify off;\n")
        archive.writestr("host/sshd_config", "KexAlgorithms diffie-hellman-group1-sha1\n")
        archive.writestr("cloud/main.tf", 'resource "aws_s3_bucket_server_side_encryption_configuration" "example" {\n  rule { apply_server_side_encryption_by_default { sse_algorithm = "AES256" } }\n}\n')
    return out.getvalue()


def build_cbom(report):
    """Export only precisely identified algorithm references as CycloneDX."""
    from .cbom_algorithms import ALGORITHMS, _algorithm_component
    grouped = {}
    for finding in report["source_inventory"]:
        key = finding.get("cbom_key")
        if key in ALGORITHMS:
            grouped.setdefault(key, []).append({"location": f"source:{finding['file']}#L{finding['line']}"})
    omitted_occurrences = sum(max(0, len(occurrences) - 50)
                              for occurrences in grouped.values())
    components = [_algorithm_component(key, occurrences[:50]) for key, occurrences in sorted(grouped.items())]
    for component in components:
        component.setdefault("properties", []).append(
            {"name": "pqscan:evidenceSource", "value": "static source reference; runtime use unverified"})
    stable = json.dumps({"scope": report["scope"], "components": components,
                         "coverage": report["coverage"],
                         "source_findings": len(report["source_inventory"]),
                         "config_findings": len(report["config_findings"])},
                        sort_keys=True).encode()
    digest = hashlib.sha256(stable).hexdigest()
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "serialNumber": "urn:uuid:" + f"{digest[:8]}-{digest[8:12]}-5{digest[13:16]}-a{digest[17:20]}-{digest[20:32]}",
            "metadata": {"component": {"type": "application", "name": "scanned source tree"},
                         "properties": [
                             {"name": "pqscan:sourceAuditSchema", "value": SCHEMA},
                             {"name": "pqscan:scope", "value": report["scope"]},
                             {"name": "pqscan:evidenceSource", "value": "static source references only; no runtime or network proof"},
                             {"name": "pqscan:sourceFindingsNotInCbom", "value": str(len(report["source_inventory"]) - sum(len(v) for v in grouped.values()))},
                             {"name": "pqscan:configFindingsNotInCbom", "value": str(len(report["config_findings"]))},
                             {"name": "pqscan:hostFindingsNotInCbom", "value": str(len(report["host_findings"]))},
                             {"name": "pqscan:cloudAdviceNotInCbom", "value": str(len(report["cloud_key_advice"]))},
                             {"name": "pqscan:omittedFindings", "value": str(report["omitted_findings"])},
                             {"name": "pqscan:sourceOccurrencesOmitted", "value": str(omitted_occurrences)},
                             {"name": "pqscan:filesScanned", "value": str(report["coverage"]["files_scanned"])},
                             {"name": "pqscan:coverageTruncated", "value": str(report["coverage"]["truncated"]).lower()},
                         ]},
            "components": components}
