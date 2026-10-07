"""Cloud SQL checks (CIS GCP §6). Database flag checks are generated from ``FLAG_SPECS``."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from secassess.core import CheckMetadata, Finding, ScanContext, Severity, register
from secassess.providers.gcp.api import Json
from secassess.providers.gcp.checks.base import PROVIDER, SCOPE, GcpCheck, cis
from secassess.providers.gcp.environment import Project

UNSET = "<unset>"
MYSQL, POSTGRES, SQLSERVER = "MYSQL_", "POSTGRES_", "SQLSERVER_"
ENGINE_LABELS = {MYSQL: "MySQL", POSTGRES: "PostgreSQL", SQLSERVER: "SQL Server"}
SSL_ENFORCED = frozenset({"ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"})
OPEN_NETWORKS = frozenset({"0.0.0.0/0", "::/0"})
READ_REPLICA = "READ_REPLICA_INSTANCE"


def sql_resource(project: Project, instance: Json) -> str:
    return f"projects/{project.id}/instances/{instance.get('name')}"


def database_flags(instance: Json) -> dict[str, str]:
    """``settings.databaseFlags`` keyed by lower-cased name, with lower-cased values."""
    flags = (instance.get("settings") or {}).get("databaseFlags") or []
    return {str(f.get("name", "")).lower(): str(f.get("value", "")).strip().lower() for f in flags}


class SqlInstanceCheck(GcpCheck):
    """Evaluate every Cloud SQL instance; ``evaluate_instance`` returns ``None`` to skip one."""

    def evaluate_instance(self, instance: Json, resource: str) -> Finding | None:
        raise NotImplementedError

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            checked = 0
            for instance in api.list_sql_instances(project.id):
                finding = self.evaluate_instance(instance, sql_resource(project, instance))
                if finding is not None:
                    checked += 1
                    yield finding
            if not checked:
                yield self.passed(project.resource, "No applicable Cloud SQL instances")

        yield from self.per_project(context, evaluate)


@dataclass(frozen=True, slots=True)
class FlagSpec:
    """One database flag recommendation (REQ-0004-22)."""

    check_id: str
    cis_id: str
    severity: Severity
    engine: str
    flag: str
    expected: str
    compliant: frozenset[str]
    default: str | None
    warn: frozenset[str] = frozenset()

    def effective(self, flags: dict[str, str]) -> str:
        value = flags.get(self.flag.lower())
        if value is not None:
            return value
        return self.default if self.default is not None else UNSET


def _spec(  # noqa: PLR0913, PLR0917 - one row of the spec table
    check_id: str,
    cis_id: str,
    engine: str,
    flag: str,
    expected: str,
    compliant: tuple[str, ...],
    default: str | None,
    *,
    severity: Severity = Severity.LOW,
    warn: tuple[str, ...] = (),
) -> FlagSpec:
    return FlagSpec(
        f"gcp.sql.{check_id}",
        cis_id,
        severity,
        engine,
        flag,
        expected,
        frozenset(compliant),
        default,
        frozenset(warn),
    )


_WARNING_OR_STRICTER = ("warning", "error", "log", "fatal", "panic")
_ERROR_OR_STRICTER = ("error", "log", "fatal", "panic")

FLAG_SPECS: tuple[FlagSpec, ...] = (
    _spec("mysql_skip_show_database", "6.1.2", MYSQL, "skip_show_database", "on", ("on",), "off"),
    _spec(
        "mysql_local_infile_off",
        "6.1.3",
        MYSQL,
        "local_infile",
        "off",
        ("off",),
        "on",
        severity=Severity.MEDIUM,
    ),
    _spec(
        "postgres_log_error_verbosity",
        "6.2.1",
        POSTGRES,
        "log_error_verbosity",
        "default or terse",
        ("default", "terse"),
        "default",
    ),
    _spec("postgres_log_connections", "6.2.2", POSTGRES, "log_connections", "on", ("on",), "off"),
    _spec(
        "postgres_log_disconnections",
        "6.2.3",
        POSTGRES,
        "log_disconnections",
        "on",
        ("on",),
        "off",
    ),
    _spec(
        "postgres_log_statement",
        "6.2.4",
        POSTGRES,
        "log_statement",
        "ddl",
        ("ddl",),
        "none",
        warn=("mod", "all"),
    ),
    _spec(
        "postgres_log_min_messages",
        "6.2.5",
        POSTGRES,
        "log_min_messages",
        "warning or stricter",
        _WARNING_OR_STRICTER,
        "error",
    ),
    _spec(
        "postgres_log_min_error_statement",
        "6.2.6",
        POSTGRES,
        "log_min_error_statement",
        "error or stricter",
        _ERROR_OR_STRICTER,
        "error",
    ),
    _spec(
        "postgres_log_min_duration_statement",
        "6.2.7",
        POSTGRES,
        "log_min_duration_statement",
        "-1",
        ("-1",),
        "-1",
    ),
    _spec("postgres_pgaudit", "6.2.8", POSTGRES, "cloudsql.enable_pgaudit", "on", ("on",), "off"),
    _spec(
        "sqlserver_external_scripts_off",
        "6.3.1",
        SQLSERVER,
        "external scripts enabled",
        "off",
        ("off",),
        "off",
    ),
    _spec(
        "sqlserver_cross_db_ownership_chaining_off",
        "6.3.2",
        SQLSERVER,
        "cross db ownership chaining",
        "off",
        ("off",),
        "off",
    ),
    _spec("sqlserver_user_connections", "6.3.3", SQLSERVER, "user connections", "0", ("0",), "0"),
    _spec("sqlserver_user_options", "6.3.4", SQLSERVER, "user options", "not set", (UNSET,), None),
    _spec(
        "sqlserver_remote_access_off", "6.3.5", SQLSERVER, "remote access", "off", ("off",), "on"
    ),
    _spec("sqlserver_trace_flag_3625", "6.3.6", SQLSERVER, "3625", "on", ("on",), "off"),
    _spec(
        "sqlserver_contained_db_auth_off",
        "6.3.7",
        SQLSERVER,
        "contained database authentication",
        "off",
        ("off",),
        "off",
    ),
)


class SqlFlagCheck(SqlInstanceCheck):
    spec: FlagSpec

    def evaluate_instance(self, instance: Json, resource: str) -> Finding | None:
        spec = self.spec
        if not str(instance.get("databaseVersion", "")).startswith(spec.engine):
            return None
        flags = database_flags(instance)
        value = spec.effective(flags)
        evidence = {"flag": spec.flag, "value": value, "set": spec.flag.lower() in flags}
        message = f"'{spec.flag}' is {value}" + ("" if evidence["set"] else " (not set)")
        if value in spec.compliant:
            return self.passed(resource, message, evidence)
        if value in spec.warn:
            return self.warn(resource, message, evidence)
        return self.failed(resource, f"{message}; expected {spec.expected}", evidence)


def _flag_check(spec: FlagSpec) -> type[SqlFlagCheck]:
    engine = ENGINE_LABELS[spec.engine]
    if spec.compliant == {UNSET}:
        title = f"Cloud SQL {engine} database flag '{spec.flag}' is not configured"
        remediation = f"Remove the '{spec.flag}' database flag."
    else:
        title = f"Cloud SQL {engine} database flag '{spec.flag}' is {spec.expected}"
        remediation = f"Set the '{spec.flag}' database flag to {spec.expected}."
    metadata = CheckMetadata(
        id=spec.check_id,
        title=title,
        description=(
            f"{engine} instances must have '{spec.flag}' set to {spec.expected}. "
            f"When unset, the engine default ({spec.default or 'not set'}) is evaluated."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=spec.severity,
        references=cis(spec.cis_id),
        remediation=remediation + " Changing some flags restarts the instance.",
    )
    name = "".join(part.title() for part in spec.check_id.rsplit(".", 1)[-1].split("_"))
    cls = type(name, (SqlFlagCheck,), {"spec": spec, "metadata": metadata, "__module__": __name__})
    return register(cls)


FLAG_CHECKS: dict[str, type[SqlFlagCheck]] = {s.check_id: _flag_check(s) for s in FLAG_SPECS}


@register
class SslRequired(SqlInstanceCheck):
    metadata = CheckMetadata(
        id="gcp.sql.ssl_required",
        title="Cloud SQL instances require SSL for incoming connections",
        description=(
            "settings.ipConfiguration.sslMode must be ENCRYPTED_ONLY or "
            "TRUSTED_CLIENT_CERTIFICATE_REQUIRED."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("6.4"),
        remediation="Set the instance SSL mode to ENCRYPTED_ONLY or require client certificates.",
    )

    def evaluate_instance(self, instance: Json, resource: str) -> Finding | None:
        ip_config = (instance.get("settings") or {}).get("ipConfiguration") or {}
        mode = str(ip_config.get("sslMode", "ALLOW_UNENCRYPTED_AND_ENCRYPTED"))
        if mode in SSL_ENFORCED:
            return self.passed(resource, f"SSL mode is {mode}")
        return self.failed(resource, f"SSL mode is {mode}", {"sslMode": mode})


@register
class NoPublicAuthorizedNetworks(SqlInstanceCheck):
    metadata = CheckMetadata(
        id="gcp.sql.no_public_authorized_networks",
        title="Cloud SQL instances do not allow connections from the whole internet",
        description="Authorized networks must not include 0.0.0.0/0 or ::/0.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("6.5"),
        remediation="Remove 0.0.0.0/0 from authorized networks; use the Cloud SQL Auth Proxy.",
    )

    def evaluate_instance(self, instance: Json, resource: str) -> Finding | None:
        ip_config = (instance.get("settings") or {}).get("ipConfiguration") or {}
        networks = [str(n.get("value", "")) for n in ip_config.get("authorizedNetworks") or []]
        open_networks = [n for n in networks if n in OPEN_NETWORKS]
        if open_networks:
            return self.failed(
                resource, "Instance is open to the internet", {"authorized_networks": networks}
            )
        return self.passed(resource, "No internet-wide authorized networks")


@register
class SqlNoPublicIp(SqlInstanceCheck):
    metadata = CheckMetadata(
        id="gcp.sql.no_public_ip",
        title="Cloud SQL instances do not have public IP addresses",
        description="Instances must use private IP only (ipv4Enabled false, no PRIMARY address).",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("6.7"),
        remediation="Configure private IP and disable public IP on the instance.",
    )

    def evaluate_instance(self, instance: Json, resource: str) -> Finding | None:
        ip_config = (instance.get("settings") or {}).get("ipConfiguration") or {}
        public = [
            str(a.get("ipAddress", ""))
            for a in instance.get("ipAddresses") or []
            if a.get("type") == "PRIMARY"
        ]
        if ip_config.get("ipv4Enabled") or public:
            return self.failed(resource, "Instance has a public IP", {"public_ips": public})
        return self.passed(resource, "Instance has no public IP")


@register
class AutomatedBackups(SqlInstanceCheck):
    metadata = CheckMetadata(
        id="gcp.sql.automated_backups",
        title="Cloud SQL instances have automated backups enabled",
        description="Primary instances must have automated backups. Read replicas are skipped.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("6.8"),
        remediation="Enable automated backups on the instance.",
    )

    def evaluate_instance(self, instance: Json, resource: str) -> Finding | None:
        if instance.get("instanceType") == READ_REPLICA:
            return None
        backups = (instance.get("settings") or {}).get("backupConfiguration") or {}
        if backups.get("enabled"):
            return self.passed(resource, "Automated backups are enabled")
        return self.failed(resource, "Automated backups are disabled")


@register
class DeletionProtection(SqlInstanceCheck):
    metadata = CheckMetadata(
        id="gcp.sql.deletion_protection",
        title="Cloud SQL instances have deletion protection enabled",
        description=(
            "Instances must have settings.deletionProtectionEnabled. CIS marks this as manual, "
            "but the field is available in the API."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.LOW,
        references=cis("6.9"),
        remediation="Enable deletion protection on the instance.",
    )

    def evaluate_instance(self, instance: Json, resource: str) -> Finding | None:
        if (instance.get("settings") or {}).get("deletionProtectionEnabled"):
            return self.passed(resource, "Deletion protection is enabled")
        return self.failed(resource, "Deletion protection is disabled")
