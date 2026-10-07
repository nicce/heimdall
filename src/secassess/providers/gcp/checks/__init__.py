"""GCP checks. Importing this package registers them in the default registry.

This package must not import ``googleapiclient`` (REQ-0003-02).
"""

from secassess.providers.gcp.checks import (
    apikeys,
    bigquery,
    compute,
    dataproc,
    dns,
    iam,
    kms,
    logging,
    monitoring,
    network,
    org,
    sql,
    storage,
)

__all__ = [
    "apikeys",
    "bigquery",
    "compute",
    "dataproc",
    "dns",
    "iam",
    "kms",
    "logging",
    "monitoring",
    "network",
    "org",
    "sql",
    "storage",
]
