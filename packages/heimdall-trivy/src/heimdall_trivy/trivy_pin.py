"""Pinned Trivy release: the single source of truth for the bundled binary."""

TRIVY_VERSION = "0.77.0"

RELEASE_URL = (
    "https://github.com/aquasecurity/trivy/releases/download/"
    "v{version}/trivy_{version}_{asset}.tar.gz"
)

# asset name -> SHA-256 of the release tarball (from trivy_<version>_checksums.txt)
CHECKSUMS = {
    "Linux-64bit": "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
    "Linux-ARM64": "fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595",
    "macOS-64bit": "80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7",
    "macOS-ARM64": "83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5",
}

# (system, machine) -> (asset name, wheel platform tag)
PLATFORMS = {
    ("Linux", "x86_64"): ("Linux-64bit", "manylinux2014_x86_64"),
    ("Linux", "aarch64"): ("Linux-ARM64", "manylinux2014_aarch64"),
    ("Darwin", "x86_64"): ("macOS-64bit", "macosx_10_13_x86_64"),
    ("Darwin", "arm64"): ("macOS-ARM64", "macosx_11_0_arm64"),
}
