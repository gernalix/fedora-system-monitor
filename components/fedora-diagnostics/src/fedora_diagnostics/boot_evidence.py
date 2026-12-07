"""Offline verified-boot evidence checks; never read firmware or boot state."""
from hashlib import sha256
from collections.abc import Mapping


def uki_section_mismatches(sections: Mapping[str, bytes], *,
                           kernel_sha256: str, initrd_sha256: str,
                           cmdline: bytes, version: str, os_release: bytes) -> tuple[str, ...]:
    """Compare caller-provided section contents to caller-provided expectations.

    This is consistency checking, not signature, TPM, or live boot attestation.
    """
    failures = []
    for section, expected in ((".linux", kernel_sha256), (".initrd", initrd_sha256)):
        raw = sections.get(section)
        if not isinstance(raw, bytes) or not raw or sha256(raw).hexdigest() != expected:
            failures.append(section)
    for section, expected, trim_spaces in (
            (".cmdline", cmdline, True), (".uname", version.encode(), False),
            (".osrel", os_release.strip(), True)):
        raw = sections.get(section)
        if not isinstance(raw, bytes) or not raw:
            failures.append(section)
            continue
        value = raw.rstrip(b"\0")
        if trim_spaces:
            value = value.strip()
        if value != expected:
            failures.append(section)
    return tuple(failures)


BOOT_CHECKS = (
    "signature_verified", "new_boot", "image_matched", "expected_boot_entry",
    "secure_boot_enabled", "mok_enrolled", "measured_uki",
    "selinux_enforcing", "tpm_setup_ok", "tpm_audit_clear", "running_kernel_matches",
    "running_cmdline_matches", "expected_root_mapper", "luks2",
)


def review_boot_observations(observations: Mapping[str, bool]) -> dict[str, tuple[str, ...]]:
    """Distinguish negative from missing or malformed observations.

    Accepts only actual booleans. Does not verify provenance, enroll keys,
    publish a boot receipt, or update anything on the host.
    """
    return {
        "failed": tuple(key for key in BOOT_CHECKS if observations.get(key) is False),
        "unknown": tuple(key for key in BOOT_CHECKS if type(observations.get(key)) is not bool),
    }
