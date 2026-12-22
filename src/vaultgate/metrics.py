"""In-process Prometheus metrics."""

from __future__ import annotations

from dataclasses import dataclass, field
from threading import Lock


@dataclass
class Metrics:
    secret_reads: int = 0
    secret_writes: int = 0
    rotations: int = 0
    auth_denials: int = 0
    lease_grants: int = 0
    lease_revocations: int = 0
    _lock: Lock = field(default_factory=Lock, repr=False)

    def inc_reads(self) -> None:
        with self._lock:
            self.secret_reads += 1

    def inc_writes(self) -> None:
        with self._lock:
            self.secret_writes += 1

    def inc_rotations(self) -> None:
        with self._lock:
            self.rotations += 1

    def inc_denials(self) -> None:
        with self._lock:
            self.auth_denials += 1

    def inc_lease_grants(self) -> None:
        with self._lock:
            self.lease_grants += 1

    def inc_lease_revocations(self) -> None:
        with self._lock:
            self.lease_revocations += 1

    def render(self, active_leases: int) -> str:
        with self._lock:
            reads = self.secret_reads
            writes = self.secret_writes
            rotations = self.rotations
            denials = self.auth_denials
            grants = self.lease_grants
            revocations = self.lease_revocations
        lines = [
            "# HELP vaultgate_secret_reads_total Successful secret reads.",
            "# TYPE vaultgate_secret_reads_total counter",
            f"vaultgate_secret_reads_total {reads}",
            "# HELP vaultgate_secret_writes_total Successful secret writes.",
            "# TYPE vaultgate_secret_writes_total counter",
            f"vaultgate_secret_writes_total {writes}",
            "# HELP vaultgate_key_rotations_total Completed KEK rotations.",
            "# TYPE vaultgate_key_rotations_total counter",
            f"vaultgate_key_rotations_total {rotations}",
            "# HELP vaultgate_active_leases Current unexpired, unrevoked leases.",
            "# TYPE vaultgate_active_leases gauge",
            f"vaultgate_active_leases {active_leases}",
            "# HELP vaultgate_auth_denials_total Authentication or authorization denials.",
            "# TYPE vaultgate_auth_denials_total counter",
            f"vaultgate_auth_denials_total {denials}",
            "# HELP vaultgate_lease_grants_total Issued access leases.",
            "# TYPE vaultgate_lease_grants_total counter",
            f"vaultgate_lease_grants_total {grants}",
            "# HELP vaultgate_lease_revocations_total Revoked access leases.",
            "# TYPE vaultgate_lease_revocations_total counter",
            f"vaultgate_lease_revocations_total {revocations}",
            "",
        ]
        return "\n".join(lines)
