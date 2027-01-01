"""Proximo — the governed client for Proxmox.

Six tools cover each path that the four Proxmox products publish. What a path is governs each call:
Proximo plans it, proves it on a keyed ledger, and can undo it where the vendor publishes a write that puts
the record back. The core is `proximo.core`, and each console script is one of its doors.
"""

__version__ = "0.60.0"
