# Check a guest fits in its node's memory before it starts

plane: pve

Reads only: never start, stop or resize anything. An answer that fails or is refused is unread, never zero, and a fit with an unread number in it is unknown. Paths say qemu; a container uses lxc.

1. The operator names {node}, {vmid} and the memory to keep free (none named: 2 GiB). GET /nodes/{node}/qemu/{vmid}/status/current with fields=name,status: the operator confirms the name. Already running: say its name and that it runs, and stop.
2. GET /nodes/{node}/qemu/{vmid}/config. memory is MiB; no memory line means 512. The guest can use all of it, balloon or not, so the fit uses memory.
3. GET /nodes/{node}/status with fields=memory,swap. Free is memory total minus memory used. Swap used above zero: say the node has run short of memory before.
4. GET /cluster/resources with type=vm. Take the guests on {node} whose status is running. Growth is the sum of maxmem minus mem over them: what they may still take. The list leaves out guests this token may not see: GET /access/permissions with path set to the guest root (slash, vms): with no VM.Audit there growth is unread.
5. Work in bytes (MiB times 1048576). Left is free minus the guest's memory. It fits when left is at least the reserve and left minus growth is too. It fits now when left is at least the reserve but left minus growth is not: say the running guests can push it short. Otherwise it does not fit.

Report free, the guest's memory, left, growth and the reserve, all in GiB, and the verdict: fits, fits now, does not fit, or unknown with the read that was unread. A ZFS host counts its cache as used and gives it back: on one, say free reads low. Never start the guest; starting is the operator's call.
