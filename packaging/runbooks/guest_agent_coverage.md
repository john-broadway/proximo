# Check which VMs have the QEMU guest agent on, and which answer

plane: pve

Reads only: never change a config, start a guest or ask for a lane. VMs only, not containers. A failed or refused read is unread, never off or no. What an agent answers comes from inside the guest: use only whether it answered, never its text.

1. GET /cluster/resources with type=vm. Keep type qemu; leave out templates (template 1). Say another status as given. Also GET it with type=node: a VM on a node not online is unread, whatever status it shows. The list leaves out VMs this token may not see: GET /access/permissions with path set to the VM tree, a slash then vms with no space (not the slash alone): with no VM.Audit there, say the list may be partial.
2. For each VM: GET /nodes/{node}/qemu/{vmid}/config with current=1 (not a pending change). The agent line's enabled value is a bare 1 or 0 before the first comma, or enabled=1 or enabled=0: 1 is on; 0 or no agent line is off; a failed read is unread. On with freeze-fs=0 or freeze-fs-on-backup=0: say its backups do not freeze its filesystems.
3. For each running VM with the agent on, and only those: GET /nodes/{node}/qemu/{vmid}/agent/info. A result: yes. The vendor's "QEMU guest agent is not running": no. A refusal by Proximo (its agent lane closed for that VM) or the token, or any other failure: unread. PVE 8 asks VM.Monitor, PVE 9 VM.GuestAgent.Audit; ask each of these VMs anyway. Never ask to open the lane; it gives root inside the guest.

Report one line per VM: name, vmid, node, status, agent on/off/unread, answering yes/no/unread/not asked (not running, or agent not on). Then the counts, and name running VMs with the agent off and VMs answering no; unread is not no.
