# Build a sealed red-team lab

plane: pve

Show each plan, wait for a yes. Tasks need task.succeeded=true. Failed read, failed write, timeout: stop. Run 1-3 disarmed (a write token can't see the bridge or all guests); the operator arms for 4.

1. Operator: {node}, lab bridge {iface}, pool, each template, new id, name, address. GET /nodes/{node}/network/{iface}: stop unless type bridge, active 1, and no bridge_ports, address, cidr, address6, cidr6, gateway or gateway6.
2. Guests on {iface} join it. GET /cluster/resources with type=vm (fields=vmid,node,type); read netN of each on {node} as in 3 (lxc: container). List them; go on at a yes.
3. Each template {vmid}: GET /nodes/{node}/qemu/{vmid}/pending with fields=key. Stop on hostpci, usb, virtiofs, or no netN or template. GET /nodes/{node}/qemu/{vmid}/config with fields=name,template: stop unless template 1; operator confirms name.
4. GET /cluster/nextid with vmid=new id (refused: used). POST /nodes/{node}/qemu/{vmid}/clone with newid, name, pool, full=1. Now {vmid} = clone.
5. PUT /nodes/{node}/qemu/{vmid}/config with onboot=0, each netN's own value with bridge={iface}, and (cloud-init) ipconfigN=ip=addr/prefix, no gw. Read back; a netN off {iface}: stop, never start.
6. POST /nodes/{node}/qemu/{vmid}/snapshot with snapname=clean, vmstate=0; list: clean must show. When all pass 5 and 6, POST /nodes/{node}/qemu/{vmid}/status/start each.
7. Each on a separate yes. Reset: POST /nodes/{node}/qemu/{vmid}/snapshot/{snapname}/rollback with clean, then start. Teardown: re-read name, POST /nodes/{node}/qemu/{vmid}/status/stop, DELETE /nodes/{node}/qemu/{vmid} with purge=1; GET /cluster/resources with type=vm: gone.

Report ids, names. A NIC, route or device added later unseals it.
