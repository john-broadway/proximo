# Watch a guest and its node under load

plane: pve

Reads only: never write. The operator runs the load; this only watches. Lists: read plain first, and an empty list ends there (fields= on an empty list is refused). Otherwise read again with the fields named. An answer that fails or is refused is unread. Paths say qemu; a container uses lxc.

1. The operator names {node}, {vmid}, and when the load starts and ends. GET /nodes/{node}/qemu/{vmid}/status/current with fields=name,status,cpus,maxmem: stop unless running; the operator confirms the name.
2. Before the load: GET /nodes/{node}/rrddata and GET /nodes/{node}/qemu/{vmid}/rrddata, each with timeframe=hour, cf=AVERAGE. The last ten rows are the baseline; a missing value is unread, never zero. GET /nodes/{node}/tasks with source=active: note what runs.
3. During it, once a minute: GET /nodes/{node}/status with fields=cpu,wait,memory,swap. Tell the operator to stop the load if memory total minus used drops under 5% of total, swap used grows, or wait stays over 0.3 for three reads. Never stop it yourself.
4. Two minutes after the end: read both rrddata again, with cf=AVERAGE and with cf=MAX. Use only rows from start to end.
5. GET /nodes/{node}/tasks with since=the start (fields=type,id,starttime,status). These, and step 2's, skew the numbers: name them.

Report baseline and peak for the node's cpu, iowait, loadavg, memused of memtotal, swapused, and each pressure field present (PVE 9); the guest's cpu, mem of maxmem, diskread, diskwrite, netin, netout. Say what looks short: cpu (cpu near 1, pressurecpusome), memory (pressurememorysome, swap) or disk (iowait, pressureiosome). Name every unread read and the numbers it hides. One run is one sample, not the capacity.
