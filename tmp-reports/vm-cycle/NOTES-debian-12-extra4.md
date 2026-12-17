# Debian 12 vm-cycle - four extra runs (milestone 2)

Started: 2026-12-17T10:50:02Z
Binary: `/tmp/vps-ready`
Image: `/tmp/guard-images/debian-12.qcow2`

Serial runs only (unique SSH/WG ports; QEMU cleaned between runs).

Command template:
```
VM_SSH_PORT=<port> VM_WG_PORT=<wg> bash test/vm-cycle.sh debian-12 /tmp/vps-ready /tmp/guard-images/debian-12.qcow2
```

Wrapper: `scripts/m2-debian-cycles.sh`

## Results

| Run | Ports | Result | Log |
| --- | --- | --- | --- |
| 1 | ssh=2601 wg=51901 | **OK** | `debian-12-extra-1.log` |
| 2 | ssh=2602 wg=51902 | **OK** | `debian-12-extra-2.log` |
| 3 | ssh=2603 wg=51903 | **OK** | `debian-12-extra-3.log` |
| 4 | ssh=2604 wg=51904 | **OK** | `debian-12-extra-4.log` |

Finished: 2026-12-17T11:36:39Z

All four extra debian-12 cycles: **OK**

Note: an earlier parallel attempt failed on confirm-pending (WG port clash / contention). Those failures are not part of this accepted set; only the four serial OK runs above count.
