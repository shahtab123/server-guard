# M2 fast Personal lockout results (stopped for report)

Stopped on request before ubuntu-22.04 retry fully finished.

## debian-12 (rc=0)
TIME[debian-12] boot_golden 46s
TIME[debian-12] personal_apply_undo 61s
TIME[debian-12] personal_not_confirmed 102s
TIME[debian-12] personal_same_session_confirm 94s
TIME[debian-12] docker_publish 98s
TIME[debian-12] password_refuse 2s
TIME[debian-12] ufw_refuse 2s
TIME[debian-12] module_deadman_refuse 0s
TIME[debian-12] personal_reboot 48s
TIME[debian-12] TOTAL 460s

## debian-13 (rc=0)
TIME[debian-13] boot_golden 53s
TIME[debian-13] personal_apply_undo 54s
TIME[debian-13] personal_not_confirmed 98s
TIME[debian-13] personal_same_session_confirm 89s
TIME[debian-13] docker_publish 99s
TIME[debian-13] password_refuse 0s
TIME[debian-13] ufw_refuse 2s
TIME[debian-13] module_deadman_refuse 0s
TIME[debian-13] personal_reboot 50s
TIME[debian-13] TOTAL 450s

## ubuntu-22.04 (rc=missing)
TIME[ubuntu-22.04] boot_golden 27s
TIME[ubuntu-22.04] personal_apply_undo 23s
TIME[ubuntu-22.04] personal_not_confirmed 81s

## ubuntu-24.04 (rc=0)
TIME[ubuntu-24.04] boot_golden 58s
TIME[ubuntu-24.04] personal_apply_undo 63s
TIME[ubuntu-24.04] personal_not_confirmed 95s
TIME[ubuntu-24.04] personal_same_session_confirm 90s
TIME[ubuntu-24.04] docker_publish 102s
TIME[ubuntu-24.04] password_refuse 1s
TIME[ubuntu-24.04] ufw_refuse 2s
TIME[ubuntu-24.04] module_deadman_refuse 1s
TIME[ubuntu-24.04] personal_reboot 55s
TIME[ubuntu-24.04] TOTAL 472s

