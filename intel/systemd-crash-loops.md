# Systemd crash loops as a detection

In December 2026 four dead units on the org VPS crash-looped for weeks:
their workdirs had been deleted, every start failed instantly, and
systemd retried until the journal and syslog filled with the noise —
masking real signal and, in the log-flood case, growing the disk.

Detection shape: systemd itself renders the verdict — after enough
rapid failures it logs `Start request repeated too quickly` and refuses
further starts. One event of that shape means the loop already
happened, so a single-event rule (`linux_systemd_crash_loop`) is the
whole detection; no counting window is needed.
