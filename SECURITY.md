# Security policy

This project is a device-owner utility for the Xiaomi BE6500 (RN02) running
MiWiFi 1.0.64. It uses an authenticated admin session (web password or STOK)
to run a stage script as root and enable SSH.

- Use it only on devices you own or are explicitly authorized to modify.
- Do not use it against third-party devices or networks.
- Enabling SSH may void the warranty and can leave the device in a state that
  requires recovery; keep a configuration backup and a recovery path.
- Never expose port 22 to the public internet. Change the root password after
  the first login and remove the persistence hook when it is no longer needed.

Please report security issues in this tool privately via GitHub Security
Advisories rather than a public issue.
