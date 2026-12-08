# Automated Subnet & Port Auditing Utility

Automated host discovery and port-auditing utility built on Ubuntu Linux. Designed for infrastructure and cloud support teams to detect unreachable nodes, unauthorized open ports, and firewall drift on a recurring schedule—publishing structured telemetry to a UFW-hardened web dashboard.

## Architecture & Workflow
1. **Automated Provisioning (`install.sh`)**: Installs required dependencies (`nmap`, `apache2`, `php`, `ufw`), configures directory permissions, registers the scheduled cron job, and applies firewall rules.
2. **Scheduled Discovery (`network_scan.sh`)**: Executes recurring Nmap host discovery and port enumeration against the configured target subnet, writing structured scan telemetry to the web root.
3. **Telemetry Dashboard (`network.php`)**: Renders live host status, open ports, and scan timestamps via Apache2, restricted by UFW firewall rules.

## Repository Structure
* `install.sh` — Environment setup, service configuration, and cron registration
* `network_scan.sh` — Core Nmap subnet scanning and output formatting script
* `network.php` — Apache2-hosted telemetry dashboard
* `config.example` — Sample environment configuration variables
* `screenshots/` — Dashboard and terminal verification captures
* `docs/` — Detailed technical write-up and architecture appendix

## Quick Start
1. Clone the repository onto an Ubuntu Linux host:
   ```bash
   git clone [https://github.com/HanitaAbHamid/network_scan.git](https://github.com/HanitaAbHamid/network_scan.git)
   cd network_scan
