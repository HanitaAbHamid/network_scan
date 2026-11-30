<?php
declare(strict_types=1);

// ==============================================================================
// network.php — Lightweight Network Discovery & Risk-Flagging Dashboard
// Reads /var/www/html/scan_results.txt as www-data (read-only 640 permissions)
// ==============================================================================

$scanFile = '/var/www/html/scan_results.txt';

/**
 * Risk classification table for commonly exposed ports/services.
 * Adjust levels or descriptions here if your lab reference table differs.
 */
$riskCatalog = [
    21    => ['level' => 'high',   'label' => 'High Risk',   'reason' => 'FTP transfers credentials and files in cleartext.'],
    23    => ['level' => 'high',   'label' => 'High Risk',   'reason' => 'Telnet sends login passwords unencrypted over the network.'],
    135   => ['level' => 'high',   'label' => 'High Risk',   'reason' => 'Windows RPC endpoint mapper; frequent lateral movement target.'],
    139   => ['level' => 'high',   'label' => 'High Risk',   'reason' => 'Legacy NetBIOS/SMB file sharing; high exploit exposure.'],
    445   => ['level' => 'high',   'label' => 'High Risk',   'reason' => 'SMB file sharing; prime ransomware & lateral movement target.'],
    3306  => ['level' => 'high',   'label' => 'High Risk',   'reason' => 'MySQL database exposed directly to the network.'],
    3389  => ['level' => 'high',   'label' => 'High Risk',   'reason' => 'RDP remote desktop; frequent brute-force and exploit target.'],
    5432  => ['level' => 'high',   'label' => 'High Risk',   'reason' => 'PostgreSQL database exposed directly to the network.'],
    6379  => ['level' => 'high',   'label' => 'High Risk',   'reason' => 'Redis data store exposed; often lacks default authentication.'],
    22    => ['level' => 'medium', 'label' => 'Medium Risk', 'reason' => 'SSH remote admin access; restrict exposure and enforce key auth.'],
    25    => ['level' => 'medium', 'label' => 'Medium Risk', 'reason' => 'SMTP mail transfer; verify relay restrictions and TLS.'],
    53    => ['level' => 'medium', 'label' => 'Medium Risk', 'reason' => 'DNS service; ensure recursion is restricted to trusted hosts.'],
    80    => ['level' => 'medium', 'label' => 'Medium Risk', 'reason' => 'Unencrypted HTTP web traffic; prefer HTTPS (TLS) in production.'],
    8080  => ['level' => 'medium', 'label' => 'Medium Risk', 'reason' => 'Unencrypted alternate HTTP/admin port; verify access controls.'],
    443   => ['level' => 'low',    'label' => 'Low Risk',    'reason' => 'Encrypted HTTPS web service; keep TLS certificates and app patched.'],
];

function e(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function classifyPort(int $portNum, string $serviceName, array $catalog): array
{
    if (isset($catalog[$portNum])) {
        return $catalog[$portNum];
    }

    $svc = strtolower($serviceName);
    if (str_contains($svc, 'telnet') || str_contains($svc, 'ftp') || str_contains($svc, 'microsoft-ds') || str_contains($svc, 'ms-wbt-server')) {
        return ['level' => 'high', 'label' => 'High Risk', 'reason' => 'Risky legacy or remote-access service detected.'];
    }
    if (str_contains($svc, 'http') && !str_contains($svc, 'https') && !str_contains($svc, 'ssl')) {
        return ['level' => 'medium', 'label' => 'Medium Risk', 'reason' => 'Unencrypted HTTP service detected.'];
    }
    if (str_contains($svc, 'ssh')) {
        return ['level' => 'medium', 'label' => 'Medium Risk', 'reason' => 'Administrative SSH access exposed.'];
    }

    return [
        'level'  => 'low',
        'label'  => 'Low / Review',
        'reason' => 'Verify whether this port needs to be reachable on this network.',
    ];
}

$meta = [
    'started'   => 'Unknown',
    'completed' => 'Unknown',
    'target'    => 'Unknown',
    'summary'   => '',
];

$hosts = [];
$errorMsg = null;

if (!file_exists($scanFile)) {
    $errorMsg = 'Scan output file does not exist yet. Wait for the 5-minute cron job or run network_scan.sh manually.';
} elseif (!is_readable($scanFile)) {
    $errorMsg = 'Permission denied reading scan_results.txt. Verify ownership ($USER:www-data) and chmod 640.';
} else {
    $lines = file($scanFile, FILE_IGNORE_NEW_LINES);
    $currentHost = null;

    if ($lines !== false) {
        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '') {
                continue;
            }

            if (preg_match('/^#\s*Scan Started:\s*(.+)$/i', $trimmed, $m)) {
                $meta['started'] = $m[1];
                continue;
            }
            if (preg_match('/^#\s*Scan Completed:\s*(.+)$/i', $trimmed, $m)) {
                $meta['completed'] = $m[1];
                continue;
            }
            if (preg_match('/^#\s*Target Range:\s*(.+)$/i', $trimmed, $m)) {
                $meta['target'] = $m[1];
                continue;
            }
            if (preg_match('/^Nmap done:\s*(.+)$/i', $trimmed, $m)) {
                $meta['summary'] = $m[1];
                continue;
            }

            // Start of a discovered host block
            if (preg_match('/^Nmap scan report for\s+(.+)$/i', $trimmed, $m)) {
                if ($currentHost !== null) {
                    $hosts[] = $currentHost;
                }
                $currentHost = [
                    'host'    => $m[1],
                    'status'  => 'Up',
                    'ports'   => [],
                ];
                continue;
            }

            // Open port line, e.g.: "22/tcp open ssh OpenSSH 8.9p1 Ubuntu..."
            if ($currentHost !== null && preg_match('/^(\d+)\/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$/i', $trimmed, $m)) {
                $portNum = (int) $m[1];
                $proto   = strtolower($m[2]);
                $service = $m[3];
                $version = trim($m[4] ?? '');
                $risk    = classifyPort($portNum, $service, $riskCatalog);

                $currentHost['ports'][] = [
                    'port'    => $portNum . '/' . $proto,
                    'service' => $service,
                    'version' => $version,
                    'risk'    => $risk,
                ];
            }
        }

        if ($currentHost !== null) {
            $hosts[] = $currentHost;
        }
    }
}

// Compute overview metrics
$totalHosts  = count($hosts);
$totalPorts  = 0;
$highCount   = 0;
$mediumCount = 0;

foreach ($hosts as $h) {
    foreach ($h['ports'] as $p) {
        $totalPorts++;
        if ($p['risk']['level'] === 'high') {
            $highCount++;
        } elseif ($p['risk']['level'] === 'medium') {
            $mediumCount++;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="refresh" content="60">
    <title>Network Discovery &amp; Risk Dashboard</title>
    <style>
        :root {
            --bg: #f8fafc;
            --card: #ffffff;
            --border: #e2e8f0;
            --text: #0f172a;
            --muted: #475569;
            --high-bg: #fef2f2;
            --high-border: #ef4444;
            --high-text: #991b1b;
            --med-bg: #fffbeb;
            --med-border: #f59e0b;
            --med-text: #92400e;
            --low-bg: #f0fdf4;
            --low-border: #22c55e;
            --low-text: #166534;
        }
        * { box-sizing: border-box; }
        body {
            margin: 0;
            padding: 2rem 1.25rem;
            font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: var(--bg);
            color: var(--text);
            line-height: 1.5;
        }
        .container { max-width: 1080px; margin: 0 auto; }
        header {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: flex-start;
            gap: 1rem;
            margin-bottom: 1.5rem;
        }
        h1 { margin: 0; font-size: 1.6rem; }
        .subtitle { color: var(--muted); font-size: 0.92rem; margin-top: 0.25rem; }
        .meta-box {
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 0.75rem 1rem;
            font-size: 0.85rem;
            color: var(--muted);
        }
        .meta-box strong { color: var(--text); }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-bottom: 1.5rem;
        }
        .stat-card {
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1rem 1.25rem;
        }
        .stat-label { font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
        .stat-value { font-size: 1.8rem; font-weight: 700; margin-top: 0.25rem; }
        .stat-high { border-left: 4px solid var(--high-border); }
        .stat-med  { border-left: 4px solid var(--med-border); }
        .table-card {
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 8px;
            overflow-x: auto;
        }
        table { width: 100%; border-collapse: collapse; text-align: left; }
        th, td { padding: 0.85rem 1rem; border-bottom: 1px solid var(--border); vertical-align: top; }
        th { background: #f1f5f9; font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
        tr.row-high { background: var(--high-bg); }
        tr.row-medium { background: var(--med-bg); }
        .badge {
            display: inline-block;
            padding: 0.2rem 0.6rem;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
        }
        .badge-high { background: #fee2e2; color: var(--high-text); border: 1px solid #fca5a5; }
        .badge-medium { background: #fef3c7; color: var(--med-text); border: 1px solid #fcd34d; }
        .badge-low { background: #dcfce7; color: var(--low-text); border: 1px solid #86efac; }
        .badge-none { background: #f1f5f9; color: var(--muted); border: 1px solid #cbd5e1; }
        .reason { font-size: 0.85rem; color: var(--muted); margin-top: 0.2rem; }
        .error-banner {
            background: var(--high-bg);
            border: 1px solid var(--high-border);
            color: var(--high-text);
            padding: 1rem 1.25rem;
            border-radius: 8px;
            margin-bottom: 1.5rem;
        }
        .legend {
            margin-top: 1.25rem;
            font-size: 0.85rem;
            color: var(--muted);
            display: flex;
            flex-wrap: wrap;
            gap: 1.25rem;
        }
        code { background: #e2e8f0; padding: 0.1rem 0.35rem; border-radius: 4px; font-size: 0.88em; }
    </style>
</head>
<body>
<div class="container">
    <header>
        <div>
            <h1>Network Asset Discovery Dashboard</h1>
            <div class="subtitle">Automated Nmap Sweep &amp; Exposed Port Risk Summary (Auto-refreshes every 60s)</div>
        </div>
        <div class="meta-box">
            <div><strong>Target Subnet:</strong> <?= e($meta['target']) ?></div>
            <div><strong>Scan Started:</strong> <?= e($meta['started']) ?></div>
            <div><strong>Scan Completed:</strong> <?= e($meta['completed']) ?></div>
        </div>
    </header>

    <?php if ($errorMsg !== null): ?>
        <div class="error-banner">
            <strong>Dashboard Status:</strong> <?= e($errorMsg) ?>
        </div>
    <?php else: ?>
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-label">Active Hosts Discovered</div>
                <div class="stat-value"><?= $totalHosts ?></div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Total Open Ports</div>
                <div class="stat-value"><?= $totalPorts ?></div>
            </div>
            <div class="stat-card stat-high">
                <div class="stat-label">High-Risk Exposures</div>
                <div class="stat-value"><?= $highCount ?></div>
            </div>
            <div class="stat-card stat-med">
                <div class="stat-label">Medium-Risk Exposures</div>
                <div class="stat-value"><?= $mediumCount ?></div>
            </div>
        </div>

        <div class="table-card">
            <table>
                <thead>
                    <tr>
                        <th>Host / IP Address</th>
                        <th>Open Port</th>
                        <th>Detected Service &amp; Version</th>
                        <th>Security Risk Assessment</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($hosts)): ?>
                        <tr>
                            <td colspan="4">No active hosts returned in the latest scan. Verify target subnet in <code>network_scan.sh</code>.</td>
                        </tr>
                    <?php else: ?>
                        <?php foreach ($hosts as $host): ?>
                            <?php if (empty($host['ports'])): ?>
                                <tr>
                                    <td><strong><?= e($host['host']) ?></strong></td>
                                    <td><code>None</code></td>
                                    <td>All scanned ports closed / filtered</td>
                                    <td><span class="badge badge-none">No Open Ports</span></td>
                                </tr>
                            <?php else: ?>
                                <?php foreach ($host['ports'] as $idx => $portInfo): ?>
                                    <?php $lvl = $portInfo['risk']['level']; ?>
                                    <tr class="row-<?= e($lvl) ?>">
                                        <td>
                                            <?php if ($idx === 0): ?>
                                                <strong><?= e($host['host']) ?></strong>
                                            <?php else: ?>
                                                <span style="color: var(--muted);">&#8627; <?= e($host['host']) ?></span>
                                            <?php endif; ?>
                                        </td>
                                        <td><code><?= e($portInfo['port']) ?></code></td>
                                        <td>
                                            <strong><?= e($portInfo['service']) ?></strong>
                                            <?php if ($portInfo['version'] !== ''): ?>
                                                <div class="reason"><?= e($portInfo['version']) ?></div>
                                            <?php endif; ?>
                                        </td>
                                        <td>
                                            <span class="badge badge-<?= e($lvl) ?>"><?= e($portInfo['risk']['label']) ?></span>
                                            <div class="reason"><?= e($portInfo['risk']['reason']) ?></div>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>

        <div class="legend">
            <span><span class="badge badge-high">High Risk</span> Cleartext protocols, SMB/RDP, or exposed databases (21, 23, 139/445, 3306, 3389, etc.)</span>
            <span><span class="badge badge-medium">Medium Risk</span> Admin/unencrypted web services requiring hardening (22, 25, 53, 80, 8080)</span>
            <span><span class="badge badge-low">Low / Review</span> Encrypted or custom ports — verify necessity</span>
        </div>
        <?php if ($meta['summary'] !== ''): ?>
            <p class="subtitle" style="margin-top: 0.75rem;">Nmap Summary: <?= e($meta['summary']) ?></p>
        <?php endif; ?>
    <?php endif; ?>
</div>
</body>
</html>
