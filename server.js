const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawn } = require('child_process');

const PORT = Number(process.env.PORT || 8080);
const ROOT_DIR = __dirname;
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
const STATE_PATH = path.join(ROOT_DIR, 'state', 'workspace.json');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon'
};

function getLanIp() {
  const nets = os.networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name] || []) {
      if (net.family === 'IPv4' && !net.internal && !net.address.startsWith('169.254.')) {
        return net.address;
      }
    }
  }
  return '127.0.0.1';
}

function readState() {
  try {
    return JSON.parse(fs.readFileSync(STATE_PATH, 'utf8'));
  } catch (err) {
    return { title: 'Windows Background Playground', error: err.message, sections: [], scratchpad: [] };
  }
}

function writeState(data) {
  data.updatedAt = new Date().toISOString();
  fs.writeFileSync(STATE_PATH, JSON.stringify(data, null, 2));
}

// --- Live Windows Network Telemetry (zero external deps) ---
const sseClients = new Set();
let latestTelemetry = {
  ts: Date.now(),
  rxBps: 0,
  txBps: 0,
  activeConns: 0,
  connDelta: 0,
  source: 'starting'
};

function broadcastTelemetry(payload) {
  latestTelemetry = payload;
  const msg = `data: ${JSON.stringify(payload)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(msg);
    } catch {
      sseClients.delete(res);
    }
  }
}

function startWindowsNetworkSampler() {
  const psScript = `
$ErrorActionPreference = 'SilentlyContinue'
$prevRx = 0L
$prevTx = 0L
$prevConns = 0
$prevTime = [DateTime]::UtcNow
$first = $true
$tick = 0
$cachedAdapter = 'Ethernet'
$cachedApps = @()
$prevConnKeys = @{}

function Get-PortCategory([int]$p) {
  switch ($p) {
    443 { return 'HTTPS' }
    80  { return 'HTTP' }
    53  { return 'DNS' }
    22  { return 'SSH' }
    3389 { return 'RDP' }
    8080 { return 'Local Dev' }
    3000 { return 'Local Dev' }
    5173 { return 'Local Dev' }
    default {
      if ($p -ge 27000 -and $p -le 27100) { return 'Gaming' }
      if ($p -ge 50000 -and $p -le 50100) { return 'Voice/RTC' }
      return "TCP:$p"
    }
  }
}

function Get-Scope([string]$ip) {
  if (-not $ip -or $ip -eq '127.0.0.1' -or $ip -eq '::1') { return 'Loopback' }
  if ($ip -like '192.168.*' -or $ip -like '10.*' -or $ip -like 'fe80:*' -or $ip -match '^172\\.(1[6-9]|2[0-9]|3[0-1])\\.') { return 'LAN' }
  return 'WAN'
}

while ($true) {
  $rx = 0L
  $tx = 0L
  $upNames = @()
  $nics = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
  foreach ($nic in $nics) {
    if ($nic.OperationalStatus -eq 'Up' -and $nic.NetworkInterfaceType -ne 'Loopback' -and $nic.NetworkInterfaceType -ne 'Tunnel') {
      $stats = $nic.GetIPv4Statistics()
      $rx += $stats.BytesReceived
      $tx += $stats.BytesSent
      $upNames += $nic.Name
    }
  }
  if ($upNames.Count -gt 0) { $cachedAdapter = $upNames[0] }

  $conns = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpConnections().Length
  $newEvents = @()

  if ($tick % 3 -eq 0) {
    $procMap = @{}
    foreach ($p in [System.Diagnostics.Process]::GetProcesses()) {
      $procMap[$p.Id] = $p.ProcessName
    }
    $tcpList = Get-NetTCPConnection -State Established,SynSent
    $appBuckets = @{}
    $curKeys = @{}
    foreach ($c in $tcpList) {
      $scope = Get-Scope $c.RemoteAddress
      if ($scope -eq 'Loopback') { continue }
      $appName = $procMap[[int]$c.OwningProcess]
      if (-not $appName) { $appName = "pid:$($c.OwningProcess)" }
      $cat = Get-PortCategory ([int]$c.RemotePort)
      $key = "$appName|$($c.RemoteAddress)|$($c.RemotePort)"
      $curKeys[$key] = $true
      if (-not $first -and -not $prevConnKeys.ContainsKey($key) -and $newEvents.Count -lt 4) {
        $newEvents += "$appName -> $cat ($scope)"
      }
      if (-not $appBuckets.ContainsKey($appName)) {
        $appBuckets[$appName] = @{ app = $appName; count = 0; cats = @{}; scopes = @{} }
      }
      $appBuckets[$appName].count += 1
      $appBuckets[$appName].cats[$cat] = $true
      $appBuckets[$appName].scopes[$scope] = $true
    }
    $prevConnKeys = $curKeys
    $cachedApps = @($appBuckets.Values | Sort-Object { $_.count } -Descending | Select-Object -First 6 | ForEach-Object {
      @{
        app = $_.app
        count = $_.count
        categories = @($_.cats.Keys | Select-Object -First 3)
        scopes = @($_.scopes.Keys)
      }
    })
  }

  $now = [DateTime]::UtcNow
  $dt = ($now - $prevTime).TotalSeconds
  if (-not $first -and $dt -gt 0.05) {
    $rxBps = [Math]::Max(0, [Math]::Round(($rx - $prevRx) / $dt))
    $txBps = [Math]::Max(0, [Math]::Round(($tx - $prevTx) / $dt))
    $connDelta = $conns - $prevConns
    $out = @{
      ts = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
      rxBps = $rxBps
      txBps = $txBps
      activeConns = $conns
      connDelta = $connDelta
      adapter = $cachedAdapter
      topApps = $cachedApps
      newEvents = $newEvents
      source = $cachedAdapter
    } | ConvertTo-Json -Depth 4 -Compress
    [Console]::Out.WriteLine($out)
    [Console]::Out.Flush()
  }
  $prevRx = $rx
  $prevTx = $tx
  $prevConns = $conns
  $prevTime = $now
  $first = $false
  $tick += 1
  Start-Sleep -Milliseconds 400
}
`;

  const child = spawn('powershell.exe', [
    '-NoProfile',
    '-NonInteractive',
    '-ExecutionPolicy', 'Bypass',
    '-Command', psScript
  ], { windowsHide: true });

  let buf = '';
  child.stdout.on('data', chunk => {
    buf += chunk.toString('utf8');
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      try {
        broadcastTelemetry(JSON.parse(line));
      } catch {
        // ignore partial/non-JSON lines
      }
    }
  });

  child.on('exit', () => {
    setTimeout(startWindowsNetworkSampler, 3000);
  });

  process.on('exit', () => {
    try { child.kill(); } catch {}
  });
}

startWindowsNetworkSampler();

const server = http.createServer((req, res) => {
  const urlPath = (req.url || '/').split('?')[0];

  if (urlPath === '/api/ping') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, lanIp: getLanIp(), port: PORT, time: new Date().toISOString() }));
  }

  if (urlPath === '/api/state' && req.method === 'GET') {
    const state = readState();
    state._meta = { lanIp: getLanIp(), port: PORT };
    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    return res.end(JSON.stringify(state));
  }

  if (urlPath === '/api/network' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    return res.end(JSON.stringify(latestTelemetry));
  }

  if (urlPath === '/api/network/stream' && req.method === 'GET') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      'Connection': 'keep-alive'
    });
    res.write(`data: ${JSON.stringify(latestTelemetry)}\n\n`);
    sseClients.add(res);
    req.on('close', () => sseClients.delete(res));
    return;
  }

  if (urlPath === '/api/network/pulse' && req.method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        const { rxBps = 0, txBps = 0, connDelta = 0 } = JSON.parse(body || '{}');
        broadcastTelemetry({
          ts: Date.now(),
          rxBps: Number(rxBps) || 0,
          txBps: Number(txBps) || 0,
          activeConns: latestTelemetry.activeConns || 0,
          connDelta: Number(connDelta) || 0,
          source: 'synthetic-pulse'
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
    return;
  }

  if (urlPath === '/api/note' && req.method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        const { text } = JSON.parse(body || '{}');
        if (!text || !text.trim()) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'Empty note' }));
        }
        const state = readState();
        state.scratchpad = state.scratchpad || [];
        state.scratchpad.unshift({
          text: text.trim(),
          at: new Date().toISOString(),
          from: req.socket.remoteAddress || 'unknown'
        });
        writeState(state);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, state }));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
    return;
  }

  const safeRel = path.normalize(urlPath === '/' ? '/index.html' : urlPath).replace(/^(\.\.[/\\])+/, '');
  const filePath = path.join(PUBLIC_DIR, safeRel);

  if (filePath.startsWith(PUBLIC_DIR) && fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Cache-Control': 'no-store'
    });
    return fs.createReadStream(filePath).pipe(res);
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not Found');
});

server.listen(PORT, '0.0.0.0', () => {
  const lanIp = getLanIp();
  console.log(`Windows Background Playground running:`);
  console.log(`  Local:   http://localhost:${PORT}`);
  console.log(`  Network: http://${lanIp}:${PORT}`);
});
