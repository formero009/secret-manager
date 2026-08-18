$ErrorActionPreference = "Stop"

$workDir = Join-Path $env:RUNNER_TEMP ("sm-pm2-" + [Guid]::NewGuid().ToString("N"))
$pm2Home = Join-Path $workDir "sm-home"
$knownHosts = Join-Path $workDir "ssh\known_hosts"
$fakeBin = Join-Path $workDir "fake-openssh"
$remoteRoot = Join-Path $workDir "remote-root"
$oldSmHome = $env:SM_HOME
$oldKnownHosts = $env:SM_KNOWN_HOSTS
$oldPassword = $env:SM_PASSWORD
$oldNoDaemon = $env:SM_NO_DAEMON
$oldPath = $env:Path
$oldFakeRemoteRoot = $env:SM_FAKE_REMOTE_ROOT
$oldFakeSshStdout = $env:SM_FAKE_SSH_STDOUT
$httpJob = $null

New-Item -ItemType Directory -Force -Path $pm2Home, (Split-Path -Parent $knownHosts), $fakeBin, $remoteRoot | Out-Null

function Invoke-Sm {
    param(
        [Parameter(Mandatory = $true)]
        [string[]] $Arguments,
        [string] $InputText
    )

    if ($null -ne $InputText) {
        $output = $InputText | & cargo run --quiet -p sm -- @Arguments 2>&1 | Out-String
    } else {
        $output = & cargo run --quiet -p sm -- @Arguments 2>&1 | Out-String
    }
    if ($LASTEXITCODE -ne 0) {
        throw ("sm command failed: " + ($Arguments -join " "))
    }
    return $output
}

function Invoke-Mcp {
    param(
        [Parameter(Mandatory = $true)]
        [object[]] $Requests
    )

    $lines = $Requests | ForEach-Object {
        $_ | ConvertTo-Json -Compress -Depth 12
    }
    $inputText = ($lines -join [Environment]::NewLine) + [Environment]::NewLine
    $output = $inputText | & cargo run --quiet -p sm -- mcp 2>$null | Out-String
    if ($LASTEXITCODE -ne 0) {
        throw "MCP acceptance request failed"
    }
    return $output
}

try {
    $rustc = (Get-Command rustc -ErrorAction Stop).Source
    $fakeSsh = Join-Path $fakeBin "ssh.exe"
    $fakeScp = Join-Path $fakeBin "scp.exe"
    & $rustc --edition=2021 (Join-Path $PSScriptRoot "windows-fake-openssh.rs") -O -o $fakeSsh
    if ($LASTEXITCODE -ne 0) {
        throw "could not compile the Windows OpenSSH fixture"
    }
    Copy-Item -LiteralPath $fakeSsh -Destination $fakeScp -Force

    $env:Path = $fakeBin + ";" + $oldPath
    $env:SM_FAKE_REMOTE_ROOT = $remoteRoot
    $env:SM_FAKE_SSH_STDOUT = "windows-ssh-fixture-ok`n"
    $env:SM_HOME = $pm2Home
    $env:SM_KNOWN_HOSTS = $knownHosts
    $env:SM_NO_DAEMON = "1"

    $httpPort = Get-Random -Minimum 39000 -Maximum 39999
    $httpJob = Start-Job -ArgumentList $httpPort -ScriptBlock {
        param([int] $Port)

        $listener = [System.Net.Sockets.TcpListener]::new(
            [System.Net.IPAddress]::Loopback,
            $Port
        )
        $listener.Start()
        try {
            while ($true) {
                $client = $listener.AcceptTcpClient()
                try {
                    $stream = $client.GetStream()
                    $reader = [System.IO.StreamReader]::new($stream)
                    $null = $reader.ReadLine()
                    $authPresent = $false
                    $line = $reader.ReadLine()
                    while ($null -ne $line -and $line -ne "") {
                        if ($line.StartsWith("Authorization: Bearer ", [System.StringComparison]::OrdinalIgnoreCase)) {
                            $authPresent = $true
                        }
                        $line = $reader.ReadLine()
                    }
                    $bodyText = if ($authPresent) {
                        "windows-http-auth-ok`n"
                    } else {
                        "windows-http-fixture-ok`n"
                    }
                    $body = [System.Text.Encoding]::UTF8.GetBytes($bodyText)
                    $header = "HTTP/1.1 200 OK`r`nContent-Length: $($body.Length)`r`nContent-Type: text/plain`r`nConnection: close`r`n`r`n"
                    $headerBytes = [System.Text.Encoding]::ASCII.GetBytes($header)
                    $stream.Write($headerBytes, 0, $headerBytes.Length)
                    $stream.Write($body, 0, $body.Length)
                    $stream.Flush()
                } catch {
                    # Readiness probes may close before consuming the response.
                    $null = $_
                } finally {
                    $client.Dispose()
                }
            }
        } finally {
            $listener.Stop()
        }
    }
    $httpUrl = "http://127.0.0.1:$httpPort/fixture"
    $httpReady = $false
    for ($i = 0; $i -lt 50; $i++) {
        try {
            $probe = [System.Net.Sockets.TcpClient]::new()
            $probe.Connect("127.0.0.1", $httpPort)
            $probe.Dispose()
            $httpReady = $true
            break
        } catch {
            Start-Sleep -Milliseconds 100
        }
    }
    if (-not $httpReady) {
        throw "Windows HTTP fixture did not become ready"
    }

    # Capture init output because it contains a one-time recovery key; never
    # write that output to the CI log.
    $vaultPassword = "pm2-password-fixture"
    $null = Invoke-Sm -Arguments @("init") -InputText ($vaultPassword + [Environment]::NewLine)
    $setInput = "pm2-windows-secret-fixture" + [Environment]::NewLine
    $null = Invoke-Sm -Arguments @("set", "api/windows", "--kind", "token") -InputText $setInput

    $sshPassword = "pm2-ssh-password-fixture"
    $sshPrivateKey = @"
-----BEGIN OPENSSH PRIVATE KEY-----
PM2-WINDOWS-FIXTURE-KEY
-----END OPENSSH PRIVATE KEY-----
"@
    $null = Invoke-Sm -Arguments @("set", "ssh/windows-password", "--kind", "password") `
        -InputText ($sshPassword + [Environment]::NewLine)
    $null = Invoke-Sm -Arguments @("set", "ssh/windows-key", "--kind", "private_key") `
        -InputText ($sshPrivateKey + [Environment]::NewLine)

    Remove-Item Env:SM_NO_DAEMON -ErrorAction SilentlyContinue
    $null = Invoke-Sm -Arguments @("daemon", "start")
    $status = Invoke-Sm -Arguments @("daemon", "status")
    if ($status -notmatch "(?m)^alive: true$") {
        throw "Windows daemon did not become live"
    }

    $null = Invoke-Sm -Arguments @("unlock") -InputText ($vaultPassword + [Environment]::NewLine)
    $humanGet = Invoke-Sm -Arguments @("get", "api/windows")
    if ($humanGet -notmatch "pm2-windows-secret-fixture") {
        throw "human secret.get did not return the fixture value"
    }
    $humanGet = $null
    $runOutput = Invoke-Sm -Arguments @(
        "run", "--with", "api/windows=PM2_TOKEN", "--",
        "cmd.exe", "/C", "echo %PM2_TOKEN%"
    )
    if ($runOutput -notmatch "\*\*\*REDACTED\*\*\*") {
        throw "run output was not redacted"
    }
    if ($runOutput -match "pm2-windows-secret-fixture") {
        throw "run output contained the fixture secret"
    }

    $null = Invoke-Sm -Arguments @(
        "profile", "set", "win-config", "--action", "config",
        "--data", '{"endpoint":"https://fixture.invalid","auth":{"$secret":"api/windows"}}'
    )
    $profileOutput = Invoke-Sm -Arguments @("profile", "get", "win-config", "--json")
    if ($profileOutput -match "pm2-windows-secret-fixture") {
        throw "config profile expanded a secret"
    }

    $httpOutput = Invoke-Sm -Arguments @(
        "http", "--url", $httpUrl,
        "--header", "Authorization: Bearer {{secret:api/windows}}",
        "--json"
    )
    if ($httpOutput -notmatch '"status"\s*:\s*200' -or $httpOutput -notmatch "windows-http-auth-ok") {
        throw "Windows HTTP fixture did not receive the expanded secret"
    }
    if ($httpOutput -match "pm2-windows-secret-fixture") {
        throw "HTTP response contained the fixture secret"
    }

    $null = Invoke-Sm -Arguments @(
        "profile", "set", "win-direct", "--host", "target.fixture", "--port", "22",
        "--user", "target", "--auth-type", "private_key", "--secret", "ssh/windows-key"
    )
    $null = Invoke-Sm -Arguments @(
        "profile", "set", "win-jump", "--host", "target.fixture", "--port", "22",
        "--user", "target", "--auth-type", "private_key", "--secret", "ssh/windows-key",
        "--jump", "host=jump.fixture,port=22,user=jump,auth-type=password,secret=ssh/windows-password"
    )

    $sshDirectOutput = Invoke-Sm -Arguments @("ssh", "win-direct", "--", "echo", "fixture")
    $sshJumpOutput = Invoke-Sm -Arguments @("ssh", "win-jump", "--", "echo", "fixture")
    foreach ($sshOutput in @($sshDirectOutput, $sshJumpOutput)) {
        if ($sshOutput -notmatch "windows-ssh-fixture-ok") {
            throw "Windows OpenSSH fixture did not complete the remote command"
        }
        if ($sshOutput -match "pm2-ssh-password-fixture|BEGIN OPENSSH PRIVATE KEY") {
            throw "SSH output contained fixture authentication material"
        }
    }

    $putDirect = Join-Path $workDir "put-direct.bin"
    $putJump = Join-Path $workDir "put-jump.bin"
    [IO.File]::WriteAllBytes($putDirect, [byte[]](0..255))
    [IO.File]::WriteAllBytes($putJump, [byte[]](1..128))

    $transferDirectOutput = Invoke-Sm -Arguments @(
        "transfer", "put", "--profile", "win-direct", "--local", $putDirect,
        "--remote", "fixtures/direct.bin", "--json"
    )
    $transferJumpOutput = Invoke-Sm -Arguments @(
        "transfer", "put", "--profile", "win-jump", "--local", $putJump,
        "--remote", "fixtures/jump.bin", "--json"
    )
    foreach ($transferOutput in @($transferDirectOutput, $transferJumpOutput)) {
        if ($transferOutput -match "pm2-ssh-password-fixture|BEGIN OPENSSH PRIVATE KEY") {
            throw "transfer response contained authentication material"
        }
        if ($transferOutput -match "WINDOWS_TRANSFER_BODY_SENTINEL") {
            throw "transfer response contained file content"
        }
    }

    $remoteDirect = Join-Path $remoteRoot "fixtures\direct.bin"
    $remoteJump = Join-Path $remoteRoot "fixtures\jump.bin"
    $transferChecks = @(
        [PSCustomObject]@{ LocalPath = $putDirect; RemotePath = $remoteDirect },
        [PSCustomObject]@{ LocalPath = $putJump; RemotePath = $remoteJump }
    )
    foreach ($pair in $transferChecks) {
        if (-not (Test-Path -LiteralPath $pair.RemotePath)) {
            throw "fake SCP did not publish the transferred file"
        }
        $localHash = (Get-FileHash -LiteralPath $pair.LocalPath -Algorithm SHA256).Hash
        $remoteHash = (Get-FileHash -LiteralPath $pair.RemotePath -Algorithm SHA256).Hash
        if ((Get-Item -LiteralPath $pair.LocalPath).Length -ne (Get-Item -LiteralPath $pair.RemotePath).Length -or $localHash -ne $remoteHash) {
            throw "Windows transfer put changed file size or SHA-256"
        }
    }

    $remoteGet = Join-Path $remoteRoot "fixtures\get.bin"
    $getDirect = Join-Path $workDir "get-direct.bin"
    [IO.File]::WriteAllText($remoteGet, "WINDOWS_TRANSFER_BODY_SENTINEL")
    $getOutput = Invoke-Sm -Arguments @(
        "transfer", "get", "--profile", "win-direct", "--local", $getDirect,
        "--remote", "fixtures/get.bin", "--json"
    )
    if ($getOutput -match "WINDOWS_TRANSFER_BODY_SENTINEL|pm2-ssh-password-fixture|BEGIN OPENSSH PRIVATE KEY") {
        throw "transfer get response contained file or authentication material"
    }
    if ((Get-FileHash -LiteralPath $remoteGet -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $getDirect -Algorithm SHA256).Hash) {
        throw "Windows transfer get changed file content"
    }

    $mcpInput = @'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"windows-fixture","version":"1"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
'@
    $mcpOutput = $mcpInput | & cargo run --quiet -p sm -- mcp 2>$null | Out-String
    if ($LASTEXITCODE -ne 0 -or $mcpOutput -notmatch "use_transfer") {
        throw "MCP capability probe failed"
    }
    if ($mcpOutput -match "pm2-windows-secret-fixture") {
        throw "MCP output contained the fixture secret"
    }

    $agentPut = Join-Path $workDir "agent-put.bin"
    $agentGet = Join-Path $workDir "agent-get.bin"
    [IO.File]::WriteAllText($agentPut, "WINDOWS_AGENT_TRANSFER_BODY_SENTINEL")
    [IO.File]::WriteAllText((Join-Path $remoteRoot "fixtures\agent-get.bin"), "WINDOWS_AGENT_GET_BODY_SENTINEL")
    $mcpRequests = @(
        @{
            jsonrpc = "2.0"; id = 1; method = "initialize";
            params = @{ protocolVersion = "2024-11-05"; capabilities = @{}; clientInfo = @{ name = "windows-fixture"; version = "1" } }
        },
        @{ jsonrpc = "2.0"; id = 2; method = "tools/list"; params = @{} },
        @{ jsonrpc = "2.0"; id = 3; method = "tools/call"; params = @{ name = "profile_list"; arguments = @{ action = "ssh" } } },
        @{ jsonrpc = "2.0"; id = 4; method = "tools/call"; params = @{ name = "secret_get"; arguments = @{ name = "api/windows" } } },
        @{ jsonrpc = "2.0"; id = 5; method = "tools/call"; params = @{ name = "use_ssh"; arguments = @{ profile = "win-direct"; command = @("echo", "fixture") } } },
        @{ jsonrpc = "2.0"; id = 6; method = "tools/call"; params = @{ name = "use_transfer"; arguments = @{ direction = "put"; profile = "win-direct"; local_path = $agentPut; remote_path = "fixtures/agent-put.bin"; recursive = $false } } },
        @{ jsonrpc = "2.0"; id = 7; method = "tools/call"; params = @{ name = "use_transfer"; arguments = @{ direction = "get"; profile = "win-jump"; local_path = $agentGet; remote_path = "fixtures/agent-get.bin"; recursive = $false } } },
        @{ jsonrpc = "2.0"; id = 8; method = "tools/call"; params = @{ name = "use_run"; arguments = @{ argv = @("cmd.exe", "/C", "echo", "fixture"); with = @() } } },
        @{ jsonrpc = "2.0"; id = 9; method = "tools/call"; params = @{ name = "use_http"; arguments = @{ url = $httpUrl; headers = @{ Authorization = "Bearer {{secret:api/windows}}" } } } },
        @{ jsonrpc = "2.0"; id = 10; method = "tools/call"; params = @{ name = "use_http"; arguments = @{ url = "https://fixture.invalid" } } }
    )
    $mcpOutput = Invoke-Mcp -Requests $mcpRequests
    if ($mcpOutput -notmatch "use_transfer" -or $mcpOutput -notmatch "secret_get is not available") {
        throw "MCP principal or transfer capability check failed"
    }
    if ($mcpOutput -notmatch "policy_denied" -or $mcpOutput -notmatch "windows-http-auth-ok") {
        throw "MCP policy/permission negative checks did not fail as expected"
    }
    if ($mcpOutput -match "WINDOWS_AGENT_TRANSFER_BODY_SENTINEL|WINDOWS_AGENT_GET_BODY_SENTINEL|pm2-windows-secret-fixture|pm2-ssh-password-fixture|BEGIN OPENSSH PRIVATE KEY") {
        throw "MCP response contained file content or authentication material"
    }
    $remoteAgentPut = Join-Path $remoteRoot "fixtures\agent-put.bin"
    if ((Get-FileHash -LiteralPath $agentPut -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $remoteAgentPut -Algorithm SHA256).Hash) {
        throw "Agent transfer put did not preserve file content"
    }
    if ((Get-Content -LiteralPath $agentGet -Raw) -ne "WINDOWS_AGENT_GET_BODY_SENTINEL") {
        throw "Agent transfer get did not preserve file content"
    }

    $oversized = Join-Path $workDir "oversized.bin"
    $oversizedStream = [IO.File]::Open($oversized, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $oversizedStream.SetLength(104857601)
    $oversizedStream.Dispose()
    $oversizeOutput = Invoke-Mcp -Requests @(
        @{
            jsonrpc = "2.0"; id = 1; method = "initialize";
            params = @{ protocolVersion = "2024-11-05"; capabilities = @{}; clientInfo = @{ name = "windows-fixture"; version = "1" } }
        },
        @{ jsonrpc = "2.0"; id = 2; method = "tools/call"; params = @{ name = "use_transfer"; arguments = @{ direction = "put"; profile = "win-direct"; local_path = $oversized; remote_path = "fixtures/oversized.bin"; recursive = $false } } }
    )
    if ($oversizeOutput -notmatch "exceeds allowed maximum|policy_denied") {
        throw "Agent transfer over-size policy was not enforced"
    }

    $auditOutput = Invoke-Sm -Arguments @("audit", "--json", "-n", "20")
    if ($auditOutput -match "pm2-windows-secret-fixture|pm2-ssh-password-fixture|BEGIN OPENSSH PRIVATE KEY|WINDOWS_TRANSFER_BODY_SENTINEL|WINDOWS_AGENT_GET_BODY_SENTINEL") {
        throw "audit output contained the fixture secret"
    }

    # HTTP action behavior, protected DACL/reparse checks and pipe identity
    # negatives are also exercised by the Windows cargo test suite. This
    # entrypoint adds the daemon/RPC/MCP and fake OpenSSH end-to-end path.
    $null = Invoke-Sm -Arguments @("daemon", "stop")
} finally {
    try {
        if (Test-Path (Join-Path $pm2Home "runtime\smd.pid")) {
            & cargo run --quiet -p sm -- daemon stop *> $null
        }
    } catch {
        # The test process may already have stopped the daemon.
    }

    if ($null -ne $httpJob) {
        Stop-Job -Job $httpJob -ErrorAction SilentlyContinue
        Remove-Job -Job $httpJob -Force -ErrorAction SilentlyContinue
    }

    if ($null -eq $oldSmHome) {
        Remove-Item Env:SM_HOME -ErrorAction SilentlyContinue
    } else {
        $env:SM_HOME = $oldSmHome
    }
    if ($null -eq $oldKnownHosts) {
        Remove-Item Env:SM_KNOWN_HOSTS -ErrorAction SilentlyContinue
    } else {
        $env:SM_KNOWN_HOSTS = $oldKnownHosts
    }
    if ($null -eq $oldPassword) {
        Remove-Item Env:SM_PASSWORD -ErrorAction SilentlyContinue
    } else {
        $env:SM_PASSWORD = $oldPassword
    }
    if ($null -eq $oldNoDaemon) {
        Remove-Item Env:SM_NO_DAEMON -ErrorAction SilentlyContinue
    } else {
        $env:SM_NO_DAEMON = $oldNoDaemon
    }
    if ($null -eq $oldPath) {
        Remove-Item Env:Path -ErrorAction SilentlyContinue
    } else {
        $env:Path = $oldPath
    }
    if ($null -eq $oldFakeRemoteRoot) {
        Remove-Item Env:SM_FAKE_REMOTE_ROOT -ErrorAction SilentlyContinue
    } else {
        $env:SM_FAKE_REMOTE_ROOT = $oldFakeRemoteRoot
    }
    if ($null -eq $oldFakeSshStdout) {
        Remove-Item Env:SM_FAKE_SSH_STDOUT -ErrorAction SilentlyContinue
    } else {
        $env:SM_FAKE_SSH_STDOUT = $oldFakeSshStdout
    }
    Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
}
