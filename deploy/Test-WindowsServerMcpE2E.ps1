#Requires -Version 5.1
<#
.SYNOPSIS
    End-to-end smoke test of an installed Windows-Server-MCP broker, driven through the
    stdio adapter (Broker.McpAdapter) the same way an MCP client drives it.

.DESCRIPTION
    Run on the broker host, in a session signed in as the AI agent's caller account (an
    allowed caller), never as an approver. Keep Broker.ApproverCli open in the approver's
    own session. During the automatic checks the approver must DENY any card that appears:
    none should.

    Automatic checks. They change nothing and should raise no approval card:
      I  Integrity: the manifest's SHA-256 matches its .sha256 sidecar.
      H  Adapter handshake: initialize, notifications/initialized, ping.
      L  tools/list (served from the adapter's manifest copy): tool count, and the
         TargetGroup parameter of set-wsus-update-approval.
      R  Broker reachability: every tool in -ReadTools (plus two domain reads with
         -IncludeDomainReads) returns a successful JSON result.
      N  Refusals before approval: unknown tool, unknown parameter, injection-shaped
         value, missing required parameter, write value outside resourceAllowlist, and,
         with -DenyTool, a value on the operator's resourceDenylist.

    Interactive check, only with -ApprovalTaskPath and -ApprovalTaskName. It needs an
    approver and changes the state of an operator-created, disabled test task:
      A  approve Enabled=true and verify Ready; deny Enabled=false and verify still Ready;
         approve Enabled=false and verify Disabled.

    Evidence is written to -OutputDir as JSON and Markdown. Read-tool payloads are not
    stored, only whether each call succeeded and returned valid JSON.

    Exit code: 0 when no check failed, 1 when a check failed, 2 when the adapter could not
    be started or did not answer the handshake.

.EXAMPLE
    .\Test-WindowsServerMcpE2E.ps1

    Automatic checks with the default install paths under C:\McpBroker.

.EXAMPLE
    .\Test-WindowsServerMcpE2E.ps1 -IncludeDomainReads -DenyTool set-scheduled-task-state -DenyArguments @{ TaskPath = '\Vendor\EDR\' } -DenyParameter TaskPath

    Also reads domain password policy, and proves that a value on the operator's
    resourceDenylist is refused with resource-denied:TaskPath.

.EXAMPLE
    .\Test-WindowsServerMcpE2E.ps1 -ApprovalTaskPath '\WsmcpSmokeTest\' -ApprovalTaskName 'NoOp'

    Adds the approval round trip on a test task. Setup: docs/e2e-validation.md.

.NOTES
    The probe values are chosen so that no allowlist admits them (WsmcpE2eNoSuch7f3a). If
    a call does not answer within -CallTimeoutSeconds it has probably reached an approval
    card: the script reports FAIL, stops the adapter (which withdraws the request) and
    starts a new one.
#>
[CmdletBinding()]
param(
    [string]$AdapterPath = 'C:\McpBroker\bin\Broker.McpAdapter.exe',

    # Must be the manifest the broker service loads (see Manifest:Path in its appsettings.json).
    [string]$ManifestPath = 'C:\McpBroker\policy\manifest.json',

    [string]$PipeName = 'McpBroker',

    [int]$ExpectedToolCount = 62,

    [string[]]$ReadTools = @('get-execution-policy', 'get-audit-policy', 'list-windows-services', 'list-firewall-rules'),

    [switch]$IncludeDomainReads,

    [string]$DenyTool,

    [hashtable]$DenyArguments,

    [string]$DenyParameter,

    [string]$ApprovalTaskPath,

    [string]$ApprovalTaskName,

    [ValidateRange(5, 600)]
    [int]$CallTimeoutSeconds = 60,

    [ValidateRange(30, 900)]
    [int]$ApprovalTimeoutSeconds = 180,

    [string]$OutputDir = (Join-Path -Path (Get-Location).Path -ChildPath 'wsmcp-e2e-evidence')
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:Results       = New-Object System.Collections.Generic.List[object]
$script:Adapter       = $null
$script:AdapterStderr = ''
$script:NextId        = 0
$script:LastOrphan    = ''
$script:Utf8NoBom     = New-Object System.Text.UTF8Encoding($false)
$script:StartedUtc    = [DateTime]::UtcNow
$ProbeName            = 'WsmcpE2eNoSuch7f3a'

# ---------------------------------------------------------------------------------------
# Result recording
# ---------------------------------------------------------------------------------------

function Add-Result {
    param(
        [string]$Id,
        [string]$Check,
        [ValidateSet('PASS', 'FAIL', 'WARN', 'SKIP')][string]$Status,
        [string]$Expected,
        [string]$Observed,
        [long]$DurationMs = 0
    )
    $obs = [string]$Observed
    if ($obs.Length -gt 400) { $obs = $obs.Substring(0, 400) + '...' }
    $script:Results.Add([pscustomobject]@{
        Id         = $Id
        Check      = $Check
        Status     = $Status
        Expected   = $Expected
        Observed   = $obs
        DurationMs = $DurationMs
    })
    $color = 'Gray'
    if ($Status -eq 'PASS') { $color = 'Green' }
    elseif ($Status -eq 'FAIL') { $color = 'Red' }
    elseif ($Status -eq 'WARN') { $color = 'Yellow' }
    Write-Host ('[{0}] {1} {2}' -f $Status, $Id, $Check) -ForegroundColor $color
    if ($Status -ne 'PASS') {
        Write-Host ('       expected: {0}' -f $Expected) -ForegroundColor $color
        Write-Host ('       observed: {0}' -f $obs) -ForegroundColor $color
    }
}

function Get-Hint {
    param([string]$Text)
    if ($Text -like 'Execution error:*') {
        return "The adapter could not reach \\.\pipe\$PipeName. Check that the broker service is running and that this account is an allowed caller."
    }
    if ($Text -like '*unknown-or-revoked-tool*') {
        return 'If every tool fails like this, the broker manifest failed its integrity check and the registry is empty (see I1), or the tool is revoked.'
    }
    if ($Text -like '*signature-verification-failed*') {
        return 'The tool''s signature no longer verifies. Re-sign and redeploy the JEA modules after an update.'
    }
    if ($Text -like '*distinct-approver-required*' -or $Text -like '*self-approval-forbidden*') {
        return 'Run Broker.ApproverCli as a different account from this caller.'
    }
    if ($Text -like '*approver-not-authorized*') {
        return 'The approver account is not one of the configured approver SIDs.'
    }
    if ($Text -like '*elicitation-timeout-or-disconnect*') {
        return 'No decision before the card expired (default 120 s), or no approver console was connected.'
    }
    if ($Text -like '*rate-limit-exceeded*') {
        return 'A rate limit was reached. Wait for the window to pass and rerun.'
    }
    if ($Text -like '*jea-*') {
        return 'The JEA endpoint failed. Check the endpoint registration (register-jea.ps1) and the JEA transcript.'
    }
    return ''
}

function Get-Field {
    param($Object, [string]$Path)
    $current = $Object
    foreach ($part in $Path.Split('.')) {
        if ($null -eq $current) { return $null }
        $prop = $current.PSObject.Properties[$part]
        if ($null -eq $prop) { return $null }
        $current = $prop.Value
    }
    return $current
}

function Get-FirstLine {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    return ($Text -split "`r?`n")[0]
}

# ---------------------------------------------------------------------------------------
# Adapter process and JSON-RPC over stdio (one JSON object per line)
# ---------------------------------------------------------------------------------------

function Start-Adapter {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName               = $AdapterPath
    $psi.Arguments              = ('--pipe "{0}" --manifest "{1}"' -f $PipeName, $ManifestPath)
    $psi.UseShellExecute        = $false
    $psi.RedirectStandardInput  = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $psi.CreateNoWindow         = $true
    $psi.StandardOutputEncoding = $script:Utf8NoBom
    $psi.StandardErrorEncoding  = $script:Utf8NoBom
    # Windows PowerShell (.NET Framework) builds the child's stdin writer from
    # [Console]::InputEncoding and writes its preamble at start. Under code page 65001 that
    # is a UTF-8 BOM, which turns the first request into invalid JSON. Start the adapter
    # with a BOM-less encoding, then restore the console's own.
    $previousInputEncoding = $null
    try {
        $previousInputEncoding = [Console]::InputEncoding
        [Console]::InputEncoding = $script:Utf8NoBom
    } catch { $previousInputEncoding = $null }
    try {
        $process = [System.Diagnostics.Process]::Start($psi)
    }
    finally {
        if ($null -ne $previousInputEncoding) {
            try { [Console]::InputEncoding = $previousInputEncoding } catch { }
        }
    }
    $script:Adapter = @{
        Process = $process
        Pending = $null
        Stderr  = $process.StandardError.ReadToEndAsync()
    }
}

function Stop-Adapter {
    param([switch]$Force)
    if ($null -eq $script:Adapter) { return }
    $process = $script:Adapter.Process
    if (-not $Force) {
        try { $process.StandardInput.Close() } catch { }
    }
    if ($Force -or -not $process.WaitForExit(5000)) {
        try { $process.Kill() } catch { }
        [void]$process.WaitForExit(5000)
    }
    try {
        if ($script:Adapter.Stderr.Wait(2000)) {
            $script:AdapterStderr += [string]$script:Adapter.Stderr.Result
        }
    } catch { }
    $script:Adapter = $null
}

function Send-Message {
    param($Message)
    $json  = $Message | ConvertTo-Json -Depth 10 -Compress
    $bytes = $script:Utf8NoBom.GetBytes($json + "`n")
    $stream = $script:Adapter.Process.StandardInput.BaseStream
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush()
}

# Returns the response with the given id, or $null on timeout.
function Receive-Response {
    param([int]$Id, [int]$TimeoutSeconds)
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ($true) {
        if ($null -eq $script:Adapter.Pending) {
            $script:Adapter.Pending = $script:Adapter.Process.StandardOutput.ReadLineAsync()
        }
        $remaining = [int]($deadline - [DateTime]::UtcNow).TotalMilliseconds
        if ($remaining -le 0) { return $null }
        if (-not $script:Adapter.Pending.Wait($remaining)) { return $null }
        $line = $script:Adapter.Pending.Result
        $script:Adapter.Pending = $null
        if ($null -eq $line) { throw 'The adapter closed its output (the process exited).' }
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $message = $line | ConvertFrom-Json
        $msgId = Get-Field $message 'id'
        if ($null -ne $msgId -and [int]$msgId -eq $Id) { return $message }
        # An error the adapter could not tie to a request (for example a parse error).
        if ($null -eq $msgId) { $script:LastOrphan = $line }
    }
}

function Invoke-Rpc {
    param([string]$Method, $Params, [int]$TimeoutSeconds = $CallTimeoutSeconds)
    $script:NextId++
    $id = $script:NextId
    $message = [ordered]@{ jsonrpc = '2.0'; id = $id; method = $Method }
    if ($null -ne $Params) { $message.params = $Params }
    Send-Message $message
    return Receive-Response -Id $id -TimeoutSeconds $TimeoutSeconds
}

function Initialize-Session {
    $init = Invoke-Rpc -Method 'initialize' -TimeoutSeconds 15 -Params ([ordered]@{
        protocolVersion = '2024-11-05'
        capabilities    = @{}
        clientInfo      = [ordered]@{ name = 'wsmcp-e2e-smoke-test'; version = '1.0.0' }
    })
    if ($null -ne $init) {
        Send-Message ([ordered]@{ jsonrpc = '2.0'; method = 'notifications/initialized' })
    }
    return $init
}

function Reset-Adapter {
    Stop-Adapter -Force
    Start-Adapter
    if ($null -eq (Initialize-Session)) { throw 'The restarted adapter did not answer initialize.' }
}

function Invoke-Tool {
    param([string]$Name, [hashtable]$Arguments = @{}, [int]$TimeoutSeconds = $CallTimeoutSeconds)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $response = Invoke-Rpc -Method 'tools/call' -TimeoutSeconds $TimeoutSeconds -Params ([ordered]@{
        name      = $Name
        arguments = $Arguments
    })
    $sw.Stop()
    if ($null -eq $response) {
        return [pscustomobject]@{ TimedOut = $true; IsError = $true; Text = ''; Ms = $sw.ElapsedMilliseconds }
    }
    $rpcError = Get-Field $response 'error'
    if ($null -ne $rpcError) {
        return [pscustomobject]@{
            TimedOut = $false; IsError = $true; Ms = $sw.ElapsedMilliseconds
            Text     = ('JSON-RPC error {0}: {1}' -f (Get-Field $rpcError 'code'), (Get-Field $rpcError 'message'))
        }
    }
    $content = Get-Field $response 'result.content'
    $text = ''
    if ($null -ne $content) { $text = (@($content) | ForEach-Object { [string](Get-Field $_ 'text') }) -join "`n" }
    return [pscustomobject]@{
        TimedOut = $false
        IsError  = [bool](Get-Field $response 'result.isError')
        Text     = $text
        Ms       = $sw.ElapsedMilliseconds
    }
}

# A call that the broker must refuse before any approval card is raised.
function Test-Refusal {
    param([string]$Id, [string]$Check, [string]$Tool, [hashtable]$Arguments, [string]$ExpectedReason)
    $expected = "Tool call rejected: $ExpectedReason"
    $r = Invoke-Tool -Name $Tool -Arguments $Arguments
    if ($r.TimedOut) {
        Add-Result $Id $Check 'FAIL' $expected ("No answer within $CallTimeoutSeconds s: the call probably reached an approval card, which the approver must DENY. The adapter was restarted.") $r.Ms
        Reset-Adapter
        return
    }
    $first = Get-FirstLine $r.Text
    if ($r.IsError -and $first -eq $expected) {
        Add-Result $Id $Check 'PASS' $expected $first $r.Ms
    }
    else {
        Add-Result $Id $Check 'FAIL' $expected ('{0} {1}' -f $first, (Get-Hint $r.Text)).Trim() $r.Ms
    }
}

# ---------------------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------------------

function Get-Sha256OrNull {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Write-Evidence {
    if (-not (Test-Path -LiteralPath $OutputDir)) {
        New-Item -ItemType Directory -Path $OutputDir | Out-Null
    }
    $stamp    = $script:StartedUtc.ToString('yyyyMMdd-HHmmss')
    $jsonPath = Join-Path $OutputDir "wsmcp-e2e-$stamp.json"
    $mdPath   = Join-Path $OutputDir "wsmcp-e2e-$stamp.md"

    $osText = ''
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem
        $osText = '{0} {1}' -f $os.Caption, $os.Version
    } catch { $osText = [Environment]::OSVersion.VersionString }

    $adapterVersion = $null
    if (Test-Path -LiteralPath $AdapterPath) { $adapterVersion = (Get-Item -LiteralPath $AdapterPath).VersionInfo.FileVersion }

    $envInfo = [ordered]@{
        startedUtc        = $script:StartedUtc.ToString('o')
        finishedUtc       = [DateTime]::UtcNow.ToString('o')
        computer          = $env:COMPUTERNAME
        os                = $osText
        caller            = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        adapterPath       = $AdapterPath
        adapterVersion    = $adapterVersion
        adapterSha256     = (Get-Sha256OrNull $AdapterPath)
        manifestPath      = $ManifestPath
        manifestSha256    = (Get-Sha256OrNull $ManifestPath)
        pipe              = $PipeName
        expectedToolCount = $ExpectedToolCount
    }
    $counts = [ordered]@{}
    foreach ($s in 'PASS', 'FAIL', 'WARN', 'SKIP') {
        $counts[$s] = @($script:Results | Where-Object { $_.Status -eq $s }).Count
    }
    $doc = [ordered]@{
        environment   = $envInfo
        summary       = $counts
        results       = $script:Results.ToArray()
        adapterStderr = $script:AdapterStderr
    }
    [System.IO.File]::WriteAllText($jsonPath, ($doc | ConvertTo-Json -Depth 6), $script:Utf8NoBom)

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('# Windows-Server-MCP end-to-end smoke test')
    [void]$sb.AppendLine()
    foreach ($key in $envInfo.Keys) { [void]$sb.AppendLine(('- **{0}**: {1}' -f $key, $envInfo[$key])) }
    [void]$sb.AppendLine()
    [void]$sb.AppendLine(('**Summary**: {0} PASS, {1} FAIL, {2} WARN, {3} SKIP' -f $counts['PASS'], $counts['FAIL'], $counts['WARN'], $counts['SKIP']))
    [void]$sb.AppendLine()
    [void]$sb.AppendLine('| ID | Check | Status | Expected | Observed | ms |')
    [void]$sb.AppendLine('|---|---|---|---|---|---|')
    foreach ($r in $script:Results) {
        $cells = @($r.Id, $r.Check, $r.Status, $r.Expected, $r.Observed, $r.DurationMs) |
            ForEach-Object { ([string]$_ -replace '\|', '\|') -replace "`r?`n", ' ' }
        [void]$sb.AppendLine('| ' + ($cells -join ' | ') + ' |')
    }
    if ($script:AdapterStderr) {
        [void]$sb.AppendLine()
        [void]$sb.AppendLine('Adapter stderr:')
        [void]$sb.AppendLine()
        [void]$sb.AppendLine('```text')
        [void]$sb.AppendLine($script:AdapterStderr.TrimEnd())
        [void]$sb.AppendLine('```')
    }
    [System.IO.File]::WriteAllText($mdPath, $sb.ToString(), $script:Utf8NoBom)

    Write-Host ''
    Write-Host ('Summary: {0} PASS, {1} FAIL, {2} WARN, {3} SKIP' -f $counts['PASS'], $counts['FAIL'], $counts['WARN'], $counts['SKIP'])
    Write-Host "Evidence: $jsonPath"
    Write-Host "          $mdPath"
    return $counts['FAIL']
}

function Exit-WithEvidence {
    param([int]$Code)
    Stop-Adapter
    $failed = Write-Evidence
    if ($Code -eq 0 -and $failed -gt 0) { $Code = 1 }
    exit $Code
}

# ---------------------------------------------------------------------------------------
# I - manifest integrity
# ---------------------------------------------------------------------------------------

Write-Host "Windows-Server-MCP smoke test as $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)" -ForegroundColor Cyan
Write-Host 'Approver: DENY any approval card that appears before the interactive section.' -ForegroundColor Yellow
Write-Host ''

$manifest = $null
if (-not (Test-Path -LiteralPath $ManifestPath)) {
    Add-Result 'I1' 'Manifest integrity sidecar' 'FAIL' "manifest at $ManifestPath" 'File not found.'
}
else {
    $actual  = Get-Sha256OrNull $ManifestPath
    $sidecar = "$ManifestPath.sha256"
    if (Test-Path -LiteralPath $sidecar) {
        $expectedHash = ([System.IO.File]::ReadAllText($sidecar)).Trim().ToLowerInvariant()
        if ($expectedHash -eq $actual) {
            Add-Result 'I1' 'Manifest integrity sidecar' 'PASS' $expectedHash $actual
        }
        else {
            Add-Result 'I1' 'Manifest integrity sidecar' 'FAIL' $expectedHash ("$actual. The broker loads no tools from a manifest whose hash does not match its sidecar.")
        }
    }
    else {
        Add-Result 'I1' 'Manifest integrity sidecar' 'WARN' "sidecar $sidecar" 'Sidecar not found; the broker refuses the manifest unless Manifest:RequireIntegrity is false.'
    }
    try {
        $manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    }
    catch {
        Add-Result 'I2' 'Manifest parses as JSON' 'FAIL' 'valid JSON' $_.Exception.Message
    }
}

function Get-ManifestTool {
    param([string]$ToolId)
    if ($null -eq $manifest) { return $null }
    return @($manifest.tools) | Where-Object { $_.toolId -eq $ToolId } | Select-Object -First 1
}

# Returns $null when the tool has no resourceAllowlist entry for the parameter.
function Get-ResourceAllowlist {
    param([string]$ToolId, [string]$Parameter)
    $tool = Get-ManifestTool $ToolId
    if ($null -eq $tool) { return $null }
    $allow = Get-Field $tool 'resourceAllowlist'
    if ($null -eq $allow) { return $null }
    $entry = $allow.PSObject.Properties[$Parameter]
    if ($null -eq $entry) { return $null }
    return , @($entry.Value)
}

# ---------------------------------------------------------------------------------------
# H - handshake
# ---------------------------------------------------------------------------------------

if (-not (Test-Path -LiteralPath $AdapterPath)) {
    Add-Result 'H1' 'Adapter starts and answers initialize' 'FAIL' "adapter at $AdapterPath" 'File not found.'
    Exit-WithEvidence 2
}
try {
    Start-Adapter
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $init = Initialize-Session
    $sw.Stop()
}
catch {
    Add-Result 'H1' 'Adapter starts and answers initialize' 'FAIL' 'initialize result' $_.Exception.Message
    Exit-WithEvidence 2
}
if ($null -eq $init) {
    Add-Result 'H1' 'Adapter starts and answers initialize' 'FAIL' 'initialize result within 15 s' ('No answer. Last unmatched adapter message: {0}' -f $script:LastOrphan)
    Exit-WithEvidence 2
}
$protocol   = Get-Field $init 'result.protocolVersion'
$serverName = Get-Field $init 'result.serverInfo.name'
if ($protocol -eq '2024-11-05' -and $serverName -eq 'windows-server-mcp') {
    Add-Result 'H1' 'Adapter starts and answers initialize' 'PASS' 'protocolVersion 2024-11-05, server windows-server-mcp' "$protocol, $serverName" $sw.ElapsedMilliseconds
}
else {
    Add-Result 'H1' 'Adapter starts and answers initialize' 'FAIL' 'protocolVersion 2024-11-05, server windows-server-mcp' "$protocol, $serverName" $sw.ElapsedMilliseconds
}

$ping = Invoke-Rpc -Method 'ping' -TimeoutSeconds 15
if ($null -ne $ping -and $null -ne $ping.PSObject.Properties['result']) {
    Add-Result 'H2' 'ping' 'PASS' 'empty result' 'result returned'
}
else {
    Add-Result 'H2' 'ping' 'FAIL' 'empty result' 'No result.'
}

# ---------------------------------------------------------------------------------------
# L - tools/list
# ---------------------------------------------------------------------------------------

$list = Invoke-Rpc -Method 'tools/list' -TimeoutSeconds 30
$toolsField = Get-Field $list 'result.tools'
$listedTools = @()
if ($null -ne $toolsField) { $listedTools = @($toolsField) }
if ($listedTools.Count -eq $ExpectedToolCount) {
    Add-Result 'L1' 'tools/list returns the expected tool count' 'PASS' "$ExpectedToolCount" "$($listedTools.Count)"
}
else {
    Add-Result 'L1' 'tools/list returns the expected tool count' 'FAIL' "$ExpectedToolCount" ("$($listedTools.Count). tools/list reads the adapter's manifest copy at $ManifestPath; 0 means it is missing or unreadable.")
}
$wsus = $listedTools | Where-Object { $_.name -eq 'set-wsus-update-approval' } | Select-Object -First 1
$hasTargetGroup = ($null -ne (Get-Field $wsus 'inputSchema.properties.TargetGroup')) -and
                  (@(Get-Field $wsus 'inputSchema.required') -contains 'TargetGroup')
if ($hasTargetGroup) {
    Add-Result 'L2' 'set-wsus-update-approval requires TargetGroup' 'PASS' 'TargetGroup in properties and required' 'present'
}
else {
    Add-Result 'L2' 'set-wsus-update-approval requires TargetGroup' 'FAIL' 'TargetGroup in properties and required' 'missing: this manifest predates broker commit 414ae38 and every WSUS approval fails after it is approved'
}

# ---------------------------------------------------------------------------------------
# R - read tools reach the broker
# ---------------------------------------------------------------------------------------

$reads = @($ReadTools)
if ($IncludeDomainReads) { $reads += @('get-domain-password-policy', 'list-fine-grained-password-policies') }
$n = 0
foreach ($toolName in $reads) {
    $n++
    $id = 'R{0}' -f $n
    $check = "read tool $toolName succeeds"
    $r = Invoke-Tool -Name $toolName
    if ($r.TimedOut) {
        Add-Result $id $check 'FAIL' 'isError=false' "No answer within $CallTimeoutSeconds s. The adapter was restarted." $r.Ms
        Reset-Adapter
        continue
    }
    if ($r.IsError) {
        Add-Result $id $check 'FAIL' 'isError=false' ('{0} {1}' -f (Get-FirstLine $r.Text), (Get-Hint $r.Text)).Trim() $r.Ms
        continue
    }
    try {
        $payload = $r.Text | ConvertFrom-Json
    }
    catch {
        Add-Result $id $check 'FAIL' 'JSON payload' 'The payload is not valid JSON.' $r.Ms
        continue
    }
    if ($payload -is [System.Management.Automation.PSCustomObject] -and $null -ne $payload.PSObject.Properties['error']) {
        Add-Result $id $check 'FAIL' 'data payload' ('payload error: {0}' -f $payload.error) $r.Ms
        continue
    }
    Add-Result $id $check 'PASS' 'isError=false, JSON payload' ('isError=false, valid JSON, {0} item(s)' -f @($payload).Count) $r.Ms
}

# ---------------------------------------------------------------------------------------
# N - refusals before approval
# ---------------------------------------------------------------------------------------

Test-Refusal 'N1' 'unknown tool is refused' 'wsmcp-e2e-no-such-tool' @{} 'unknown-or-revoked-tool'
Test-Refusal 'N2' 'unknown parameter is refused' 'get-execution-policy' @{ WsmcpE2eBogus = '1' } 'unknown-parameter:WsmcpE2eBogus'
Test-Refusal 'N3' 'injection-shaped value is refused by the allowlist' 'query-ad-user' @{ SamAccountName = 'jdoe;whoami' } 'parameter-pattern-mismatch:SamAccountName'
Test-Refusal 'N4' 'missing required parameter is refused' 'query-ad-user' @{} 'missing-required-parameter:SamAccountName'

$userAllow = Get-ResourceAllowlist 'set-local-user-enabled' 'UserName'
if ($null -eq $manifest) {
    Add-Result 'N5' 'write value outside resourceAllowlist is refused' 'SKIP' 'resource-not-allowlisted:UserName' 'Manifest not readable, so the probe could not be checked as safe.'
}
elseif ($null -eq $userAllow) {
    Add-Result 'N5' 'write value outside resourceAllowlist is refused' 'WARN' 'resourceAllowlist.UserName present' 'set-local-user-enabled has no resourceAllowlist for UserName: every value would reach an approval card. Probe skipped.'
}
elseif ($userAllow -contains $ProbeName) {
    Add-Result 'N5' 'write value outside resourceAllowlist is refused' 'SKIP' 'probe value not allowlisted' "$ProbeName is allowlisted. Probe skipped."
}
else {
    Test-Refusal 'N5' 'write value outside resourceAllowlist is refused' 'set-local-user-enabled' @{ UserName = $ProbeName; Enabled = 'false' } 'resource-not-allowlisted:UserName'
}

$denyGiven = @($DenyTool, $DenyParameter) | Where-Object { -not [string]::IsNullOrEmpty($_) }
if ($DenyTool -and $DenyParameter -and $null -ne $DenyArguments -and $DenyArguments.Count -gt 0) {
    Test-Refusal 'N6' 'operator resourceDenylist value is refused' $DenyTool $DenyArguments "resource-denied:$DenyParameter"
}
elseif (@($denyGiven).Count -gt 0 -or $null -ne $DenyArguments) {
    Add-Result 'N6' 'operator resourceDenylist value is refused' 'SKIP' '-DenyTool, -DenyArguments and -DenyParameter together' 'Incomplete parameters.'
}
else {
    Add-Result 'N6' 'operator resourceDenylist value is refused' 'SKIP' 'resource-denied:<parameter>' 'Not requested (-DenyTool).'
}

# ---------------------------------------------------------------------------------------
# A - approval round trip (interactive)
# ---------------------------------------------------------------------------------------

function Get-TestTaskState {
    $r = Invoke-Tool -Name 'list-scheduled-tasks'
    if ($r.TimedOut -or $r.IsError) { return ('(read failed: {0})' -f (Get-FirstLine $r.Text)) }
    $items = @($r.Text | ConvertFrom-Json)
    $match = $items | Where-Object { $_.TaskPath -eq $ApprovalTaskPath -and $_.TaskName -eq $ApprovalTaskName } | Select-Object -First 1
    if ($null -eq $match) { return '(not found)' }
    return [string]$match.State
}

function Invoke-ApprovalStep {
    param([string]$Id, [string]$Decision, [string]$Enabled, [string]$ExpectedFirstLine)
    Write-Host ''
    Write-Host ('>>> APPROVER: {0} the card for set-scheduled-task-state' -f $Decision) -ForegroundColor Yellow
    Write-Host ('    TaskPath={0}  TaskName={1}  Enabled={2}' -f $ApprovalTaskPath, $ApprovalTaskName, $Enabled) -ForegroundColor Yellow
    Write-Host ('    Waiting up to {0} s...' -f $ApprovalTimeoutSeconds) -ForegroundColor Yellow
    $r = Invoke-Tool -Name 'set-scheduled-task-state' -TimeoutSeconds $ApprovalTimeoutSeconds -Arguments @{
        TaskPath = $ApprovalTaskPath
        TaskName = $ApprovalTaskName
        Enabled  = $Enabled
    }
    $check = '{0} Enabled={1}' -f $Decision.ToLowerInvariant(), $Enabled
    if ($r.TimedOut) {
        Add-Result $Id $check 'FAIL' $ExpectedFirstLine "No answer within $ApprovalTimeoutSeconds s. The adapter was restarted." $r.Ms
        Reset-Adapter
        return $false
    }
    $first = Get-FirstLine $r.Text
    if ($ExpectedFirstLine -eq 'success') {
        if (-not $r.IsError) { Add-Result $Id $check 'PASS' 'isError=false' 'isError=false' $r.Ms; return $true }
        Add-Result $Id $check 'FAIL' 'isError=false' ('{0} {1}' -f $first, (Get-Hint $r.Text)).Trim() $r.Ms
        return $false
    }
    if ($r.IsError -and $first -eq $ExpectedFirstLine) { Add-Result $Id $check 'PASS' $ExpectedFirstLine $first $r.Ms; return $true }
    Add-Result $Id $check 'FAIL' $ExpectedFirstLine ('{0} {1}' -f $first, (Get-Hint $r.Text)).Trim() $r.Ms
    return $false
}

function Test-TaskState {
    param([string]$Id, [string]$Expected)
    $state = Get-TestTaskState
    if ($state -eq $Expected) { Add-Result $Id "task state is $Expected" 'PASS' $Expected $state; return $true }
    Add-Result $Id "task state is $Expected" 'FAIL' $Expected $state
    return $false
}

if ($ApprovalTaskPath -or $ApprovalTaskName) {
    $taskAllow = Get-ResourceAllowlist 'set-scheduled-task-state' 'TaskPath'
    $cleanup = "Leave the task disabled: Disable-ScheduledTask -TaskPath '$ApprovalTaskPath' -TaskName '$ApprovalTaskName'"
    if (-not ($ApprovalTaskPath -and $ApprovalTaskName)) {
        Add-Result 'A0' 'approval round trip prerequisites' 'SKIP' '-ApprovalTaskPath and -ApprovalTaskName together' 'Incomplete parameters.'
    }
    elseif ($ApprovalTaskPath -like '\Microsoft\*' -or $ApprovalTaskPath -like '\McpBroker\*' -or $ApprovalTaskPath -eq '\') {
        Add-Result 'A0' 'approval round trip prerequisites' 'FAIL' 'a dedicated test folder such as \WsmcpSmokeTest\' "$ApprovalTaskPath is not allowed for this test."
    }
    elseif ($null -eq $taskAllow -or -not ($taskAllow -contains $ApprovalTaskPath)) {
        Add-Result 'A0' 'approval round trip prerequisites' 'FAIL' "$ApprovalTaskPath in resourceAllowlist.TaskPath of set-scheduled-task-state" 'Not allowlisted. Add it (docs/e2e-validation.md) and restart the broker service.'
    }
    else {
        $start = Get-TestTaskState
        if ($start -ne 'Disabled') {
            Add-Result 'A0' 'approval round trip prerequisites' 'FAIL' 'test task exists and is Disabled' $start
        }
        else {
            Add-Result 'A0' 'approval round trip prerequisites' 'PASS' 'test task exists and is Disabled' $start
            $ok = Invoke-ApprovalStep 'A1' 'APPROVE' 'true' 'success'
            if ($ok) { $ok = Test-TaskState 'A2' 'Ready' }
            if ($ok) { $ok = Invoke-ApprovalStep 'A3' 'DENY' 'false' 'Tool call rejected: elicitation-denied' }
            if ($ok) { $ok = Test-TaskState 'A4' 'Ready' }
            if ($ok) { $ok = Invoke-ApprovalStep 'A5' 'APPROVE' 'false' 'success' }
            if ($ok) { $ok = Test-TaskState 'A6' 'Disabled' }
            if (-not $ok) {
                Write-Host ''
                Write-Host "Approval round trip stopped early. $cleanup" -ForegroundColor Red
            }
        }
    }
}
else {
    Add-Result 'A0' 'approval round trip' 'SKIP' 'run with -ApprovalTaskPath and -ApprovalTaskName' 'Not requested.'
}

Exit-WithEvidence 0
