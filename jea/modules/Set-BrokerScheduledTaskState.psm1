#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
  Write: enable or disable an existing scheduled task.
.NOTES
  Reversible — flips a boolean state on an existing task, never creates/deletes one.
  Tasks under protected security/update/time/policy/broker folders are denied inside the
  wrapper in both directions (see $deniedTaskFolders).
  TaskPath/TaskName are ValidatePattern-constrained in the generated .psrc. This is a
  write-tier tool: the broker requires human elicitation approval before this runs.
#>
function Set-BrokerScheduledTaskState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^(\\|\\[\\A-Za-z0-9 _.-]*\\)$')]
        [string] $TaskPath,

        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[A-Za-z0-9 _.-]{1,260}$')]
        [string] $TaskName,

        [Parameter(Mandatory = $true)]
        [bool] $Enabled
    )

    # Task folders that carry security, update, time, policy or broker tasks. Disabling one
    # blinds or weakens the host, so both directions are denied, matching how
    # Set-BrokerWindowsServiceState treats security and logging services. Prefix match,
    # case-insensitive (Task Scheduler paths are). Explicit list because the JEA session
    # cannot read policy at runtime.
    $deniedTaskFolders = @(
        '\Microsoft\Windows\Windows Defender\',
        '\Microsoft\Windows\ExploitGuard\',
        '\Microsoft\Windows\AppID\',
        '\Microsoft\Windows\BitLocker\',
        '\Microsoft\Windows\TPM\',
        '\Microsoft\Windows\CertificateServicesClient\',
        '\Microsoft\Windows\Time Synchronization\',
        '\Microsoft\Windows\GroupPolicy\',
        '\Microsoft\Windows\WindowsUpdate\',
        '\Microsoft\Windows\UpdateOrchestrator\',
        '\Microsoft\Windows\WaaSMedic\',
        '\McpBroker\'
    )

    # The allowlist pattern admits repeated separators ("\Microsoft\\Windows\..."), which
    # would slip past a plain prefix match. Collapse them before comparing.
    $normalizedPath = $TaskPath -replace '\\{2,}', '\'
    foreach ($folder in $deniedTaskFolders) {
        if ($normalizedPath -like "$folder*") {
            throw "Action on scheduled task '$TaskPath$TaskName' is denied by policy (protected task folder '$folder')."
        }
    }

    Import-Module ScheduledTasks -ErrorAction Stop

    # Confirm the task exists before attempting to change it — fail with a clear
    # error rather than letting Enable/Disable-ScheduledTask surface a vague one.
    $task = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction Stop

    # Re-check the path Task Scheduler actually resolved, so no alternate spelling of a
    # protected folder can reach Enable/Disable-ScheduledTask.
    foreach ($folder in $deniedTaskFolders) {
        if ($task.TaskPath -like "$folder*") {
            throw "Action on scheduled task '$($task.TaskPath)$($task.TaskName)' is denied by policy (protected task folder '$folder')."
        }
    }

    if ($Enabled) {
        Enable-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction Stop | Out-Null
    }
    else {
        Disable-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction Stop | Out-Null
    }

    $updated = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction Stop
    [pscustomobject]@{
        TaskPath = $updated.TaskPath
        TaskName = $updated.TaskName
        State    = $updated.State.ToString()
    }
}

Export-ModuleMember -Function Set-BrokerScheduledTaskState
