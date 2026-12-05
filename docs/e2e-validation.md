# End-to-end validation on a real host

This runbook validates an installed broker on real Windows Server hosts: client →
`Broker.McpAdapter` → broker pipeline → human approval in `Broker.ApproverCli` → JEA →
result. The unit and named-pipe tests in `test/` run in-process. They do not prove that a
deployed host, its JEA endpoints, its signed modules, its manifest, and its identities
work together. This runbook does.

Run it on every OS version you support (Windows Server 2022 and 2025), and again after
every broker update.

## 1. Test environment

- An isolated lab domain, not production. Take VM snapshots before you start.
- At least one domain-joined member server per OS version. Add a domain controller if you
  validate AD tools there.
- The broker installed with `deploy/Install-WindowsServerMcp.ps1` (default `C:\McpBroker`,
  service `McpBroker`).
- Three distinct identities:
  - **Installer**: local administrator. Installs the broker and edits the manifest.
  - **Caller**: the account the AI client runs as. Must be an allowed caller SID.
  - **Approver**: a different account, one of the approver SIDs. Runs
    `C:\McpBroker\bin\Broker.ApproverCli.exe --pipe McpBroker.Approvals` in its own
    session.
- The adapter connects to the local pipe `\\.\pipe\McpBroker`, so the AI client and the
  smoke test run on the broker host itself.

## 2. Automatic smoke test

The installer copies `deploy/Test-WindowsServerMcpE2E.ps1` to a folder the caller can read
(for example `C:\McpBroker\tools\`). Then, as the **caller**, with the approver console
open:

```powershell
C:\McpBroker\tools\Test-WindowsServerMcpE2E.ps1 -OutputDir "$env:USERPROFILE\wsmcp-e2e-evidence"
```

Add `-IncludeDomainReads` on a domain-joined host. If you configured a `resourceDenylist`,
prove that it holds:

```powershell
C:\McpBroker\tools\Test-WindowsServerMcpE2E.ps1 -IncludeDomainReads `
    -DenyTool set-scheduled-task-state -DenyArguments @{ TaskPath = '\Vendor\EDR\' } -DenyParameter TaskPath
```

The automatic checks change nothing. None of them should raise an approval card. If one
does, the approver denies it and the script reports that check as FAIL.

| ID | Proves |
|---|---|
| I1 | The manifest hash matches its `.sha256` sidecar. On a mismatch the broker loads no tools. |
| H1, H2 | The adapter starts and completes the MCP handshake. |
| L1, L2 | `tools/list` returns the expected tool count (62), and `set-wsus-update-approval` requires `TargetGroup`. `tools/list` reads the adapter's own manifest copy, not the broker. |
| R1–R6 | Read tools succeed through the full pipeline: caller identity, signature, JEA endpoint, and result masking. |
| N1–N5 | The broker refuses an unknown tool, an unknown parameter, an injection-shaped value (`jdoe;whoami`), a missing required parameter, and a write value outside `resourceAllowlist`, all before any approval card. |
| N6 | With `-DenyTool`: an operator `resourceDenylist` value is refused as `resource-denied:<parameter>`. |

Exit code 0 means no check failed. Evidence goes to `-OutputDir` as
`wsmcp-e2e-<UTC timestamp>.json` and `.md`. Read-tool payloads are not stored.

**Script signing.** Under an `AllSigned` execution policy, or with WDAC or AppLocker script
enforcement, sign the script with the broker's code-signing certificate first. In
ConstrainedLanguage mode an unsigned script cannot start the adapter process.

```powershell
$cert = Get-Item Cert:\LocalMachine\My\<thumbprint>
Set-AuthenticodeSignature -FilePath C:\McpBroker\tools\Test-WindowsServerMcpE2E.ps1 -Certificate $cert
```

## 3. Approval round trip

This test changes state, so it uses a dedicated task that does nothing and never runs.

1. As the **installer**, create the test task. It has no trigger and starts disabled:

   ```powershell
   $action    = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c exit 0'
   $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount
   Register-ScheduledTask -TaskPath '\WsmcpSmokeTest\' -TaskName 'NoOp' -Action $action -Principal $principal
   Disable-ScheduledTask -TaskPath '\WsmcpSmokeTest\' -TaskName 'NoOp'
   ```

2. Allowlist the folder. In `C:\McpBroker\policy\manifest.json`, set
   `set-scheduled-task-state` → `resourceAllowlist` → `"TaskPath": [ "\\WsmcpSmokeTest\\" ]`.
   Keep any entries already there. Then regenerate the sidecar and restart the service:

   ```powershell
   $m = 'C:\McpBroker\policy\manifest.json'
   (Get-FileHash $m -Algorithm SHA256).Hash.ToLowerInvariant() |
       Set-Content -Path "$m.sha256" -Encoding Ascii -NoNewline
   Restart-Service McpBroker
   ```

3. As the **caller**:

   ```powershell
   C:\McpBroker\tools\Test-WindowsServerMcpE2E.ps1 -OutputDir "$env:USERPROFILE\wsmcp-e2e-evidence" `
       -ApprovalTaskPath '\WsmcpSmokeTest\' -ApprovalTaskName 'NoOp'
   ```

   The script prints what the approver must do at each card. Each card must show the
   tool, `TaskPath`, `TaskName`, and the `Enabled` value the script printed:

   | Step | Approver | Expected result |
   |---|---|---|
   | A1 | approves `Enabled=true` | success |
   | A2 | — | task state `Ready` |
   | A3 | denies `Enabled=false` | `Tool call rejected: elicitation-denied` |
   | A4 | — | task state still `Ready` |
   | A5 | approves `Enabled=false` | success |
   | A6 | — | task state `Disabled` |

4. Clean up. Remove the allowlist entry, regenerate the sidecar, restart the service, then
   `Unregister-ScheduledTask -TaskPath '\WsmcpSmokeTest\' -TaskName 'NoOp' -Confirm:$false`.

Also check these by hand, one card each:

- **Expiry**: leave a card unanswered. After the TTL (120 s by default) the call returns
  `elicitation-timeout-or-disconnect`, and the task state is unchanged.
- **Self-approval**: run the approver console as the caller. The broker must refuse to let
  that identity approve its own call.
- **Disconnect**: close the client while a card is pending. The card must not execute
  afterwards.

## 4. Agent-level scenarios

Connect a real MCP client (for example Claude Code) on the broker host as the caller, with
the agent skill installed, and run the vendor's scenario checklist for that skill. Keep
the full transcripts.

## 5. Evidence to keep

For each host:

- The smoke test `.json` and `.md`.
- The lines of `C:\McpBroker\correlation.log` (JSONL) for the test window.
- The JEA transcripts in `C:\McpBroker\Transcripts` for the same window.
- A copy of the approver console output, including each card.
- Errors from the `McpBroker` service in the Windows Application log.
- The OS build, the broker commit, and the manifest SHA-256 (the smoke test evidence
  records the OS build and the manifest hash).

## 6. Pass criteria

- Every automatic check is PASS on each OS version. SKIP is acceptable only for checks you
  did not request.
- The approval round trip (A0–A6) and the three manual checks pass.
- Every agent-level scenario passes, with transcripts kept.

## 7. Troubleshooting

| Symptom | Likely cause |
|---|---|
| H1 FAIL: `No answer` | Wrong `-AdapterPath`, or the .NET 8 runtime is missing. Run the adapter by hand and read its stderr. |
| L1 FAIL with 0 tools | `-ManifestPath` does not exist or cannot be read. |
| Every R and N check: `Execution error: The operation has timed out` | The `McpBroker` service is not running, or this account may not open the pipe. |
| Every call: `unknown-or-revoked-tool` | The broker refused its manifest (sidecar mismatch, see I1) and the registry is empty. |
| `signature-verification-failed` | Modules or manifest were changed after signing. Re-sign and redeploy them as one release. |
| `jea-execution-error` / `jea-invocation-failed` | JEA endpoint not registered or role capability out of date. Rerun `register-jea.ps1`, then check the JEA transcript. |
| N5 WARN | `set-local-user-enabled` has no `resourceAllowlist` for `UserName`, so every value reaches an approval card. Restore the list. |
| A3 returns success instead of `elicitation-denied` | The approver approved the card. Return the task to `Disabled` and rerun. |
