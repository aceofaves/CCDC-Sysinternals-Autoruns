# Invoke-Autoruns

**Savannah Darling (aceofspades)** · Windows PowerShell 5.1 · Tested on Windows Server 2019

Compare Windows startup and persistence entries against a timestamped snapshot from the same machine. The console report shows individual changes and ambiguous matches, with unchanged entries counted in the summary. The function does not disable or remove entries.

## Quick start

Open Windows PowerShell as Administrator from the repository root. If you already have a baseline, run these two lines.

```powershell
. .\Public\TH-IR\Invoke-Autoruns.ps1
Invoke-Autoruns -Mode Compare
```

Enter the number of the baseline you want to compare against. The list runs from oldest to newest. Enter `0` to cancel. If you see a collection warning, check the record counts before interpreting missing entries as removals.

### First run on a machine

1. Install or extract [Microsoft Sysinternals Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns). The function expects `autorunsc64.exe` in `$env:ProgramFiles\Sysinternals`. It checks the executable's signature and Microsoft publisher. The scan uses `-accepteula`, so review the Sysinternals license before running it.
2. Review the script and dot-source it using the first line above. Repeat this in each new session and after updating the file.
3. Capture the initial state and record the timestamp with the machine name in your incident notes.

```powershell
Invoke-Autoruns -Mode Baseline
Invoke-Autoruns -Mode List
```

For a custom installation, add `-SysinternalsPath 'C:\Tools\Sysinternals'` to both Baseline and Compare commands. Supply the directory containing the executable.

**Keep the initial baseline.** After an approved change, you can save another reference point without overwriting the first.

```powershell
Invoke-Autoruns -Mode Baseline -Force
```

Select the original baseline to review everything that changed since collection. Select a later baseline to focus on changes since that point.

## Read the results

| Result | Meaning |
| --- | --- |
| Added | A current entry has no remaining baseline match. |
| Removed | A baseline entry has no remaining current match. Check scan coverage first. |
| Modified | One baseline record and one current record remain for an identity. Review the old and new values. |
| Ambiguous | Multiple pairings are possible. Review the records together. The count represents identity groups. |
| Unchanged | The monitored values match. Only the count appears in the report. |

The script groups records by **Entry, Entry Location, Category, and Profile**. It matches identical records within each group first, then compares **Enabled, Image Path, Launch String, SHA-256, and Signer**. A change to an identity field can appear as a removal and an addition. A changed launch argument can appear as Modified even if the executable hash stays the same.

The scan includes Microsoft entries. It covers locations reported by Autorunsc. It does not monitor arbitrary configuration files, track every scheduled task setting, or record changes that occur and disappear between scans.

## Commands and parameters

| Parameter | Use |
| --- | --- |
| `-Mode` | Required. Choose `Baseline`, `Compare`, or `List`. List displays saved CSV metadata without scanning or verifying integrity. |
| `-BaselineDirectory` | Defaults to `$env:ProgramData\Autoruns`. Use the same directory for all three modes on a machine. Only Baseline creates missing directories. |
| `-SysinternalsPath` | Directory containing `autorunsc64.exe`. Applies to Baseline and Compare. |
| `-BaselineTimestamp` | Compare only. Select a timestamp from List in `yyyyMMdd_HHmmss` format to skip the menu. |
| `-Force` | Baseline only. Permit another timestamped baseline. Existing files are preserved. |
| `-AsObject` | Compare only. Return structured results for filtering or automation. |
| `-MinimumRecordCount` | Baseline and Compare. Flag fewer than this many records. Default 100, minimum 1. |
| `-DropThresholdPercent` | Baseline and Compare. Flag a reduction at or above this percentage. Default 25, range 1–100. |
| `-AllowIncompleteBaseline` | Baseline only. Allow a flagged count after investigation. Existing baselines still require `-Force`. |

### Structured output

Replace the example timestamp with one from your machine. Omit the timestamp to choose interactively.

```powershell
$result = Invoke-Autoruns -Mode Compare -BaselineTimestamp '20261219_131820' -AsObject
$result.Summary
$result.PotentiallyIncomplete
$result.SnapshotWarnings
$result.Changes | Select-Object ChangeType, Entry, EntryLocation
$result.Changes | Where-Object ChangeType -eq 'Modified' |
    ForEach-Object {
        $_.Entry
        $_.PropertyChanges
    }
```

For built-in help, run `Get-Help Invoke-Autoruns -Examples` or `Get-Help Invoke-Autoruns -Full`. Add `-Verbose` to a scan to see validation and collection details.

## Storage and safeguards

Use a dedicated directory on a fixed local NTFS drive. The function checks parent ownership and permissions, rejects reparse points along the storage path, and restricts baseline storage to Administrators and SYSTEM. Let Baseline create the directory when possible.

Each save produces a pair such as `Baseline_20261219_131820.csv` and `Baseline_20261219_131820.sha256`. The function writes temporary files, publishes the hash before the CSV, then reopens the baseline to verify permissions, integrity, structure, and record count. Keep both files together. Treat them as sensitive because launch strings and paths can expose system details.

Compare checks the current count against the selected baseline. Additional baseline creation checks against the latest timestamped baseline. The first baseline has only the minimum-count check. A drop from 1,000 to 750 records triggers the default warning.

- **Compare** warns and continues so you can still investigate.
- **Baseline** stops on a suspicious count unless explicitly overridden. Investigate the cause and repeat the scan before considering an override.
- **Both modes** stop on failed scans, empty results, or invalid required data. Neither override bypasses integrity checks.

## Troubleshooting

| Symptom | Next step |
| --- | --- |
| Command missing or old parameters appear | Save the file, dot-source it again, then run `Get-Command Invoke-Autoruns -Syntax`. |
| Autorunsc missing or signature rejected | Confirm the CLI filename and directory. Verify the Microsoft download before retrying. |
| Storage rejected | Check the full path, ownership, inheritance, and permissions. Use a dedicated directory instead of relaxing access checks. |
| Integrity verification failed | Preserve the suspect pair for investigation. Compare against a separate trusted baseline if available. Avoid regenerating the hash to silence the error. |
| Many unexpected removals | Check warnings, machine identity, account, elevation, and collection conditions. Rescan before drawing conclusions. |

## Test coverage and future work

Windows Server 2019 VM testing covered baseline creation, post-save verification, interactive and structured comparisons, tampered CSV rejection, and threshold behavior. A clean comparison matched 1,202 records in 1,163 identity groups. Those counts describe one VM.

| Limitation | Future work |
| --- | --- |
| Added, removed, modified, and ambiguous cases used in-memory test data. | Verify end-to-end detection with controlled live changes on an isolated VM. |
| A partial scan can pass record-count checks. | Evaluate category-level coverage checks across different server roles. |
| A privileged user could replace both local files. | Evaluate independently protected, off-host copies of baseline evidence. |
| Persistence already present at capture can remain unchanged. | Establish a review process against a known-good reference before trusting the initial snapshot. |

## Maintainer notes

The entry point is `Public/TH-IR/Invoke-Autoruns.ps1`. One public function coordinates nested helpers for storage, collection, validation, comparison, and reporting. Keep comparison logic separate from console formatting so interactive and structured results remain consistent.