
function Invoke-AutorunsCheck {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateSet('Baseline', 'Compare')]
        [string]$Mode,

        [string]$BaselinePath = (
            Join-Path $env:ProgramData 'Autoruns\Baseline.csv'
        ),

        [string]$SysinternalsPath = (
            Join-Path $env:ProgramFiles 'Sysinternals'
        ),

        [switch]$Force
    )

    # Internal helper functions

    function Resolve-AutorunsPath {
        param (
            [Parameter(Mandatory = $true)]
            [string]$Directory
        )

        $Path = Join-Path $Directory 'autorunsc64.exe'

        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            throw "Autorunsc not found at '$Path'."
        }

        $Signature = Get-AuthenticodeSignature -LiteralPath $Path

        if ($Signature.Status -ne 'Valid') {
            throw "Autorunsc signature validation failed."
        }

        if ($Signature.SignerCertificate.Subject -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') {
            throw "Autorunsc is not signed by Microsoft Corporation."
        }

        return $Path
    }

    function Initialize-AutorunsStorage {
        param (
            [Parameter(Mandatory = $true)]
            [string]$Path
        )

        $FullPath = [System.IO.Path]::GetFullPath($Path)
        $Directory = Split-Path -Path $FullPath -Parent
        $Root = [System.IO.Path]::GetPathRoot($FullPath)

        # Validate storage filesystem

        if ($Root -notmatch '^[A-Za-z]:\\$') {
            throw "Baseline storage must use a local drive."
        }

        $Drive = [System.IO.DriveInfo]::new($Root)

        if ($Drive.DriveType -ne [System.IO.DriveType]::Fixed) {
            throw "Baseline storage must use a fixed local drive."
        }

        if ($Drive.DriveFormat -ne 'NTFS') {
            throw "Baseline storage must use an NTFS filesystem."
        }

        if ($Directory -eq $Root) {
            throw "Baseline storage must use a dedicated directory."
        }

        # Define trusted identities

        $AllowedSIDs = @(
            'S-1-5-32-544' # Administrators
            'S-1-5-18'    # SYSTEM
        )

        $AllowedParentSIDs = $AllowedSIDs + @(
            'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' # TrustedInstaller
        )

        $DangerousRights = (
            [System.Security.AccessControl.FileSystemRights]::Delete -bor
            [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
            [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
            [System.Security.AccessControl.FileSystemRights]::TakeOwnership
        )

        # Inspect existing directories for reparse points

        $CurrentPath = $Directory

        while ($CurrentPath) {
            if (Test-Path -LiteralPath $CurrentPath) {
                $Item = Get-Item -LiteralPath $CurrentPath -Force -ErrorAction Stop

                if ($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                    throw "Reparse point detected: '$CurrentPath'."
                }

                if (-not $Item.PSIsContainer) {
                    throw "Expected a directory at '$CurrentPath'."
                }
            }

            $CurrentPath = Split-Path -Path $CurrentPath -Parent
        }

        # Validate existing parent directories

        $CurrentPath = Split-Path -Path $Directory -Parent

        while ($CurrentPath) {
            if (Test-Path -LiteralPath $CurrentPath -PathType Container) {
                $Acl = Get-Acl -LiteralPath $CurrentPath -ErrorAction Stop

                $OwnerSID = $Acl.GetOwner(
                    [System.Security.Principal.SecurityIdentifier]
                ).Value

                if ($OwnerSID -notin $AllowedParentSIDs) {
                    throw "Untrusted parent directory owner at '$CurrentPath'. SID: $OwnerSID."
                }

                $Rules = $Acl.GetAccessRules(
                    $true,
                    $true,
                    [System.Security.Principal.SecurityIdentifier]
                )

                foreach ($Rule in $Rules) {
                    if ($Rule.AccessControlType -ne 'Allow') {
                        continue
                    }

                    if ($Rule.PropagationFlags -band
                        [System.Security.AccessControl.PropagationFlags]::InheritOnly) {
                        continue
                    }

                    if ($Rule.IdentityReference.Value -in $AllowedParentSIDs) {
                        continue
                    }

                    if ($Rule.FileSystemRights -band $DangerousRights) {
                        throw "Potentially unsafe parent directory permissions at '$CurrentPath'. SID: $($Rule.IdentityReference.Value). Rights: $($Rule.FileSystemRights)."
                    }
                }
            }

            $CurrentPath = Split-Path -Path $CurrentPath -Parent
        }

        # Identify directories requiring strict validation

        $DirectoriesToValidate = @($Directory)
        $MissingDirectories = @()

        # Create missing directories with restrictive permissions

        if (-not (Test-Path -LiteralPath $Directory)) {
            $Security = [System.Security.AccessControl.DirectorySecurity]::new()

            $Security.SetAccessRuleProtection($true, $false)

            $AdminSID = [System.Security.Principal.SecurityIdentifier]::new(
                'S-1-5-32-544'
            )

            $Security.SetOwner($AdminSID)

            foreach ($SID in $AllowedSIDs) {
                $Identity = [System.Security.Principal.SecurityIdentifier]::new($SID)

                $Rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
                    $Identity,
                    [System.Security.AccessControl.FileSystemRights]::FullControl,
                    (
                        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
                        [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
                    ),
                    [System.Security.AccessControl.PropagationFlags]::None,
                    [System.Security.AccessControl.AccessControlType]::Allow
                )

                $Security.AddAccessRule($Rule)
            }

            $CurrentPath = $Directory

            while (-not (Test-Path -LiteralPath $CurrentPath)) {
                $MissingDirectories = @($CurrentPath) + $MissingDirectories
                $CurrentPath = Split-Path -Path $CurrentPath -Parent
            }

            $DirectoriesToValidate = $MissingDirectories
        }

        # Create and validate storage directories in order

        foreach ($ValidationPath in $DirectoriesToValidate) {

            if ($ValidationPath -in $MissingDirectories) {
                [System.IO.Directory]::CreateDirectory(
                    $ValidationPath,
                    $Security
                ) | Out-Null

                Write-Verbose "Prepared baseline storage directory: $ValidationPath"
            }

            $Item = Get-Item -LiteralPath $ValidationPath -Force -ErrorAction Stop

            if (-not $Item.PSIsContainer) {
                throw "Expected a directory at '$ValidationPath'."
            }

            if ($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                throw "Reparse point detected: '$ValidationPath'."
            }

            # Validate directory ownership

            $Acl = Get-Acl -LiteralPath $ValidationPath -ErrorAction Stop

            $OwnerSID = $Acl.GetOwner(
                [System.Security.Principal.SecurityIdentifier]
            ).Value

            if ($OwnerSID -notin $AllowedSIDs) {
                throw "Untrusted baseline directory owner at '$ValidationPath'. SID: $OwnerSID."
            }

            # Validate permission inheritance

            if (-not $Acl.AreAccessRulesProtected) {
                throw "Baseline directory must have permission inheritance disabled: '$ValidationPath'."
            }

            # Validate directory access rules

            $Rules = $Acl.GetAccessRules(
                $true,
                $true,
                [System.Security.Principal.SecurityIdentifier]
            )

            foreach ($Rule in $Rules) {
                if ($Rule.AccessControlType -eq 'Deny') {
                    throw "Unexpected Deny rule at '$ValidationPath'. SID: $($Rule.IdentityReference.Value)."
                }

                if ($Rule.IdentityReference.Value -notin $AllowedSIDs) {
                    throw "Unauthorized baseline directory access at '$ValidationPath'. SID: $($Rule.IdentityReference.Value)."
                }
            }

            # Verify required Full Control permissions

            $RequiredInheritance = (
                [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
                [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
            )

            foreach ($SID in $AllowedSIDs) {
                $FullControl = $Rules | Where-Object {
                    $_.IdentityReference.Value -eq $SID -and
                    $_.AccessControlType -eq 'Allow' -and
                    $_.PropagationFlags -eq
                        [System.Security.AccessControl.PropagationFlags]::None -and
                    ($_.InheritanceFlags -band $RequiredInheritance) -eq
                        $RequiredInheritance -and
                    ($_.FileSystemRights -band
                        [System.Security.AccessControl.FileSystemRights]::FullControl) -eq
                        [System.Security.AccessControl.FileSystemRights]::FullControl
                }

                if (-not $FullControl) {
                    throw "Required inheritable Full Control permission missing at '$ValidationPath'. SID: $SID."
                }
            }

            Write-Verbose "Validated baseline storage directory: $ValidationPath"
        }
    }

    function Assert-SecureAutorunsFile {
        param (
            [Parameter(Mandatory = $true)]
            [string]$Path
        )

        # Retrieve existing file

        $Item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop

        # Verify file type

        if ($Item -isnot [System.IO.FileInfo]) {
            throw "Expected a file at '$Path'."
        }

        # Reject reparse points

        if ($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "Reparse point detected: '$Path'."
        }

        # Define trusted identities

        $AllowedSIDs = @(
            'S-1-5-32-544' # Administrators
            'S-1-5-18'    # SYSTEM
        )

        # Validate file ownership

        $Acl = Get-Acl -LiteralPath $Path -ErrorAction Stop

        $OwnerSID = $Acl.GetOwner(
            [System.Security.Principal.SecurityIdentifier]
        ).Value

        if ($OwnerSID -notin $AllowedSIDs) {
            throw "Untrusted file owner at '$Path'. SID: $OwnerSID."
        }

        # Validate file access rules

        $Rules = $Acl.GetAccessRules(
            $true,
            $true,
            [System.Security.Principal.SecurityIdentifier]
        )

        foreach ($Rule in $Rules) {
            if ($Rule.AccessControlType -eq 'Deny') {
                throw "Unexpected Deny rule at '$Path'. SID: $($Rule.IdentityReference.Value)."
            }

            if ($Rule.IdentityReference.Value -notin $AllowedSIDs) {
                throw "Unauthorized file access at '$Path'. SID: $($Rule.IdentityReference.Value)."
            }
        }

        # Verify required Full Control permissions

        foreach ($SID in $AllowedSIDs) {
            $FullControl = $Rules | Where-Object {
                $_.IdentityReference.Value -eq $SID -and
                $_.AccessControlType -eq 'Allow' -and
                $_.PropagationFlags -eq
                    [System.Security.AccessControl.PropagationFlags]::None -and
                ($_.FileSystemRights -band
                    [System.Security.AccessControl.FileSystemRights]::FullControl) -eq
                    [System.Security.AccessControl.FileSystemRights]::FullControl
            }

            if (-not $FullControl) {
                throw "Required Full Control permission missing at '$Path'. SID: $SID."
            }
        }

        Write-Verbose "Validated secure file: $Path"
    }

    function Get-AutorunsSnapshot {
        param (
            [Parameter(Mandatory = $true)]
            [string]$AutorunscPath
        )

        # Collect Autoruns output

        Write-Verbose "Collecting Autoruns snapshot..."

        $RawOutput = @(
            & $AutorunscPath -accepteula -a '*' -h -s -t -c -nobanner
        )

        $ScanExitCode = $LASTEXITCODE

        # Validate execution

        if ($ScanExitCode -ne 0) {
            throw "Autorunsc failed with exit code $ScanExitCode."
        }

        if ($RawOutput.Count -lt 2) {
            throw "Autorunsc returned insufficient snapshot data."
        }

                # Convert CSV output into PowerShell objects

        $Snapshot = @(
            $RawOutput | ConvertFrom-Csv -ErrorAction Stop
        )

        if ($Snapshot.Count -eq 0) {
            throw "Autoruns snapshot contains no records."
        }

        # Define required CSV columns

        $RequiredColumns = @(
            'Entry'
            'Entry Location'
            'Category'
            'Profile'
            'Enabled'
            'Image Path'
            'Launch String'
            'SHA-256'
            'Signer'
        )

        # Validate CSV structure

        $ActualColumns = $Snapshot[0].PSObject.Properties.Name

        foreach ($Column in $RequiredColumns) {
            if ($Column -notin $ActualColumns) {
                throw "Required Autoruns column missing: '$Column'."
            }
        }

                # Validate required record values

        foreach ($Record in $Snapshot) {
            if (
                [string]::IsNullOrWhiteSpace($Record.'Entry Location') -or
                [string]::IsNullOrWhiteSpace($Record.Category) -or
                [string]::IsNullOrWhiteSpace($Record.Profile)
            ) {
                throw "Autoruns snapshot contains a record with missing required values."
            }
        }

        # Return validated snapshot

        Write-Verbose "Collected $($Snapshot.Count) Autoruns records."

        return $Snapshot
    }

    function Save-AutorunsBaseline {
        # Save and protect the baseline
    }

    function Compare-AutorunsSnapshot {
        # Identify and classify changes
    }

    # Main execution logic

    $AutorunscPath = Resolve-AutorunsPath -Directory $SysinternalsPath

    Write-Verbose "Validated Autorunsc executable: $AutorunscPath"

    Initialize-AutorunsStorage -Path $BaselinePath

    # Validate existing baseline file

    if (Test-Path -LiteralPath $BaselinePath -ErrorAction Stop) {
        Assert-SecureAutorunsFile -Path $BaselinePath
    }

    # Collect current Autoruns snapshot

    $CurrentSnapshot = @(
        Get-AutorunsSnapshot -AutorunscPath $AutorunscPath
    )

    Write-Verbose "Current snapshot contains $($CurrentSnapshot.Count) records."
}
