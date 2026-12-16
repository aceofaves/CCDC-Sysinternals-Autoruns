
function Invoke-AutorunsCheck {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateSet('Baseline', 'Compare')]
        [string]$Mode,

        [string]$BaselinePath = (
            Join-Path $env:ProgramData 'WindowsHardening\Autoruns\Baseline.csv'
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

        $CurrentPath = $Directory

        while ($CurrentPath) {
            if (Test-Path -LiteralPath $CurrentPath) {
                $Item = Get-Item -LiteralPath $CurrentPath -Force -ErrorAction Stop

                if ($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                    throw "Reparse point detected: '$CurrentPath'."
                }
            }

            $CurrentPath = Split-Path -Path $CurrentPath -Parent
        }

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

        if (Test-Path -LiteralPath $Directory) {
            if (-not (Test-Path -LiteralPath $Directory -PathType Container)) {
                throw "Baseline directory path is not a directory: '$Directory'."
            }

            # Validate existing directory permissions
        }

        else {
            # Create directory with restrictive permissions
        }
    }

    function Get-AutorunsSnapshot {
        # Collect and validate Autoruns data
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
}
