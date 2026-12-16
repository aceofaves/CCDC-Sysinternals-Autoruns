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
        # Prepare secure baseline storage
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