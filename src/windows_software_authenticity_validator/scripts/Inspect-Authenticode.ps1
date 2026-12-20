[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$FilePath,

    [Parameter(Mandatory = $false)]
    [string]$VerificationTime,

    [Parameter(Mandatory = $false)]
    [switch]$Offline
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
# A PowerShell 7 parent can pass an incompatible module path to Windows PowerShell.
# Use the selected engine's trusted built-in modules instead of user modules.
$env:PSModulePath = Join-Path $PSHOME 'Modules'
Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1') -ErrorAction Stop
Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1') -ErrorAction Stop

function Convert-Certificate {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    if ($null -eq $Certificate) {
        return $null
    }

    return [ordered]@{
        subject = $Certificate.Subject
        issuer = $Certificate.Issuer
        serial_number = $Certificate.SerialNumber
        thumbprint = $Certificate.Thumbprint
        not_before = $Certificate.NotBefore.ToUniversalTime().ToString('o')
        not_after = $Certificate.NotAfter.ToUniversalTime().ToString('o')
        signature_algorithm = $Certificate.SignatureAlgorithm.FriendlyName
    }
}

$resolvedPath = (Resolve-Path -LiteralPath $FilePath).ProviderPath
$fileHash = (Get-FileHash -LiteralPath $resolvedPath -Algorithm SHA256).Hash
$signature = Get-AuthenticodeSignature -LiteralPath $resolvedPath
$certificate = $signature.SignerCertificate

if ([string]::IsNullOrWhiteSpace($VerificationTime)) {
    $effectiveTime = [DateTimeOffset]::Now
}
else {
    $effectiveTime = [DateTimeOffset]::Parse(
        $VerificationTime,
        [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::None
    )
}

$chainValid = $false
$chainStatus = @()
$chainElements = @()
$certificateValidAtTime = $null
$revocationMode = if ($Offline) { 'NoCheck' } else { 'Online' }

if ($null -ne $certificate) {
    $certificateValidAtTime = (
        $effectiveTime.UtcDateTime -ge $certificate.NotBefore.ToUniversalTime() -and
        $effectiveTime.UtcDateTime -le $certificate.NotAfter.ToUniversalTime()
    )

    $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        $chain.ChainPolicy.RevocationMode = if ($Offline) {
            [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        }
        else {
            [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online
        }
        $chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
        $chain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
        [void]$chain.ChainPolicy.ApplicationPolicy.Add(
            [System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3')
        )
        $chain.ChainPolicy.VerificationTime = $effectiveTime.LocalDateTime
        $chain.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds(20)
        $chainValid = $chain.Build($certificate)

        $chainStatus = @(
            foreach ($status in $chain.ChainStatus) {
                [ordered]@{
                    status = $status.Status.ToString()
                    information = $status.StatusInformation.Trim()
                }
            }
        )
        $chainElements = @(
            foreach ($element in $chain.ChainElements) {
                [ordered]@{
                    certificate = Convert-Certificate $element.Certificate
                    status = @(
                        foreach ($status in $element.ChainElementStatus) {
                            [ordered]@{
                                status = $status.Status.ToString()
                                information = $status.StatusInformation.Trim()
                            }
                        }
                    )
                }
            }
        )
    }
    finally {
        $chain.Dispose()
    }
}

$result = [ordered]@{
    sha256 = $fileHash
    signature_status = $signature.Status.ToString()
    signature_type = $signature.SignatureType.ToString()
    signature_status_message = $signature.StatusMessage
    signer_certificate = Convert-Certificate $certificate
    timestamp_certificate = Convert-Certificate $signature.TimeStamperCertificate
    certificate_chain_valid = $chainValid
    certificate_chain_status = $chainStatus
    certificate_chain = $chainElements
    certificate_valid_at_verification_time = $certificateValidAtTime
    verification_time = $effectiveTime.ToUniversalTime().ToString('o')
    revocation_mode = $revocationMode
}

$result | ConvertTo-Json -Depth 8 -Compress
