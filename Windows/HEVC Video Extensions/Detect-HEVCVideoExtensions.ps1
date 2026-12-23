<#
.SYNOPSIS
    Detection script: Checks if the minimum required version of the paid retail HEVC Video Extensions is installed.

.DESCRIPTION
    Exits 0 if the minimum required version or a newer version is detected, otherwise exits 1.

    This script is intended as a detection method when deploying the paid retail
    version of HEVC Video Extensions as a Win32 application through Intune.

    Detects the retail package when the minimum required version or a newer version
    is installed for at least one user on the device.
    The OEM version (Name: HEVC Video Extensions from Device Manufacturer - Microsoft Store Product ID: 9N4WGH0Z6VHQ - URL: https://www.microsoft.com/store/productId/9N4WGH0Z6VHQ) is excluded.
    Purchase or license status is not checked.

.VERSION
    20261223

.AUTHOR
    Jan Parttimaa

.COPYRIGHT
    © 2026 Jan Parttimaa. All rights reserved.

.LICENSE
    This script is licensed under the MIT License.
    You may obtain a copy of the License at https://opensource.org/licenses/MIT

.RELEASE NOTES
    20261223 - Initial release

.EXAMPLE
    Run the following command with administrative user rights:

    powershell.exe -ExecutionPolicy Bypass -File .\Detect-HEVCVideoExtensions.ps1

    When using this on Microsoft Intune, use this as a detection method.
    Run the installation in System context and use 64-bit PowerShell on 64-bit clients.

    More information:
    https://learn.microsoft.com/en-us/intune/intune-service/apps/apps-win32-add

#>

# Treat errors as terminating so the catch block handles detection failures.
$ErrorActionPreference = 'Stop'

# Paid retail package (Microsoft Store Product ID: 9NMZLZ57R3T7)
# URL: https://www.microsoft.com/store/productId/9NMZLZ57R3T7
$PackageName = 'Microsoft.HEVCVideoExtensions'
$PackageFamilyName = 'Microsoft.HEVCVideoExtensions_8wekyb3d8bbwe'

# Minimum required version; newer versions also satisfy detection.
$MinimumVersion = [version]'2.4.1.0'

try {
    # Query all user profiles and match the exact retail package identity.
    # Exclude packages that are only staged, and keep the result as an array.
    $Packages = @(Get-AppxPackage -AllUsers -Name $PackageName | Where-Object { ($_.PackageFamilyName -eq $PackageFamilyName) -and ($_.PackageUserInformation.InstallState -contains 'Installed') })

    # Return a non-zero exit code if no installed retail package was found.
    if ($Packages.Count -eq 0) {
        Write-Output 'NOT DETECTED: Paid retail variant of HEVC Video Extensions is not installed.'
        exit 1
    }

    # Compare versions as version objects rather than strings.
    $CompliantPackages = @($Packages | Where-Object { ([version]$_.Version -ge $MinimumVersion) })

    # Return a non-zero exit code if no installed version meets the minimum requirement.
    if ($CompliantPackages.Count -eq 0) {
        Write-Output "NOT DETECTED: Installed retail version(s) $($Packages.Version -join ', ') do not meet the minimum required version $MinimumVersion."
        exit 1
    }

    # Write detection details to STDOUT. Intune requires output and exit code 0
    # to mark a Win32 application as detected.
    foreach ($Package in $CompliantPackages) {
        Write-Output "DETECTED: $($Package.Name)"
        Write-Output "VERSION:  $($Package.Version)"
        Write-Output "MINIMUM REQUIRED VERSION: $MinimumVersion"
    }

    exit 0
}
catch {
    # Report query failures for troubleshooting and mark the app as not detected.
    Write-Output "NOT DETECTED: $($_.Exception.Message)"
    exit 1
}
