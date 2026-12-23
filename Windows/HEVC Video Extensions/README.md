# HEVC Video Extensions – Intune detection script

[Detect-HEVCVideoExtensions.ps1](./Detect-HEVCVideoExtensions.ps1) is a PowerShell detection script for deploying the paid retail version of HEVC Video Extensions as a Win32 application through Microsoft Intune.

The script checks whether the configured minimum version or a newer version is installed for at least one user on the device. It does not install, update, or remove any packages.

## HEVC Video Extensions variants

| Variant | Name | Microsoft Store Product ID | URL |
| --- | --- | --- | --- |
| Retail | HEVC Video Extensions | `9NMZLZ57R3T7` | [Microsoft Store](https://www.microsoft.com/store/productId/9NMZLZ57R3T7) |
| OEM | HEVC Video Extensions from Device Manufacturer | `9N4WGH0Z6VHQ` | [Microsoft Store](https://www.microsoft.com/store/productId/9N4WGH0Z6VHQ) |

Organizations with an applicable HEVC volume license may also download the retail variant from the [Microsoft 365 admin center](https://admin.microsoft.com/) under **Billing > Your products > Volume licensing > View downloads and keys**. Availability depends on the licensing agreement and assigned permissions.

According to the [Microsoft 365 Modern Work Plan Comparison – Enterprise](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/bade/documents/products-and-services/en-us/education/Modern-Work-Plan-Comparison-Enterprise.pdf) (December 2026, Add-on subscriptions, page 13), HEVC is available as an add-on for Microsoft 365 E3, E5, E7, F1 and F3, and Windows 11 Enterprise E3 and E5. It is not automatically included in these plans.

For more information, see [Download volume licensing products](https://learn.microsoft.com/en-us/microsoft-365/commerce/licenses/download-vl-products) and the [Microsoft Product Terms](https://www.microsoft.com/licensing/terms/en-US/productoffering/WindowsDesktopOperatingSystem/all).

## Detection criteria

The application is detected when all of the following conditions are met:

- The package name is `Microsoft.HEVCVideoExtensions` and the package family name is `Microsoft.HEVCVideoExtensions_8wekyb3d8bbwe`.
- The package is installed for at least one user on the device.
- The installed version is equal to or newer than the configured minimum version.

The OEM variant (`Microsoft.HEVCVideoExtension`) and packages that are only staged are excluded from detection.

## Configuration

Set the minimum required version in the script before deploying it. For example:

```powershell
$MinimumVersion = [version]'2.4.1.0'
```

The version comparison uses the PowerShell `[version]` type and the `-ge` operator, so both the specified version and newer versions satisfy detection.

> [!NOTE]
> Version `2.4.1.0` is used here to illustrate detection behavior, not as a recommended production baseline. The supplied script defaults to `2.4.1.0` also as an example. Choose an appropriate, up-to-date minimum version for your deployment.

## Microsoft Intune detection method

When creating or editing a **Windows app (Win32)** in the Microsoft Intune admin center, open **Detection rules** and configure the detection method as follows:

| Setting | Value |
| --- | --- |
| Rules format | Use a custom detection script |
| Script file | `Detect-HEVCVideoExtensions.ps1` |
| Run script as 32-bit process on 64-bit clients | No |
| Enforce script signature check | No, if the script is unsigned |

The detection script is encoded as UTF-8 with BOM. System context is required to query all user profiles without relying on the signed-in user having administrative rights.

Intune detects the application when the script exits with code `0` and writes output to STDOUT, provided no errors are written to STDERR. A non-zero exit code indicates the application is not detected.

## Manual testing

Run the following command in an elevated Windows PowerShell session from the directory containing the script:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Detect-HEVCVideoExtensions.ps1
```

To list both variants and their installation states for troubleshooting, run:

```powershell
Get-AppxPackage -AllUsers -Name "Microsoft.HEVC*" | Format-List Name, Version, PackageFamilyName, PackageUserInformation
```

## Expected results

With the example minimum version set to `2.4.1.0`:

| Scenario | Exit code | Intune detection status |
| --- | --- | --- |
| Retail version 2.4.1.0 installed | 0 | Detected |
| Retail version 2.4.87.0 installed | 0 | Detected |
| Retail version below 2.4.1.0 installed | 1 | Not detected |
| Only the OEM version installed | 1 | Not detected |
| Both variants installed, retail version meets the requirement | 0 | Detected |
| Retail package only staged | 1 | Not detected |
| No matching package installed | 1 | Not detected |
| Package query fails | 1 | Not detected |

Example output when the required retail version is installed:

```text
DETECTED: Microsoft.HEVCVideoExtensions
VERSION:  2.4.1.0
MINIMUM REQUIRED VERSION: 2.4.1.0
```

## Limitations

- Detection succeeds when at least one user has a qualifying retail version installed. It does not verify that all user profiles have been updated or that no older versions remain.
- The script does not check Microsoft Store purchase or license status.
- Detection does not verify that HEVC playback works.
