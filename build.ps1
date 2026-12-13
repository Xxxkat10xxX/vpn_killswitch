# Сборка VpnKillSwitch.exe встроенным компилятором .NET Framework 4.x (ничего устанавливать не нужно)
param([string]$Out = "")
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if (-not $Out) { $Out = "$root\VpnKillSwitch.exe" }
$fw = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
if (-not (Test-Path "$fw\csc.exe")) { $fw = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319' }

& "$fw\csc.exe" /nologo /target:winexe /optimize+ /platform:anycpu /codepage:65001 `
    /out:"$Out" `
    /win32manifest:"$root\src\app.manifest" `
    /win32icon:"$root\src\app.ico" `
    /resource:"$root\src\app.ico,VpnKillSwitch.app.ico" `
    /lib:"$fw\WPF" `
    /r:System.dll /r:System.Core.dll /r:System.Management.dll /r:System.Numerics.dll /r:System.Xml.dll `
    /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:Microsoft.CSharp.dll `
    /r:PresentationFramework.dll /r:PresentationCore.dll /r:WindowsBase.dll /r:System.Xaml.dll /r:WindowsFormsIntegration.dll `
    /resource:"$root\src\SettingsWindow.xaml,VpnKillSwitch.SettingsWindow.xaml" `
    /resource:"$root\src\RunningPicker.xaml,VpnKillSwitch.RunningPicker.xaml" `
    "$root\src\Program.cs" "$root\src\SettingsUi.cs"

if ($LASTEXITCODE -ne 0) { throw "Сборка не удалась" }
Write-Host "OK: $Out"
