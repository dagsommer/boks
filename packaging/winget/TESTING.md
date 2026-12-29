# Testing a winget manifest on Windows

What `render.sh` and `validate.py` cannot check, because it needs Windows: that `winget`
itself accepts the manifests, installs the package as a standard user, puts `boks` on the
`PATH`, and removes it again. These are the same things the winget-pkgs pipeline does, and the
winget-pkgs pull request checklist asks for the first two.

This file is written to be handed to someone, or to Copilot, who has a Windows 11 machine and
no other context. It changes nothing in this repository and nothing outside the machine it runs
on, and every step prints something to compare against what is written here.

**Set `$Version` and `$Digest` first, then run the sections in order.** Stop at the first step
that does not match and report that step, with its exact output.

```powershell
$Version = "0.2.1"
$Digest  = "00DB9D6C2D7A2D812F80516E313851056D04356142A2DD3CC3972BFB599FA161"  # boks_0.2.1_windows_amd64.zip
$Branch  = "dagsommer.boks-$Version"   # a branch of github.com/dagsommer/winget-pkgs
```

## 0. Prerequisites

Use a normal (non-elevated) PowerShell for everything except step 0b.

```powershell
winget --version          # any current release; note it in your report
[System.Environment]::OSVersion.Version   # Windows 11 is build 22000 or higher; the manifest needs 10.0.22000.0
```

**0b. Allow local manifests, once, in an *elevated* PowerShell.** Without it
`winget install --manifest` is refused. This is a winget setting on this machine and nothing else:

```powershell
winget settings --enable LocalManifestFiles
```

## 1. Fetch the three manifest files

```powershell
$Base = "https://raw.githubusercontent.com/dagsommer/winget-pkgs/$Branch/manifests/d/dagsommer/boks/$Version"
$Dir  = Join-Path $env:TEMP "boks-winget-$Version"
New-Item -ItemType Directory -Force $Dir | Out-Null
"dagsommer.boks.yaml","dagsommer.boks.installer.yaml","dagsommer.boks.locale.en-US.yaml" | ForEach-Object {
    Invoke-WebRequest "$Base/$_" -OutFile (Join-Path $Dir $_)
}
Get-ChildItem $Dir | Select-Object Name, Length
Select-String -Path "$Dir\dagsommer.boks.installer.yaml" -Pattern "PackageVersion|InstallerUrl|InstallerSha256|ManifestVersion"
```

Expected: three files; `PackageVersion: 0.2.1`; `InstallerSha256` equal to `$Digest`; `ManifestVersion: 1.28.0`.

## 2. `winget validate`

```powershell
winget validate --manifest $Dir
```

Expected: `Manifest validation succeeded.` Any warning is worth reporting even when it succeeds,
quoted exactly.

## 3. The archive matches the manifest

```powershell
$Zip = Join-Path $env:TEMP "boks_${Version}_windows_amd64.zip"
Invoke-WebRequest "https://github.com/dagsommer/boks/releases/download/v$Version/boks_${Version}_windows_amd64.zip" -OutFile $Zip
(Get-FileHash $Zip -Algorithm SHA256).Hash -eq $Digest
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::OpenRead($Zip).Entries | Where-Object { $_.FullName -like "*boks.exe" } | Select-Object FullName
```

Expected: `True`, and an entry `boks_0.2.1_windows_amd64/boks.exe` (the manifest's
`RelativeFilePath`). If Windows or Defender blocks or removes the download, report that and stop.

## 4. `winget install --manifest`, as a standard user

```powershell
winget install --manifest $Dir --accept-source-agreements --accept-package-agreements
```

Expected: it downloads, verifies the hash, extracts, and ends `Successfully installed`, with no
UAC prompt. Report any SmartScreen or Defender dialog, and whether you had to click through it.

**Open a new terminal** (the `PATH` is read at start), then:

```powershell
Get-Command boks | Select-Object Source
boks --version
boks doctor
```

Expected: `boks` resolves under `%LOCALAPPDATA%\Microsoft\WinGet\Packages\dagsommer.boks__*\` (the
zip holds several executables that must sit together, so winget adds that directory to the user
PATH instead of making a link in `Links`; a 2026-12 test on winget 1.30 confirmed this),
`boks --version` prints `boks 0.2.1` (no `v`), and `boks doctor` runs. Doctor may
report a failing check if the Windows Hypervisor Platform is off or this is a virtual machine
without nested virtualisation; that is information, not a failure of the package. Paste its whole
output.

## 5. Uninstall

Known and not ours: after a successful uninstall winget prints "Review PATH ... Existing entries were
preserved because WinGet cannot establish their ownership" and leaves the package directory in the
user PATH. That is winget's PATH handling for a multi-file zip; it is harmless, and not something a
manifest field changes.

The winget-pkgs pipeline installs **and uninstalls** the package, and on 0.1.x
`winget uninstall dagsommer.boks` by identifier failed after a `--manifest` install. Try each of
these and report which ones work:

```powershell
winget uninstall dagsommer.boks
winget uninstall --manifest $Dir
winget list dagsommer.boks      # should list nothing afterwards
Get-Command boks -ErrorAction SilentlyContinue   # should print nothing in a new terminal
```

If a plain uninstall fails with "No installed package found matching input criteria", that is the
known `--manifest` artefact and not necessarily a package defect; say so, and report the output.

## 6. Optional: does it boot a sandbox?

Only on a machine where the Windows Hypervisor Platform is enabled
(`Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All`, then a restart).
Skip it on a virtual machine; it needs hardware virtualisation. Install again (step 4) first if
you uninstalled.

```powershell
boks daemon start
boks run --rm shell . -- uname -a
```

Expected: a Linux `uname` line. Stop afterwards with `boks daemon stop`.

## 7. Clean up, then report

```powershell
Remove-Item -Recurse -Force $Dir, $Zip
```

Report back, for each numbered step: what you ran, whether the result matched "Expected", and
the exact text of anything that did not. Also include `winget --version`, the Windows build
number, and whether the machine is physical or virtual. Do not edit any file in the boks
repository and do not open pull requests.
