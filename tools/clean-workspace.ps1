[CmdletBinding(SupportsShouldProcess)]
param()

$ErrorActionPreference = 'Stop'
$workspace = [System.IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot)).TrimEnd('\')
$keep = @{
    tools = @('README.md','bootstrap.py','clean-workspace.ps1','build-bearssl.ps1','build-mips.ps1',
        'make-anchor.py','make-guest-initramfs.py','make-ipk.py','make-release.py','mips-guest.py','test-init.c')
    analysis = @('README.md','sample-manifest.json','protocol-audit.md','lan-audit.md','UU-WOL-findings.md',
        'original-fixtures.json','protobuf-tables.json','protobuf-reference.jsonl','protobuf-more.jsonl',
        'DigiCertGlobalRootG3.crt','evidence','mips_scan.py','original_oracle.py','protobuf_tables.py',
        'ExportUU.py','FocusUU.py','readable_export.py')
}
$entries = @()
foreach ($name in @('tools','analysis')) {
    $directory = [System.IO.Path]::GetFullPath((Join-Path $workspace $name))
    if (!(Test-Path -LiteralPath $directory -PathType Container)) { continue }
    if ($directory -ne (Join-Path $workspace $name)) { throw 'Unexpected cleanup root' }
    foreach ($item in Get-ChildItem -LiteralPath $directory -Force) {
        if ($keep[$name] -contains $item.Name) { continue }
        $target = [System.IO.Path]::GetFullPath($item.FullName)
        if (!(Split-Path -Parent $target).Equals($directory, [StringComparison]::OrdinalIgnoreCase) -or
            !$target.StartsWith($workspace + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw "Cleanup target escaped the intended directory: $target"
        }
        $isLink = ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
        $bytes = if ($isLink) { 0 } elseif ($item.PSIsContainer) {
            (Get-ChildItem -LiteralPath $target -File -Recurse -Force | Measure-Object -Property Length -Sum).Sum
        } else { $item.Length }
        $entry = [pscustomobject]@{ Path=$target; Bytes=[long]$bytes; Deleted=$false }
        if ($PSCmdlet.ShouldProcess($target, 'Remove downloaded dependency or intermediate analysis output')) {
            if ($item.PSIsContainer -and !$isLink) { Remove-Item -LiteralPath $target -Recurse -Force }
            else { Remove-Item -LiteralPath $target -Force }
            $entry.Deleted = $true
        }
        $entries += $entry
    }
}
if (!$WhatIfPreference) {
    $logDirectory = Join-Path $workspace 'build\cleanup'
    New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $entries | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $logDirectory "$stamp.json") -Encoding utf8
}
$bytes = ($entries | Where-Object Deleted | Measure-Object -Property Bytes -Sum).Sum
Write-Output "Cleaned $(@($entries | Where-Object Deleted).Count) items; estimated recovered bytes: $([long]$bytes)"
