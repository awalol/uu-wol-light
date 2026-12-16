param(
    [ValidateSet('le', 'be')]
    [string]$Endian = 'le',
    [ValidateRange(1, 8)]
    [int]$Jobs = 4,
    [ValidateSet('mips', 'x86_64')]
    [string]$Architecture = 'mips'
)

# Build the unmodified official BearSSL 0.6 sources as an LTO archive.
# The executable linker discards unreferenced archive members.
$ErrorActionPreference = 'Stop'
$workspacePath = Split-Path -Parent $PSScriptRoot
$zigPath = if ($env:UU_WOL_ZIG) { $env:UU_WOL_ZIG } else { Join-Path $PSScriptRoot '.cache\zig-windows-x86_64-0.13.0\zig.exe' }
$sourceDirectory = if ($env:UU_WOL_BEARSSL) { $env:UU_WOL_BEARSSL } else { Join-Path $PSScriptRoot '.cache\bearssl-0.6' }
if (!(Test-Path -LiteralPath $zigPath) -or !(Test-Path -LiteralPath $sourceDirectory)) {
    throw 'Build dependencies are missing. Run: python tools/bootstrap.py'
}
$buildLabel = if ($Architecture -eq 'x86_64') { 'x86_64' } else { $Endian }
$outputDirectory = Join-Path $workspacePath "build\bearssl-$buildLabel"
$targetName = if ($Architecture -eq 'x86_64') { 'x86_64-linux-musl' } elseif ($Endian -eq 'le') { 'mipsel-linux-musl' } else { 'mips-linux-musl' }
$includeDirectory = Join-Path $sourceDirectory 'inc'
$privateDirectory = Join-Path $sourceDirectory 'src'
$archivePath = Join-Path $outputDirectory 'libbearssl.a'
$cacheFile = Join-Path $outputDirectory 'compiler-flags.txt'
$cpuFlags = if ($Architecture -eq 'mips') { @('-mcpu=mips32r2', '-msoft-float') } else { @() }
$compileFlags = @('cc', '-target', $targetName) + $cpuFlags + @(
    '-Oz', '-flto', '-ffunction-sections', '-fdata-sections',
    '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
    '-DBR_USE_URANDOM=1', '-DBR_USE_UNIX_TIME=1',
    '-I', $includeDirectory, '-I', $privateDirectory
)
$cacheSignature = "$((& $zigPath version) -join '')`n$($compileFlags -join "`n")"
New-Item -ItemType Directory -Force -Path $outputDirectory | Out-Null
$reuseObjects = (Test-Path -LiteralPath $cacheFile) -and
    ((Get-Content -LiteralPath $cacheFile -Raw).TrimEnd() -eq $cacheSignature.TrimEnd())
$sources = @(Get-ChildItem -LiteralPath $privateDirectory -Recurse -Filter '*.c' |
    Sort-Object FullName)
if ($sources.Count -eq 0) { throw 'BearSSL C sources were not found' }
if (($sources | Group-Object BaseName | Where-Object Count -gt 1).Count -gt 0) {
    throw 'BearSSL has duplicate object basenames; update object naming before building'
}
$newestHeader = (Get-ChildItem -LiteralPath $includeDirectory, $privateDirectory -Recurse -Filter '*.h' |
    Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1).LastWriteTimeUtc
$pending = @($sources | Where-Object {
    $objectPath = Join-Path $outputDirectory ($_.BaseName + '.o')
    if (!$reuseObjects -or !(Test-Path -LiteralPath $objectPath)) { return $true }
    $objectTime = (Get-Item -LiteralPath $objectPath).LastWriteTimeUtc
    return $objectTime -lt $_.LastWriteTimeUtc -or $objectTime -lt $newestHeader
})
Write-Output "BearSSL $targetName`: $($pending.Count) of $($sources.Count) objects need compilation"
$buildResults = @($pending | ForEach-Object -ThrottleLimit $Jobs -Parallel {
    $compilerPath = $using:zigPath
    $objectDirectory = $using:outputDirectory
    $arguments = $using:compileFlags
    $objectPath = Join-Path $objectDirectory ($_.BaseName + '.o')
    $compilerOutput = (& $compilerPath @arguments '-c' $_.FullName '-o' $objectPath 2>&1 | Out-String)
    [pscustomobject]@{
        Name = $_.Name
        ExitCode = $LASTEXITCODE
        Output = $compilerOutput
    }
})
$failed = @($buildResults | Where-Object ExitCode -ne 0)
if ($failed.Count -ne 0) {
    $failed | ForEach-Object { Write-Output "$($_.Name): $($_.Output)" }
    throw "BearSSL compilation failed for $($failed.Count) objects"
}
$objectPaths = @($sources | ForEach-Object { Join-Path $outputDirectory ($_.BaseName + '.o') })
& $zigPath 'ar' 'rcs' $archivePath @objectPaths
if ($LASTEXITCODE -ne 0) { throw "BearSSL archive creation failed: $LASTEXITCODE" }
Set-Content -LiteralPath $cacheFile -Value $cacheSignature -NoNewline
Get-Item -LiteralPath $archivePath | Select-Object FullName, Length
