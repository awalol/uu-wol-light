param(
    [Parameter(Mandatory = $true)]
    [string[]]$Sources,
    [Parameter(Mandatory = $true)]
    [string]$Output,
    [ValidateSet('le', 'be')]
    [string]$Endian = 'le',
    [string[]]$ExtraArguments = @()
)

$ErrorActionPreference = 'Stop'
$workspacePath = Split-Path -Parent $PSScriptRoot
$zigPath = if ($env:UU_WOL_ZIG) { $env:UU_WOL_ZIG } else { Join-Path $PSScriptRoot '.cache\zig-windows-x86_64-0.13.0\zig.exe' }
if (!(Test-Path -LiteralPath $zigPath)) { throw 'Zig is missing. Run: python tools/bootstrap.py' }
$objcopyPath = (Get-Command llvm-objcopy -ErrorAction Stop).Source
$targetName = if ($Endian -eq 'le') { 'mipsel-linux-musl' } else { 'mips-linux-musl' }
$absoluteOutput = [System.IO.Path]::GetFullPath($Output, (Get-Location).Path)
$outputDirectory = Split-Path -Parent $absoluteOutput
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
$untrimmedOutput = $absoluteOutput + '.untrimmed'

$compilerArguments = @(
    'cc', '-target', $targetName, '-mcpu=mips32r2', '-msoft-float',
    '-Oz', '-flto', '-static', '-s', '-ffunction-sections', '-fdata-sections',
    '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
    '-Wl,--gc-sections', '-Wl,-z,stack-size=131072',
    '-Wall', '-Wextra', '-D_GNU_SOURCE'
) + $ExtraArguments + $Sources + @('-o', $untrimmedOutput)

& $zigPath @compilerArguments
if ($LASTEXITCODE -ne 0) { throw "MIPS compilation failed: $LASTEXITCODE" }
& $objcopyPath '--remove-section=.pdr' '--remove-section=.comment' $untrimmedOutput $absoluteOutput
if ($LASTEXITCODE -ne 0) { throw "ELF trimming failed: $LASTEXITCODE" }
Remove-Item -LiteralPath $untrimmedOutput
Get-Item -LiteralPath $absoluteOutput | Select-Object FullName, Length
