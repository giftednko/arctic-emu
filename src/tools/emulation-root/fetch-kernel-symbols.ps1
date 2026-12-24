# Downloads the public symbols (the PDB) of the root's ntoskrnl.exe from Microsoft's symbol server into the root's
# symbol store, root\symbols\<pdb>\<GUID><age>\<pdb>. The emulated kernel finds there the routines and variables the
# kernel does not export.
# Usage: .\fetch-kernel-symbols.ps1 -Root "root"

param(
    [Parameter(Mandatory = $true)]
    [string] $Root
)

$ErrorActionPreference = 'Stop'
$image = Join-Path $Root 'filesys\c\windows\system32\ntoskrnl.exe'
if (-not (Test-Path $image)) {
    Write-Host 'The root has no ntoskrnl.exe, so no kernel symbols are fetched.'
    exit 0
}

$bytes = [System.IO.File]::ReadAllBytes((Resolve-Path $image))
$ntHeaders = [BitConverter]::ToInt32($bytes, 0x3C)
$sectionCount = [BitConverter]::ToUInt16($bytes, $ntHeaders + 6)
$optionalHeader = $ntHeaders + 0x18
$sections = $optionalHeader + [BitConverter]::ToUInt16($bytes, $ntHeaders + 0x14)
$debugRva = [BitConverter]::ToUInt32($bytes, $optionalHeader + 112 + 6 * 8)
$debugSize = [BitConverter]::ToUInt32($bytes, $optionalHeader + 112 + 6 * 8 + 4)

function Get-FileOffset([uint32] $Rva) {
    for ($i = 0; $i -lt $sectionCount; $i++) {
        $header = $sections + $i * 40
        $virtualAddress = [BitConverter]::ToUInt32($bytes, $header + 12)
        $rawSize = [BitConverter]::ToUInt32($bytes, $header + 16)
        if ($Rva -ge $virtualAddress -and $Rva -lt $virtualAddress + $rawSize) {
            return [BitConverter]::ToUInt32($bytes, $header + 20) + ($Rva - $virtualAddress)
        }
    }
    return -1
}

$directory = Get-FileOffset $debugRva
for ($entry = 0; $directory -ge 0 -and $entry + 28 -le $debugSize; $entry += 28) {
    $header = $directory + $entry
    $record = [BitConverter]::ToUInt32($bytes, $header + 24)
    # A CodeView entry whose record is RSDS: the GUID, the age and the name of the PDB.
    if ([BitConverter]::ToUInt32($bytes, $header + 12) -ne 2 -or [BitConverter]::ToUInt32($bytes, $record) -ne 0x53445352) {
        continue
    }

    $guid = New-Object System.Guid -ArgumentList (, [byte[]] $bytes[($record + 4)..($record + 19)])
    $age = [BitConverter]::ToUInt32($bytes, $record + 20)
    $nameEnd = [Array]::IndexOf($bytes, [byte] 0, $record + 24)
    $name = Split-Path -Leaf ([Text.Encoding]::ASCII.GetString($bytes, $record + 24, $nameEnd - $record - 24))
    $key = $guid.ToString('N').ToUpperInvariant() + $age.ToString('X')
    $target = Join-Path $Root "symbols\$name\$key\$name"
    if (Test-Path $target) {
        Write-Host "$target is there already."
        exit 0
    }

    $url = "https://msdl.microsoft.com/download/symbols/$name/$key/$name"
    New-Item -ItemType Directory -Path (Split-Path $target) -Force | Out-Null
    Write-Host "$url -> $target"
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $url -OutFile $target -UseBasicParsing
    }
    catch {
        Remove-Item -Path $target -ErrorAction SilentlyContinue
        Write-Host "The kernel's symbols could not be downloaded: $($_.Exception.Message)"
    }
    exit 0
}

Write-Host 'ntoskrnl.exe names no PDB, so no kernel symbols are fetched.'
