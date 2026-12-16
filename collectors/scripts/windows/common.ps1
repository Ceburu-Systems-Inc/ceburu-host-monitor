$ErrorActionPreference = 'Stop'
# Windows PowerShell must not inherit a PowerShell 7 module search path.
$env:PSModulePath = Join-Path $PSHOME 'Modules'
try { [Console]::InputEncoding = [Text.UTF8Encoding]::new($false) } catch {}
try { [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false) } catch {}
$ProgressPreference = 'SilentlyContinue'
$request = $(if ($null -ne $localInput) { $localInput } else { [Console]::In.ReadToEnd() }) | ConvertFrom-Json
$group = [string]$request.group
$options = $request.options
$script:limit = [Math]::Max(1, [Math]::Min(100000, [int]$request.max_records))
$script:budget = [Math]::Max(128, [int]$request.max_bytes)
$script:result = @{records = [Collections.Generic.List[object]]::new(); partial = $false}
$script:usedBytes = 512
$readCap = 16MB

function Add-Record($id, $attributes, $metrics = $null) {
    if ($script:result.records.Count -ge $script:limit) { $script:result.partial = $true; return $false }
    $row = @{id = [string]$id; attributes = $attributes}
    if ($null -ne $metrics) { $row.metrics = $metrics }
    $size = [Text.Encoding]::UTF8.GetByteCount(($row | ConvertTo-Json -Depth 16 -Compress)) + 1
    if ($script:usedBytes + $size -gt $script:budget) {
        $script:result.partial = $true
        return $false
    }
    $script:result.records.Add($row)
    $script:usedBytes += $size
    return $true
}
function Metric($value, $unit, $kind = 'gauge') { return @{value = [double]$value; unit = $unit; type = $kind} }
function SHA256-Bytes([byte[]]$bytes) {
    $hash = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($hash.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant() }
    finally { $hash.Dispose() }
}
function File-Attributes([string]$path) {
    $info = Get-Item -LiteralPath $path -Force
    $attrs = @{path = $info.FullName; size_bytes = $info.Length; modified_at = $info.LastWriteTimeUtc.ToString('o'); attributes = [string]$info.Attributes}
    if ($info.PSIsContainer -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        $attrs.hash_status = 'not_regular'; $script:result.partial = $true
    } elseif ($info.Length -gt $readCap) {
        $attrs.hash_status = 'read_limit'; $script:result.partial = $true
    } else {
        $stream = [IO.File]::Open($info.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try {
            if ($stream.Length -gt $readCap) { $attrs.hash_status = 'read_limit'; $script:result.partial = $true }
            else {
                $hash = [Security.Cryptography.SHA256]::Create()
                try { $attrs.sha256 = ([BitConverter]::ToString($hash.ComputeHash($stream))).Replace('-', '').ToLowerInvariant() }
                finally { $hash.Dispose() }
            }
        } finally { $stream.Dispose() }
    }
    return $attrs
}
