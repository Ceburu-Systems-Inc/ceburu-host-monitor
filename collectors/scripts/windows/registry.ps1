function Collect-Registry {
    if (-not $options.registry_paths) { throw 'registry requires an explicit key allowlist' }
    foreach ($path in $options.registry_paths) {
        if ($path -notmatch '^(HKLM:|HKCU:|Registry::HKEY_LOCAL_MACHINE|Registry::HKEY_CURRENT_USER)\\') { throw 'registry paths must explicitly identify HKLM or HKCU keys' }
        $key = Get-Item -LiteralPath $path
        try {
            foreach ($name in $key.GetValueNames()) {
                $value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $bytes = [Text.Encoding]::UTF8.GetBytes(($value | ConvertTo-Json -Depth 8 -Compress))
                if ($bytes.Length -gt $readCap) { $script:result.partial = $true; continue }
                if (-not (Add-Record ($path + ':' + $name) @{path = $path; value_name = $name; kind = [string]$key.GetValueKind($name); sha256 = (SHA256-Bytes $bytes)})) { return }
            }
        } finally { $key.Close() }
    }
}