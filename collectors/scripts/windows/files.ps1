function Collect-Files {
    if (-not $options.files) { throw 'files requires an explicit path allowlist' }
    foreach ($path in $options.files) {
        try { $attrs = File-Attributes $path }
        catch { $attrs = @{path = $path; error = $_.Exception.Message}; $script:result.partial = $true }
        if (-not (Add-Record $path $attrs)) { break }
    }
}