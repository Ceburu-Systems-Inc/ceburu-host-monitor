$encoded = $script:result | ConvertTo-Json -Depth 16 -Compress
if ([Text.Encoding]::UTF8.GetByteCount($encoded) -gt $script:budget) { $encoded = '{"error":"collector envelope exceeds output limit"}' }
[Console]::Out.Write($encoded)