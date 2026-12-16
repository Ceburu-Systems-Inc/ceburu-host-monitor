function Collect-Processes {
    $hung = @{}
    $stateKnown = $false
    try {
        foreach ($p in Get-Process -ErrorAction Stop) { if (-not $p.Responding) { $hung[[int]$p.Id] = $true } }
        $stateKnown = $true
    } catch {}
    foreach ($process in Get-CimInstance Win32_Process) {
        if ($null -eq $process.CreationDate) { $script:result.partial = $true; continue }
        $created = ([DateTimeOffset]$process.CreationDate).ToUnixTimeMilliseconds()
        $metrics = @{resident_memory = (Metric $process.WorkingSetSize 'By'); virtual_memory = (Metric $process.VirtualSize 'By'); cpu_user = (Metric ([double]$process.UserModeTime / 1e7) 's' 'counter'); cpu_system = (Metric ([double]$process.KernelModeTime / 1e7) 's' 'counter'); read_bytes = (Metric $process.ReadTransferCount 'By' 'counter'); write_bytes = (Metric $process.WriteTransferCount 'By' 'counter'); threads = (Metric $process.ThreadCount '{thread}'); handles = (Metric $process.HandleCount '{handle}')}
        $attributes = @{pid = $process.ProcessId; parent_pid = $process.ParentProcessId; name = $process.Name; created_unix_ms = $created}
        $commandLine = ([string]$process.CommandLine).Trim()
        if ($commandLine) { $attributes.command_line = $commandLine.Substring(0, [Math]::Min($commandLine.Length, 1024)) }
        if ($stateKnown) { $attributes.state = $(if ($hung.ContainsKey([int]$process.ProcessId)) { 'not_responding' } else { 'running' }) }
        if (-not (Add-Record ('{0}:{1}' -f $process.ProcessId, $created) $attributes $metrics)) { break }
    }
}