function Collect-Services {
    $perf = @{}
    $created = @{}
    try {
        foreach ($p in Get-CimInstance Win32_PerfRawData_PerfProc_Process -Filter 'IDProcess>0') { $perf[[uint32]$p.IDProcess] = $p }
        foreach ($p in Get-CimInstance Win32_Process -Property ProcessId, CreationDate) { $created[[uint32]$p.ProcessId] = $p.CreationDate }
    } catch { $script:result.partial = $true }
    $failures = @{}
    try {
        # Service Control Manager logs 7031/7034 when a service dies on its own, naming it by display name.
        $events = Get-WinEvent -FilterHashtable @{LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7031, 7034; StartTime = (Get-Date).AddHours(-24)} -MaxEvents 5000 -ErrorAction Stop
        foreach ($event in $events) { $failures[[string]$event.Properties[0].Value]++ }
    } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $script:result.partial = $true } }
    $dependencies = @{}
    try {
        foreach ($s in Get-Service -ErrorAction Stop) {
            $names = @($s.ServicesDependedOn | ForEach-Object { [string]$_.Name } | Where-Object { $_ })
            $joined = ''
            foreach ($name in $names) {
                if (($joined.Length + $name.Length + 1) -gt 512) { break }
                $joined = if ($joined) { "$joined;$name" } else { $name }
            }
            if ($joined) { $dependencies[[string]$s.Name] = $joined }
        }
    } catch { $script:result.partial = $true }
    $services = @(Get-CimInstance Win32_Service)
    $sharing = @{}
    foreach ($service in $services) { if ($service.ProcessId -gt 0) { $sharing[[uint32]$service.ProcessId]++ } }
    $now = Get-Date
    foreach ($service in $services) {
        $metrics = @{
            up = Metric ([int]($service.State -eq 'Running')) '1'
            expected_running = Metric ([int]($service.StartMode -eq 'Auto')) '1'
            exit_code = Metric $service.ExitCode '1'
            restarts = Metric ([int]$failures[$service.DisplayName] + [int]$failures[$service.Name]) '{restart}'
            restart_window_hours = Metric 24 'h'
        }
        $processId = [uint32]$service.ProcessId
        if ($processId -gt 0) {
            $metrics.shared_process = Metric ([int]($sharing[$processId] -gt 1)) '1'
            if ($created.ContainsKey($processId)) { $metrics.uptime = Metric ($now - $created[$processId]).TotalSeconds 's' }
            if ($perf.ContainsKey($processId)) {
                $p = $perf[$processId]
                $metrics.cpu_time = Metric ($p.PercentProcessorTime / 1e7) 's' 'counter'
                $metrics.read_bytes = Metric $p.IOReadBytesPersec 'By' 'counter'
                $metrics.write_bytes = Metric $p.IOWriteBytesPersec 'By' 'counter'
                $metrics.working_set = Metric $p.WorkingSet 'By'
                $metrics.handle_count = Metric $p.HandleCount '1'
                $metrics.thread_count = Metric $p.ThreadCount '1'
            }
        }
        $account = $service.StartName
        $serviceType = [string]$service.ServiceType
        if (-not $account -or $serviceType -eq 'Unknown') {
            # Per-user services (name_<hex>) are not fully described by WMI; the registry holds the real type and account.
            $reg = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($service.Name)" -ErrorAction SilentlyContinue
            if ($reg) {
                if (-not $account) { $account = $reg.ObjectName }
                if (-not $account -and $service.Name -match '^(.+)_[0-9a-f]+$') { $account = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($Matches[1])" -ErrorAction SilentlyContinue).ObjectName }
                if ($serviceType -eq 'Unknown' -and $null -ne $reg.Type) {
                    $type = [int]$reg.Type
                    $kind = if ($type -band 0x20) { 'Share Process' } elseif ($type -band 0x10) { 'Own Process' } elseif ($type -band 0x1) { 'Kernel Driver' } elseif ($type -band 0x2) { 'File System Driver' } else { 'Unknown' }
                    if ($type -band 0x40) { $kind += ' (User Service Instance)' } elseif ($type -band 0x60 -eq 0x60) { $kind += ' (User Service)' }
                    $serviceType = $kind
                }
            }
        }
        if (-not (Add-Record $service.Name @{name = $service.Name; display_name = $service.DisplayName; state = $service.State; start_mode = $service.StartMode; pid = $service.ProcessId; exit_code = $service.ExitCode; path = $service.PathName; account = $account; service_type = $serviceType; depends_on = [string]$dependencies[$service.Name]} $metrics)) { break }
    }
}
