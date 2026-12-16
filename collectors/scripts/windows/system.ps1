function Collect-System {
    $os = Get-CimInstance Win32_OperatingSystem
    $computer = Get-CimInstance Win32_ComputerSystem
    $bios = Get-CimInstance Win32_BIOS
    $product = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue
    $board = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue
    $placeholder = '^(|system (manufacturer|product name|version)|to be filled by o\.e\.m\.|default string|not specified|none|unknown)$'
    $firstReal = { foreach ($value in $args) { if (([string]$value).Trim() -notmatch $placeholder) { return ([string]$value).Trim() } } '' }
    $serial = [string](& $firstReal $bios.SerialNumber $product.IdentifyingNumber $board.SerialNumber)
    if (-not $serial) { $serial = $null }
    $machineGuid = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction SilentlyContinue).MachineGuid
    $loggedInUsers = @()
    try {
        $loggedInUsers = @(Get-CimInstance Win32_LogonSession -Filter 'LogonType=2 OR LogonType=10 OR LogonType=11' | ForEach-Object {
            Get-CimAssociatedInstance -InputObject $_ -Association Win32_LoggedOnUser | ForEach-Object { $_.Domain + '\' + $_.Name }
        } | Sort-Object -Unique)
    } catch {}
    $fqdn = ''
    try { $fqdn = [Net.Dns]::GetHostEntry('localhost').HostName } catch {}
    $metrics = @{
        up = (Metric 1 '1')
        uptime = (Metric ((Get-Date).ToUniversalTime() - $os.LastBootUpTime.ToUniversalTime()).TotalSeconds 's')
        memory_total = (Metric ([double]$os.TotalVisibleMemorySize * 1024) 'By')
        memory_available = (Metric ([double]$os.FreePhysicalMemory * 1024) 'By')
        memory_used = (Metric (([double]$os.TotalVisibleMemorySize - [double]$os.FreePhysicalMemory) * 1024) 'By')
        memory_used_percent = (Metric (100 * (1 - [double]$os.FreePhysicalMemory / [double]$os.TotalVisibleMemorySize)) '%')
        swap_total = (Metric ([double]$os.SizeStoredInPagingFiles * 1024) 'By')
        swap_used = (Metric (([double]$os.SizeStoredInPagingFiles - [double]$os.FreeSpaceInPagingFiles) * 1024) 'By')
        process_count = (Metric $os.NumberOfProcesses '{process}')
    }
    if ($os.SizeStoredInPagingFiles -gt 0) { $metrics.swap_used_percent = Metric (100 * ([double]$os.SizeStoredInPagingFiles - [double]$os.FreeSpaceInPagingFiles) / [double]$os.SizeStoredInPagingFiles) '%' }
    try {
        $cpu = Get-CimInstance Win32_PerfRawData_PerfOS_Processor -Filter "Name='_Total'"
        if ($null -eq $cpu) { throw 'CPU raw counters unavailable' }
        $metrics.cpu_user = Metric ([double]$cpu.PercentUserTime / 1e7) 's' 'counter'
        $metrics.cpu_system = Metric ([double]$cpu.PercentPrivilegedTime / 1e7) 's' 'counter'
        $metrics.cpu_idle = Metric ([double]$cpu.PercentIdleTime / 1e7) 's' 'counter'
    } catch { $script:result.partial = $true }
    $coreReadings = @()
    try {
        $cpuSamples = @(Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor)
        foreach ($sample in $cpuSamples) {
            $inst = [string]$sample.Name
            if ($inst -eq '_Total') {
                if ($null -ne $sample.PercentProcessorTime) { $metrics.cpu_percent = Metric $sample.PercentProcessorTime '%' }
                else { $script:result.partial = $true }
                continue
            }
            $idx = 0
            if (-not [int]::TryParse($inst, [ref]$idx)) { continue }
            if ($null -eq $sample.PercentProcessorTime) { continue }
            $coreReadings += [pscustomobject]@{ index = $idx; value = [double]$sample.PercentProcessorTime }
        }
        if (-not $metrics.ContainsKey('cpu_percent')) { $script:result.partial = $true }
    } catch { $script:result.partial = $true }
    $processors = @(Get-CimInstance Win32_Processor)
    $cpuInfo = $processors[0]
    $cpuPhysicalCores = if ($processors.Count -gt 0) { [int](($processors | Measure-Object -Property NumberOfCores -Sum).Sum) } else { 0 }
    $cpuLogical = if ($processors.Count -gt 0) { [int](($processors | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum) } else { [int]$computer.NumberOfLogicalProcessors }
    if ($cpuPhysicalCores -gt 0) { $metrics.cpu_cores = Metric $cpuPhysicalCores '1' }
    if ($cpuLogical -gt 0) { $metrics.cpu_logical_processors = Metric $cpuLogical '1' }
    if ($processors.Count -gt 0) {
        $maxMhz = [double](($processors | Measure-Object -Property MaxClockSpeed -Maximum).Maximum)
        $curMhz = [double](($processors | Measure-Object -Property CurrentClockSpeed -Average).Average)
        if ($maxMhz -gt 0) { $metrics.cpu_max_frequency_ghz = Metric ([math]::Round($maxMhz / 1000.0, 3)) 'GHz' }
        if ($curMhz -gt 0) {
            $curGhz = [math]::Round($curMhz / 1000.0, 3)
            $metrics.cpu_current_frequency_ghz = Metric $curGhz 'GHz'
            $metrics.cpu_min_frequency_ghz = Metric $curGhz 'GHz'
        }
    }
    try {
        $procPerf = @(Get-Process -ErrorAction Stop | Select-Object HandleCount, Threads)
        $handleCount = [uint64](($procPerf | Measure-Object -Property HandleCount -Sum).Sum)
        if ($handleCount -gt 0) { $metrics.cpu_handle_count = Metric $handleCount '1' }
        $threadCount = [uint64](($procPerf | ForEach-Object { $_.Threads.Count } | Measure-Object -Sum).Sum)
        if ($threadCount -gt 0) { $metrics.cpu_thread_count = Metric $threadCount '1' }
    } catch { $script:result.partial = $true }
    try {
        $sys = Get-CimInstance Win32_PerfFormattedData_PerfOS_System
        if ($null -ne $sys.ProcessorQueueLength) { $metrics.cpu_queue_length = Metric ([double]$sys.ProcessorQueueLength) '{thread}' }
    } catch { $script:result.partial = $true }
    [void](Add-Record 'host' @{hostname = $env:COMPUTERNAME; fqdn = $fqdn; domain = [string]$computer.Domain; os = 'windows'; os_name = $os.Caption; os_version = $os.Version; manufacturer = (& $firstReal $computer.Manufacturer $product.Vendor $board.Manufacturer); model = (& $firstReal $computer.Model $product.Name $board.Product); host_id = $machineGuid; product_type = [int]$os.ProductType; logged_in_users = $loggedInUsers; serial = $serial
        cpu_model = [string]$cpuInfo.Name; cpu_logical_cores = [int]$computer.NumberOfLogicalProcessors} $metrics)
    foreach ($core in ($coreReadings | Sort-Object index)) {
        $name = [string]$core.index
        if (-not (Add-Record ("cpu:" + $name) @{ cpu = $name } @{ usage_per_core = (Metric $core.value '%') })) { return }
    }
}
