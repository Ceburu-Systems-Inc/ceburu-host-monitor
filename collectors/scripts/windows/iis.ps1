function Add-Counters($metrics, $source, $map) {
    if ($null -eq $source) { return }
    foreach ($property in $map.Keys) {
        $spec = $map[$property]
        if ($null -eq $source.$property) { continue }
        $kind = if ($spec.Count -gt 2) { $spec[2] } else { 'gauge' }
        $metrics[$spec[0]] = Metric $source.$property $spec[1] $kind
    }
}
function Get-BindingCertificate($binding) {
    try {
        if ([string]$binding.protocol -ne 'https' -or -not $binding.certificateHash) { return @{} }
        $hash = [string]$binding.certificateHash
        $bindingStore = [string]$binding.certificateStoreName
        # IIS can name a store the certificate is not in (or none), so try the usual IIS stores and then every store on the machine.
        $stores = @($bindingStore, 'My', 'WebHosting') + @(Get-ChildItem 'Cert:\LocalMachine' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
        foreach ($store in @($stores | Where-Object { $_ } | Select-Object -Unique)) {
            $cert = Get-Item ('Cert:\LocalMachine\{0}\{1}' -f $store, $hash) -ErrorAction SilentlyContinue
            if ($null -ne $cert) {
                return @{ resolved = $true; store_name = $store; thumbprint = $cert.Thumbprint; subject = $cert.Subject; issuer = $cert.Issuer
                    not_before = $cert.NotBefore.ToUniversalTime().ToString('o'); not_after = $cert.NotAfter.ToUniversalTime().ToString('o'); self_signed = ($cert.Subject -eq $cert.Issuer) }
            }
        }
        return @{ resolved = $false; store_name = $bindingStore; thumbprint = $hash.ToUpperInvariant() }
    } catch { return @{} }
}
function Get-LastRecycles {
    $last = @{}
    $count = @{}
    try {
        $events = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'WAS'; Id = 5074, 5075, 5076, 5077, 5078, 5079, 5080, 5081, 5117; StartTime = (Get-Date).AddDays(-30) } -MaxEvents 200 -ErrorAction Stop
        foreach ($entry in $events) {
            if ($entry.Message -notmatch '(?i)application pool\s+[''"]([^''"]+)[''"]') { continue }
            $name = $Matches[1]
            $count[$name] = 1 + [int]$count[$name]
            if (-not $last.ContainsKey($name)) { $last[$name] = $entry.TimeCreated.ToUniversalTime().ToString('o') }
        }
    } catch {}
    return @{ last = $last; count = $count }
}
function Collect-IIS {
    # Detect IIS the same way as the C++ agent: W3SVC service, else InetStp registry.
    # WebAdministration alone is not enough — management tools may be absent while IIS runs.
    $installed = $false
    $serviceStatus = ''
    $wasStatus = ''
    try {
        $svc = Get-Service -Name 'W3SVC' -ErrorAction Stop
        $serviceStatus = [string]$svc.Status
        $installed = $true
    } catch {}
    if (-not $installed) {
        try { $installed = [bool](Test-Path 'HKLM:\SOFTWARE\Microsoft\InetStp') } catch {}
    }
    try { $wasStatus = [string](Get-Service -Name 'WAS' -ErrorAction Stop).Status } catch {}

    $workerCount = 0
    try { $workerCount = @(Get-Process -Name w3wp -ErrorAction SilentlyContinue).Count } catch {}

    $hasWebAdmin = $false
    try { $hasWebAdmin = [bool](Get-Module -ListAvailable -Name WebAdministration) } catch {}

    $hostMetrics = @{}
    if ($workerCount -ge 0) { $hostMetrics.worker_process_count = Metric $workerCount '1' }

    if (-not $installed) {
        [void](Add-Record 'iis' @{
            installation_status = 'not_installed'
            webadministration_available = $hasWebAdmin
            service_status = $serviceStatus
            was_service_status = $wasStatus
        } $hostMetrics)
        return
    }

    $uptimeSeconds = $null
    try {
        $w3 = Get-CimInstance Win32_Service -Filter "Name='W3SVC'" -ErrorAction Stop
        if ($null -ne $w3.ProcessId -and [uint32]$w3.ProcessId -gt 0) {
            $proc = Get-CimInstance Win32_Process -Filter ("ProcessId=" + [uint32]$w3.ProcessId) -ErrorAction Stop
            if ($null -ne $proc.CreationDate) {
                $uptimeSeconds = ((Get-Date).ToUniversalTime() - $proc.CreationDate.ToUniversalTime()).TotalSeconds
                $hostMetrics.service_uptime_seconds = Metric $uptimeSeconds 's'
            }
        }
    } catch { $script:result.partial = $true }

    [void](Add-Record 'iis' @{
        installation_status = 'installed'
        webadministration_available = $hasWebAdmin
        service_status = $serviceStatus
        was_service_status = $wasStatus
    } $hostMetrics)

    if ($hasWebAdmin) {
        try {
            Import-Module WebAdministration -ErrorAction Stop | Out-Null
            foreach ($site in @(Get-Website -ErrorAction Stop)) {
                $siteName = [string]$site.Name
                $appPool = ''
                try { $appPool = [string]$site.applicationPool } catch {}
                if ([string]::IsNullOrWhiteSpace($appPool)) {
                    try { $appPool = [string](Get-Item ("IIS:\Sites\" + $siteName) -ErrorAction Stop).applicationPool } catch {}
                }
                $bindings = @()
                try {
                    $bindings = @($site.Bindings.Collection | ForEach-Object {
                        (@{ protocol = [string]$_.protocol; binding = [string]$_.bindingInformation } + (Get-BindingCertificate $_))
                    })
                } catch {}
                $attrs = @{
                    kind = 'site'
                    name = $siteName
                    site_id = $site.Id
                    state = [string]$site.State
                    application_pool = $appPool
                    physical_path = [string]$site.PhysicalPath
                    bindings = $bindings
                    binding_count = [int]$bindings.Count
                }
                if (-not (Add-Record ('site:' + $site.Id) $attrs @{ started = Metric ([int]($attrs.state -eq 'Started')) '1' })) { return }
            }
            $queues = @{}
            $recycles = @{}
            try { foreach ($q in Get-CimInstance Win32_PerfFormattedData_HTTPService_HTTPServiceRequestQueues -ErrorAction Stop) { $queues[[string]$q.Name] = $q } } catch {}
            try { foreach ($r in Get-CimInstance Win32_PerfRawData_APPPOOLCountersProvider_APPPOOLWAS -ErrorAction Stop) { $recycles[[string]$r.Name] = $r } } catch {}
            $recycleHistory = Get-LastRecycles
            foreach ($pool in @(Get-ChildItem IIS:\AppPools -ErrorAction Stop)) {
                $poolName = [string]$pool.Name
                $attrs = @{
                    kind = 'application_pool'
                    name = $poolName
                    state = [string]$pool.State
                    runtime_version = [string]$pool.managedRuntimeVersion
                    pipeline_mode = [string]$pool.managedPipelineMode
                    start_mode = [string]$pool.startMode
                }
                $metrics = @{}
                Add-Counters $metrics $queues[$poolName] @{ CurrentQueueSize = @('queue_length', '{request}') }
                Add-Counters $metrics $recycles[$poolName] @{ TotalApplicationPoolRecycles = @('recycle_count', '{recycle}', 'counter') }
                if ($recycleHistory.last.ContainsKey($poolName)) { $attrs.last_recycle_at = $recycleHistory.last[$poolName] }
                $metrics.recent_recycles = Metric ([int]$recycleHistory.count[$poolName]) '{recycle}'
                try {
                    $workers = @(Get-ChildItem ("IIS:\AppPools\" + $poolName + "\WorkerProcesses") -ErrorAction SilentlyContinue)
                    $metrics.worker_process_count = Metric $workers.Count '1'
                    if ($workers.Count -gt 0) {
                        $attrs.worker_pids = @($workers | ForEach-Object { [int]$_.processId })
                    }
                } catch {}
                if (-not (Add-Record ('pool:' + $poolName) $attrs $metrics)) { return }
            }
        } catch {
            $script:result.partial = $true
            [void](Add-Record 'iis:webadmin_error' @{
                kind = 'error'
                message = [string]$_.Exception.Message
            })
        }
    }

    $workerPerf = @{}
    $instancePid = @{}
    try {
        foreach ($p in Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -Filter "Name LIKE 'w3wp%'" -ErrorAction Stop) {
            $workerPerf[[int]$p.IDProcess] = $p
            $instancePid[[string]$p.Name] = [int]$p.IDProcess
        }
    } catch { $script:result.partial = $true }
    $clrMemory = @{}
    $clrExceptions = @{}
    $clrLocks = @{}
    try { foreach ($c in Get-CimInstance Win32_PerfFormattedData_NETCLRMemory_NETCLRMemory -ErrorAction Stop) { $clrMemory[[int]$c.ProcessID] = $c } } catch {}
    try { foreach ($c in Get-CimInstance Win32_PerfFormattedData_NETCLRExceptions_NETCLRExceptions -ErrorAction Stop) { $clrExceptions[[int]$instancePid[[string]$c.Name]] = $c } } catch {}
    try { foreach ($c in Get-CimInstance Win32_PerfFormattedData_NETCLRLocksAndThreads_NETCLRLocksAndThreads -ErrorAction Stop) { $clrLocks[[int]$instancePid[[string]$c.Name]] = $c } } catch {}
    $workerMap = @{ PercentProcessorTime = @('cpu_percent', '%'); HandleCount = @('handle_count', '1'); ThreadCount = @('thread_count', '1'); VirtualBytes = @('virtual_bytes', 'By')
        IOReadOperationsPersec = @('io_read_operations_per_sec', '{operation}/s'); IOWriteOperationsPersec = @('io_write_operations_per_sec', '{operation}/s') }
    $clrMemoryMap = @{ NumberGen0Collections = @('clr_gen0_collections', '{collection}', 'counter'); NumberGen1Collections = @('clr_gen1_collections', '{collection}', 'counter'); NumberGen2Collections = @('clr_gen2_collections', '{collection}', 'counter')
        Gen0heapsize = @('clr_gen0_heap_bytes', 'By'); Gen1heapsize = @('clr_gen1_heap_bytes', 'By'); Gen2heapsize = @('clr_gen2_heap_bytes', 'By'); LargeObjectHeapsize = @('clr_large_object_heap_bytes', 'By') }
    $clrExceptionsMap = @{ NumberofExcepsThrown = @('clr_exceptions_thrown', '{exception}', 'counter'); NumberofExcepsThrownPersec = @('clr_exceptions_per_sec', '{exception}/s'); ThrowToCatchDepthPersec = @('clr_throw_to_catch_depth_per_sec', '{frame}/s') }
    $clrLocksMap = @{ ContentionRatePersec = @('clr_contention_rate_per_sec', '{contention}/s') }

    # Worker processes even when WebAdministration is missing.
    try {
        foreach ($process in @(Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" -ErrorAction Stop)) {
            $poolName = ''
            $commandLine = [string]$process.CommandLine
            if ($commandLine -match '(?i)-ap\s+"([^"]+)"') { $poolName = $Matches[1] }
            elseif ($commandLine -match "(?i)-ap\s+'([^']+)'") { $poolName = $Matches[1] }
            $metrics = @{
                private_bytes = Metric ([double]$process.PrivatePageCount) 'By'
                working_set = Metric ([double]$process.WorkingSetSize) 'By'
            }
            Add-Counters $metrics $workerPerf[[int]$process.ProcessId] $workerMap
            Add-Counters $metrics $clrMemory[[int]$process.ProcessId] $clrMemoryMap
            Add-Counters $metrics $clrExceptions[[int]$process.ProcessId] $clrExceptionsMap
            Add-Counters $metrics $clrLocks[[int]$process.ProcessId] $clrLocksMap
            $attrs = @{
                kind = 'worker_process'
                pid = [int]$process.ProcessId
                app_pool = $poolName
            }
            if ($null -ne $process.CreationDate) {
                $attrs.start_time = $process.CreationDate.ToUniversalTime().ToString('o')
            }
            if (-not (Add-Record ('worker:' + $process.ProcessId) $attrs $metrics)) { return }
        }
    } catch { $script:result.partial = $true }

    # Prefer cooked counters; fall back to raw cumulative counters.
    try {
        $counters = @(Get-CimInstance Win32_PerfFormattedData_W3SVC_WebService -ErrorAction Stop)
        foreach ($counter in $counters) {
            $metrics = @{}
            if ($null -ne $counter.BytesSentPersec) { $metrics.bytes_sent_per_sec = Metric $counter.BytesSentPersec 'By/s' }
            if ($null -ne $counter.BytesReceivedPersec) { $metrics.bytes_received_per_sec = Metric $counter.BytesReceivedPersec 'By/s' }
            if ($null -ne $counter.TotalBytesSent) { $metrics.total_bytes_sent = Metric $counter.TotalBytesSent 'By' 'counter' }
            if ($null -ne $counter.TotalBytesReceived) { $metrics.total_bytes_received = Metric $counter.TotalBytesReceived 'By' 'counter' }
            if ($null -ne $counter.TotalMethodRequestsPersec) { $metrics.requests_per_sec = Metric $counter.TotalMethodRequestsPersec '{request}/s' }
            if ($null -ne $counter.TotalMethodRequests) { $metrics.total_requests = Metric $counter.TotalMethodRequests '{request}' 'counter' }
            if ($null -ne $counter.GetRequestsPersec) { $metrics.get_requests_per_sec = Metric $counter.GetRequestsPersec '{request}/s' }
            if ($null -ne $counter.PostRequestsPersec) { $metrics.post_requests_per_sec = Metric $counter.PostRequestsPersec '{request}/s' }
            if ($null -ne $counter.NotFoundErrorsPersec) { $metrics.not_found_per_sec = Metric $counter.NotFoundErrorsPersec '{error}/s' }
            if ($null -ne $counter.CurrentConnections) { $metrics.current_connections = Metric $counter.CurrentConnections '{connection}' }
            if ($null -ne $counter.MaximumConnections) { $metrics.maximum_connections = Metric $counter.MaximumConnections '{connection}' }
            if ($null -ne $counter.TotalConnectionAttempts) { $metrics.total_connection_attempts = Metric $counter.TotalConnectionAttempts '{connection}' 'counter' }
            if ($null -ne $counter.AnonymousUsers) { $metrics.anonymous_users_current = Metric $counter.AnonymousUsers '1' }
            if ($null -ne $counter.NonAnonymousUsers) { $metrics.non_anonymous_users_current = Metric $counter.NonAnonymousUsers '1' }
            Add-Counters $metrics $counter @{ TotalAnonymousUsers = @('anonymous_users_total', '1', 'counter'); TotalNonAnonymousUsers = @('non_anonymous_users_total', '1', 'counter'); ServiceUptime = @('service_uptime_seconds', 's'); PutRequestsPersec = @('put_requests_per_sec', '{request}/s'); DeleteRequestsPersec = @('delete_requests_per_sec', '{request}/s')
                TotalGetRequests = @('total_get_requests', '{request}', 'counter'); TotalPostRequests = @('total_post_requests', '{request}', 'counter')
                TotalPutRequests = @('total_put_requests', '{request}', 'counter'); TotalDeleteRequests = @('total_delete_requests', '{request}', 'counter') }
            if ($metrics.Count -eq 0) { continue }
            if (-not (Add-Record ('webservice:' + $counter.Name) @{
                kind = 'webservice_counters'
                name = [string]$counter.Name
                counter_source = 'Win32_PerfFormattedData_W3SVC_WebService'
            } $metrics)) { return }
        }
    } catch {
        try {
            foreach ($counter in @(Get-CimInstance Win32_PerfRawData_W3SVC_WebService -ErrorAction Stop)) {
                $metrics = @{}
                foreach ($name in @('BytesSentPersec', 'BytesReceivedPersec', 'TotalMethodRequestsPersec', 'GetRequestsPersec', 'PostRequestsPersec', 'NotFoundErrorsPersec')) {
                    if ($null -ne $counter.$name) {
                        $unit = '{request}'
                        if ($name.StartsWith('Bytes')) { $unit = 'By' }
                        $metrics[$name] = Metric $counter.$name $unit 'counter'
                    }
                }
                if ($null -ne $counter.CurrentConnections) { $metrics.current_connections = Metric $counter.CurrentConnections '{connection}' }
                if ($metrics.Count -eq 0) { continue }
                if (-not (Add-Record ('webservice:' + $counter.Name) @{
                    kind = 'webservice_counters'
                    name = [string]$counter.Name
                    counter_source = 'Win32_PerfRawData_W3SVC_WebService'
                } $metrics)) { return }
            }
        } catch { $script:result.partial = $true }
    }

    try {
        $asp = Get-CimInstance Win32_PerfFormattedData_ASPNET_ASPNET -ErrorAction Stop | Select-Object -First 1
        if ($null -ne $asp) {
            $metrics = @{}
            if ($null -ne $asp.RequestsQueued) { $metrics.requests_queued = Metric $asp.RequestsQueued '{request}' }
            if ($null -ne $asp.RequestsCurrent) { $metrics.requests_executing = Metric $asp.RequestsCurrent '{request}' }
            if ($null -ne $asp.RequestWaitTime) { $metrics.request_wait_time_ms = Metric $asp.RequestWaitTime 'ms' }
            Add-Counters $metrics $asp @{ WorkerProcessRestarts = @('worker_process_restarts', '{restart}', 'counter') }
            if ($metrics.Count -gt 0) {
                [void](Add-Record 'aspnet' @{ kind = 'aspnet_counters'; counter_source = 'Win32_PerfFormattedData_ASPNET_ASPNET' } $metrics)
            }
        }
    } catch { }

    try {
        $cacheCounters = @{
            'Current File Cache Memory Usage' = @('file_cache_bytes', 'By'); 'Maximum File Cache Memory Usage' = @('file_cache_max_bytes', 'By')
            'File Cache Hits' = @('file_cache_hits', '1', 'counter'); 'File Cache Misses' = @('file_cache_misses', '1', 'counter')
            'Current Files Cached' = @('files_cached', '{file}'); 'Current URIs Cached' = @('uris_cached', '{uri}'); 'Total URIs Cached' = @('uris_cached_total', '{uri}', 'counter')
            'URI Cache Hits' = @('uri_cache_hits', '1', 'counter'); 'URI Cache Misses' = @('uri_cache_misses', '1', 'counter')
        }
        $metrics = @{}
        foreach ($sample in (Get-Counter -Counter @($cacheCounters.Keys | ForEach-Object { '\Web Service Cache\' + $_ }) -ErrorAction Stop).CounterSamples) {
            $spec = $cacheCounters[$sample.Path.Split('\')[-1]]
            $metrics[$spec[0]] = Metric $sample.CookedValue $spec[1] $(if ($spec.Count -gt 2) { $spec[2] } else { 'gauge' })
        }
        if ($metrics.Count -gt 0) { [void](Add-Record 'webservice_cache' @{ kind = 'webservice_cache_counters' } $metrics) }
    } catch { $script:result.partial = $true }
}
