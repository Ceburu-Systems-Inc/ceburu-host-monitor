$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$inputOptions = [Console]::In.ReadToEnd() | ConvertFrom-Json
$rows = [System.Collections.Generic.List[object]]::new()
$used = 64
$partial = $false
function Add-Row($row) {
    $length = [Text.Encoding]::UTF8.GetByteCount(($row | ConvertTo-Json -Depth 8 -Compress)) + 1
    if ($rows.Count -ge $inputOptions.max_records -or ($script:used + $length) -gt $inputOptions.max_bytes) {
        $script:partial = $true
        throw 'CEBURU_RESULT_LIMIT'
    }
    $script:used += $length
    $rows.Add($row)
}
function Gauge($value, $unit) { @{value=[double]$value;unit=$unit;type='gauge'} }
try {
    $hostInfo = Get-VMHost
    $hostMetrics = @{}
    if ($null -ne $hostInfo.LogicalProcessorCount) { $hostMetrics['cpu.logical_count'] = Gauge $hostInfo.LogicalProcessorCount 'count' }
    if ($null -ne $hostInfo.MemoryCapacity) { $hostMetrics['memory.total'] = Gauge $hostInfo.MemoryCapacity 'bytes' }
    Add-Row @{id="hyperv:host:$($hostInfo.ComputerName)";attributes=@{kind='hypervisor_host';provider='hyperv';name=$hostInfo.ComputerName};metrics=$hostMetrics}
    Get-VM | ForEach-Object {
        $vm = $_
        $metrics = @{'cpu.configured_count'=(Gauge $vm.ProcessorCount 'count');'memory.configured'=(Gauge $vm.MemoryStartup 'bytes')}
        if ([string]$vm.State -eq 'Running') {
            $metrics['cpu.utilization'] = Gauge $vm.CPUUsage 'percent'
            $metrics['memory.assigned'] = Gauge $vm.MemoryAssigned 'bytes'
            $metrics['memory.demand'] = Gauge $vm.MemoryDemand 'bytes'
            $metrics['uptime'] = Gauge $vm.Uptime.TotalSeconds 'seconds'
        }
        Add-Row @{id="hyperv:vm:$($vm.Id)";attributes=@{kind='virtual_machine';provider='hyperv';name=$vm.Name;state=[string]$vm.State};metrics=$metrics}
    }
    Get-VMSwitch | ForEach-Object { Add-Row @{id="hyperv:switch:$($_.Id)";attributes=@{kind='virtual_switch';provider='hyperv';name=$_.Name;switch_type=[string]$_.SwitchType}} }
    Get-Volume | Where-Object {$_.DriveType -eq 'Fixed' -and $_.UniqueId} | ForEach-Object {
        Add-Row @{id="hyperv:volume:$($_.UniqueId)";attributes=@{kind='storage';provider='hyperv';filesystem=[string]$_.FileSystem;name=$_.FileSystemLabel};metrics=@{'storage.capacity'=(Gauge $_.Size 'bytes');'storage.free'=(Gauge $_.SizeRemaining 'bytes')}}
    }
} catch {
    if (-not $partial) { [Console]::Error.WriteLine('Hyper-V read failed; verify module availability and read permissions'); exit 1 }
}
@{records=@($rows.ToArray());partial=$partial} | ConvertTo-Json -Depth 10 -Compress
