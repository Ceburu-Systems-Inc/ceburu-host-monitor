function Collect-Storage {
    # Volumes: capacity. Same metric names as the native collector.
    foreach ($disk in Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3') {
        $metrics = @{total = (Metric $disk.Size 'By'); free = (Metric $disk.FreeSpace 'By'); used = (Metric ($disk.Size - $disk.FreeSpace) 'By')}
        if ($disk.Size -gt 0) { $metrics.used_percent = Metric (100 * ($disk.Size - $disk.FreeSpace) / $disk.Size) '%' }
        if (-not (Add-Record $disk.DeviceID @{device = $disk.DeviceID; filesystem = $disk.FileSystem; volume_name = $disk.VolumeName} $metrics)) { return }
    }
    # Folder-mounted and unlettered volumes, which Win32_LogicalDisk cannot see.
    try {
        foreach ($volume in Get-CimInstance Win32_Volume -Filter 'DriveType=3 AND DriveLetter=NULL AND Capacity>0') {
            if ([string]::IsNullOrEmpty($volume.Name) -or $volume.Name.StartsWith('\\?\')) { continue }
            $metrics = @{total = (Metric $volume.Capacity 'By'); free = (Metric $volume.FreeSpace 'By'); used = (Metric ($volume.Capacity - $volume.FreeSpace) 'By'); used_percent = (Metric (100 * ($volume.Capacity - $volume.FreeSpace) / $volume.Capacity) '%')}
            if (-not (Add-Record $volume.Name @{device = $volume.DeviceID; mountpoint = $volume.Name; filesystem = $volume.FileSystem; volume_name = $volume.Label} $metrics)) { return }
        }
    } catch { $script:result.partial = $true }
    # Physical disks: cumulative I/O from the raw counters (the *Persec names hold running totals).
    try {
        foreach ($d in Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk | Where-Object { $_.Name -ne '_Total' }) {
            $metrics = @{read_bytes = (Metric $d.DiskReadBytesPersec 'By' 'counter'); write_bytes = (Metric $d.DiskWriteBytesPersec 'By' 'counter')
                read_ops = (Metric $d.DiskReadsPersec '{operation}' 'counter'); write_ops = (Metric $d.DiskWritesPersec '{operation}' 'counter')
                io_time = (Metric ([double]$d.PercentDiskTime / 1e7) 's' 'counter'); queue_length = (Metric $d.CurrentDiskQueueLength '{request}')}
            if (-not (Add-Record ('disk:' + $d.Name) @{disk = $d.Name} $metrics)) { return }
        }
    } catch { $script:result.partial = $true }
}
