function Collect-Network {
    $adapters = @{}
    foreach ($item in Get-NetAdapter) { $adapters[$item.Name] = $item }
    $addresses = @{}
    $ipv4 = @{}
    foreach ($item in Get-NetIPAddress) {
        if (-not $addresses.ContainsKey($item.InterfaceIndex)) { $addresses[$item.InterfaceIndex] = @() }
        $addresses[$item.InterfaceIndex] += $item.IPAddress
        if ($item.AddressFamily -eq 'IPv4' -and -not $ipv4.ContainsKey($item.InterfaceIndex)) { $ipv4[$item.InterfaceIndex] = $item }
    }
    foreach ($adapter in Get-NetAdapterStatistics) {
        $metrics = @{received_bytes = (Metric $adapter.ReceivedBytes 'By' 'counter'); sent_bytes = (Metric $adapter.SentBytes 'By' 'counter'); received_packets = (Metric ($adapter.ReceivedUnicastPackets + $adapter.ReceivedMulticastPackets + $adapter.ReceivedBroadcastPackets) '{packet}' 'counter'); sent_packets = (Metric ($adapter.SentUnicastPackets + $adapter.SentMulticastPackets + $adapter.SentBroadcastPackets) '{packet}' 'counter'); receive_errors = (Metric $adapter.ReceivedPacketErrors '{error}' 'counter'); send_errors = (Metric $adapter.OutboundPacketErrors '{error}' 'counter'); receive_drops = (Metric $adapter.ReceivedDiscardedPackets '{packet}' 'counter'); send_drops = (Metric $adapter.OutboundDiscardedPackets '{packet}' 'counter')}
        $attrs = @{interface = $adapter.Name; scope = 'host_interface'}
        $info = $adapters[$adapter.Name]
        if ($info) { $attrs.mac_address = ([string]$info.MacAddress -replace '-', ':'); $attrs.state = [string]$info.Status; $attrs.addresses = @($addresses[$info.ifIndex])
            if ($ipv4.ContainsKey($info.ifIndex)) { $attrs.ipv4 = $ipv4[$info.ifIndex].IPAddress; $attrs.ipv4_prefix = $ipv4[$info.ifIndex].PrefixLength }
        }
        if (-not (Add-Record $adapter.Name $attrs $metrics)) { return }
    }
    # TCP connections per state, as the native "tcp" record.
    $states = @{}
    foreach ($c in Get-NetTCPConnection -ErrorAction SilentlyContinue) {
        $name = 'tcp_' + (([string]$c.State) -creplace '(?<!^)([A-Z])', '_$1').ToLowerInvariant()  # TimeWait -> time_wait
        $states[$name] = 1 + [int]$states[$name]
    }
    $tcp = @{}
    foreach ($name in $states.Keys) { $tcp[$name] = Metric $states[$name] '{connection}' }
    [void](Add-Record 'tcp' @{scope = 'host_tcp'} $tcp)
}
