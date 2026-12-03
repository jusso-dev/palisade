# Run in a network-disconnected Windows container. The host collects the archive after exit.
$ErrorActionPreference = 'Stop'
$active = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object {
    $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback'
})
if ($active.Count -ne 0) { throw "Capture has $($active.Count) active non-loopback interfaces" }
Write-Output 'Active non-loopback interfaces: 0'
& C:\pal.exe scan C:\sample --device offline-container --out C:\scan.palscan
exit $LASTEXITCODE
