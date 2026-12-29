param([string]$Operation, [string]$HomeDir, [string]$Granted)
$ErrorActionPreference = "Stop"
$image = Join-Path $HomeDir "fixture.vhdx"
$script = Join-Path $HomeDir "fixture.txt"
if ($Operation -eq "create") {
    if (Test-Path -LiteralPath $image) { throw "Image exists" }
    @("create vdisk file=""$image"" maximum=128 type=expandable", "select vdisk file=""$image""", "attach vdisk") | Set-Content -Encoding ASCII -LiteralPath $script
    $log = & diskpart /s $script
    if ($LASTEXITCODE) { throw "$log" }
    $disk = Get-DiskImage -ImagePath $image | Get-Disk
    if ($disk.Count -ne 1 -or $disk.IsSystem -or $disk.IsBoot -or $disk.Size -ne 128MB -or $disk.PartitionStyle -ne "RAW") { throw "Expected a new, empty test image" }
    $volume = $disk | Initialize-Disk -PartitionStyle MBR -PassThru | New-Partition -UseMaximumSize -AssignDriveLetter
    if ($volume.DiskNumber -ne $disk.Number) { throw "Image mismatch" }
    $null = $volume | Format-Volume -FileSystem NTFS -Confirm:$false
    Write-Output "$($volume.DriveLetter):\"
} elseif ($Operation -eq "grant") {
    $root = [IO.Path]::GetPathRoot($Granted)
    $disk = Get-DiskImage -ImagePath $image | Get-Disk
    if ($disk.IsSystem -or $disk.IsBoot -or $disk.Number -ne (Get-Partition -DriveLetter $root[0]).DiskNumber) { throw "Wrong disk" }
    $entries = (Get-Acl -LiteralPath $Granted).GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])
    $sids = @($entries.IdentityReference.Value | Where-Object { $_ -like "S-1-15-*" -and $_ -ne "S-1-15-2-1" } | Sort-Object -Unique)
    if ($sids.Length -ne 1) { throw "Unexpected principals $sids" }
    $acl = Get-Acl -LiteralPath $root
    $sid = [System.Security.Principal.SecurityIdentifier]::new($sids[0])
    $ace = [System.Security.AccessControl.FileSystemAccessRule]::new($sid, [System.Security.AccessControl.FileSystemRights]::Synchronize, [System.Security.AccessControl.AccessControlType]::Allow)
    $acl.AddAccessRule($ace)
    Set-Acl -LiteralPath $root -AclObject $acl
} elseif ($Operation -eq "drop") {
    $null = Dismount-DiskImage -ImagePath $image
} else { throw "Unknown operation" }
