# Run as the user who owns the helper and its private configuration. This
# registers a task for that user's logon; it does not keep the computer awake.
param(
    [Parameter(Mandatory = $true)][string]$HelperDirectory
)
$directory = (Resolve-Path -LiteralPath $HelperDirectory).Path
$executable = Join-Path $directory 'wake-helper.exe'
$config = Join-Path $directory 'config.json'
if (-not (Test-Path -LiteralPath $executable) -or -not (Test-Path -LiteralPath $config)) {
    throw 'Build wake-helper.exe and configure config.json first.'
}
$action = New-ScheduledTaskAction -Execute $executable -Argument ('--config "' + $config + '"') -WorkingDirectory $directory
$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
Register-ScheduledTask -TaskName 'OpenScreens Wake Helper' -Action $action -Trigger $trigger -Description 'Sends Wake-on-LAN for explicitly configured targets.'
