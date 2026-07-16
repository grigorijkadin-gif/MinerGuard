$ErrorActionPreference = "Stop"
$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"
dotnet run --project "$PSScriptRoot\src\MinerGuard.App" -c Release
