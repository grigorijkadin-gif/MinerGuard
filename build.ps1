$ErrorActionPreference = "Stop"
$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"
dotnet build "$PSScriptRoot\MinerGuard.slnx" -c Release
dotnet run --project "$PSScriptRoot\tests\MinerGuard.Tests" -c Release --no-build
