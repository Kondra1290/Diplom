@echo off
setlocal

net session >nul 2>&1
if not "%errorlevel%"=="0" (
  echo Administrator privileges are required. Requesting elevation...
  powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$root = '%~dp0'; $config = Get-Content -LiteralPath ($root + 'client-config.json') -Raw | ConvertFrom-Json; & ($root + 'configure-lan-demo-client.ps1') -Domain $config.domain -ServerAddress $config.windowsVmServerAddress -CaCertificatePath ($root + 'server-ca.cer') -ExpectedCaSha256 $config.caSha256"
if not "%errorlevel%"=="0" (
  echo.
  echo Windows VM configuration failed.
  pause
  exit /b 1
)

echo.
echo Verifying the project endpoints...
powershell.exe -NoProfile -Command "$config = Get-Content -LiteralPath '%~dp0client-config.json' -Raw | ConvertFrom-Json; $result = [ordered]@{}; $result['DNS'] = (([Net.Dns]::GetHostAddresses($config.domain) | ForEach-Object IPAddressToString) -contains $config.windowsVmServerAddress); foreach ($port in 5173,3000,3001,3445) { $client = [Net.Sockets.TcpClient]::new(); try { $task = $client.ConnectAsync($config.domain,$port); $result[('TCP ' + $port)] = ($task.Wait(3000) -and $client.Connected) } catch { $result[('TCP ' + $port)] = $false } finally { $client.Dispose() } }; [pscustomobject]$result | Format-List"

echo Open https://diplom.demo.test:5173/ in the browser.
pause
