@echo off
REM Easy entry point for Tunooli on Windows.
if "%~1"=="proxy" (
  shift
  tunooli-proxy.exe %*
  exit /b %ERRORLEVEL%
)
if "%~1"=="agent" (
  shift
  tunooli-agent.exe %*
  exit /b %ERRORLEVEL%
)
echo Tunooli - profile-driven reverse tunneling (proxy + agent)
echo.
echo Quick start:
echo   tunooli.bat proxy --socks 127.0.0.1:1080
echo   tunooli.bat agent -c ^<proxy-ip^>:443 -p ^<PSK^> --pin ^<SERVER_KEY^>
echo.
echo Run tunooli-proxy.exe --help or tunooli-agent.exe --help for all flags.
