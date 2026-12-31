@echo off
if /I "%~1"=="proxy" goto proxy
if /I "%~1"=="agent" goto agent
goto usage

:proxy
shift
tunooli-proxy.exe %*
exit /b %ERRORLEVEL%

:agent
shift
tunooli-agent.exe %*
exit /b %ERRORLEVEL%

:usage
echo Tunooli - profile-driven reverse tunneling (proxy + agent)
echo.
echo Quick start:
echo   tunooli.bat proxy --socks 127.0.0.1:1080
echo   tunooli.bat agent -c ^<proxy-ip^>:443 -p ^<PSK^> --pin ^<SERVER_KEY^>
echo.
echo Run tunooli-proxy.exe --help or tunooli-agent.exe --help for all flags.
