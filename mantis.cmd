@echo off
rem MANTIS launcher. Usage: mantis <setup|start|sim|simulate|demo|train|test|reset|help> [args]
setlocal
set "ROOT=%~dp0"
set "PY=%ROOT%.venv\Scripts\python.exe"
if not defined MANTIS_PORT set "MANTIS_PORT=8000"
set "MANTIS_URL=http://127.0.0.1:%MANTIS_PORT%"

set "CMD=%~1"
if "%CMD%"=="" goto help
if /i "%CMD%"=="setup" goto setup
if /i "%CMD%"=="start" goto start
if /i "%CMD%"=="sim"   goto sim
if /i "%CMD%"=="simulate" goto simulate
if /i "%CMD%"=="demo"  goto demo
if /i "%CMD%"=="train" goto train
if /i "%CMD%"=="verify-log" goto verifylog
if /i "%CMD%"=="bench" goto bench
if /i "%CMD%"=="mcp" goto mcp
if /i "%CMD%"=="test"  goto test
if /i "%CMD%"=="reset" goto reset
goto help

:setup
if not exist "%PY%" (
  echo Creating Python environment...
  python -m venv "%ROOT%.venv" || exit /b 1
)
echo Installing Python packages...
"%PY%" -m pip install -q -r "%ROOT%backend\requirements.txt" || exit /b 1
echo Training the AI risk model...
pushd "%ROOT%backend"
"%PY%" -m mantis.train || (popd & exit /b 1)
popd
echo Building the dashboard...
pushd "%ROOT%frontend"
call npm install --silent || (popd & exit /b 1)
call npm run build --silent || (popd & exit /b 1)
popd
echo.
echo Setup complete. Next:  mantis start   (then, in another terminal:  mantis sim)
exit /b 0

:start
call :need || exit /b 1
rem the demo runs hybrid signatures: ML-DSA-65 AND Ed25519 must both verify
if not defined MANTIS_SIGNATURE_MODE set "MANTIS_SIGNATURE_MODE=hybrid"
if not exist "%ROOT%frontend\dist\index.html" (
  pushd "%ROOT%frontend" & call npm run build --silent & popd
)
echo Dashboard: %MANTIS_URL%   (Ctrl+C to stop)
rem open the browser once the server has had a moment to start
start "" /b cmd /c "timeout /t 3 /nobreak >nul & start %MANTIS_URL%"
cd /d "%ROOT%backend"
"%PY%" -m uvicorn mantis.api:create_app --factory --host 127.0.0.1 --port %MANTIS_PORT%
exit /b %ERRORLEVEL%

:simulate
call :need || exit /b 1
set "ARGS=simulate"
goto collect

:sim
call :need || exit /b 1
rem forward everything after "sim" (quotes preserved) to the terminal simulator
set "ARGS="
:collect
shift
if "%~1"=="" goto run_sim
set ARGS=%ARGS% %1
goto collect
:run_sim
cd /d "%ROOT%backend"
"%PY%" -m mantis.client %ARGS%
exit /b %ERRORLEVEL%

:demo
call :need || exit /b 1
cd /d "%ROOT%backend"
"%PY%" -m mantis.demo
exit /b %ERRORLEVEL%

:verifylog
call :need || exit /b 1
set "ARGS="
:collect_vl
shift
if "%~1"=="" goto run_vl
set ARGS=%ARGS% %1
goto collect_vl
:run_vl
cd /d "%ROOT%backend"
"%PY%" -m mantis.verify_log %ARGS%
exit /b %ERRORLEVEL%

:mcp
call :need || exit /b 1
cd /d "%ROOT%backend"
"%PY%" -m mantis_mcp
exit /b %ERRORLEVEL%

:bench
call :need || exit /b 1
cd /d "%ROOT%backend"
"%PY%" -m mantis.bench
exit /b %ERRORLEVEL%

:train
call :need || exit /b 1
cd /d "%ROOT%backend"
"%PY%" -m mantis.train
exit /b %ERRORLEVEL%

:test
call :need || exit /b 1
cd /d "%ROOT%backend"
"%PY%" -m pytest -q
exit /b %ERRORLEVEL%

:reset
del /q "%ROOT%backend\mantis.db" "%ROOT%backend\.mantis-wallet.json" 2>nul
echo Deleted the local database and simulator wallet. Restart "mantis start" for a clean slate.
exit /b 0

:need
if exist "%PY%" exit /b 0
echo MANTIS is not set up yet. Run:  mantis setup
exit /b 1

:help
echo MANTIS launcher
echo.
echo   mantis setup          install everything (first time only)
echo   mantis start          start the gateway + dashboard and open the browser
echo   mantis sim            interactive simulator (use a second terminal)
echo   mantis sim pay 25000  one-shot simulator command (any prompt command works)
echo   mantis simulate       live traffic: payments + attacks, shown on the dashboard as they happen
echo                         (--rate 5, --count 50, --seed 1; Ctrl+C to stop)
echo   mantis verify-log save   keep a signed Merkle tree head of the history (outside the gateway)
echo   mantis verify-log check  later: prove the history only grew and nothing was rewritten
echo   mantis mcp            MCP server: any MCP-capable agent pays through MANTIS (stdio)
echo   mantis bench          measure what quantum safety costs on this machine (shown on Home)
echo   mantis demo           text-only demo of every attack, no server needed
echo   mantis train          retrain the AI risk model (restart start to load it)
echo   mantis test           run the test suite
echo   mantis reset          delete the local database and simulator wallet
echo.
echo   Different port:  set MANTIS_PORT=8001   (PowerShell: $env:MANTIS_PORT=8001)
exit /b 0
