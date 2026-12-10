@echo off
setlocal
set "REPO_ROOT=%~dp0.."
set "PY=%REPO_ROOT%\.twdll\uv\venv\Scripts\python.exe"
if not exist "%PY%" (
    echo twdll venv not found. Run twdll.cmd init first. >&2
    exit /b 1
)
"%PY%" "%REPO_ROOT%\tools\check.py" %*
exit /b %ERRORLEVEL%
