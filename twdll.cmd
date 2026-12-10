@echo off
setlocal EnableDelayedExpansion

set "REPO_ROOT=%~dp0"
if "%REPO_ROOT:~-1%"=="\" set "REPO_ROOT=%REPO_ROOT:~0,-1%"
set "UV_ROOT=%REPO_ROOT%\.twdll\uv"
set "UV_BIN_DIR=%UV_ROOT%\bin"
set "UV_BIN=%UV_BIN_DIR%\uv.exe"
set "UV_VERSION=0.13.9"

if not exist "%UV_BIN%" (
    if not exist "%UV_BIN_DIR%" mkdir "%UV_BIN_DIR%"
    set "UV_URL=https://github.com/astral-sh/uv/releases/download/%UV_VERSION%/uv-x86_64-pc-windows-msvc.zip"
    set "TMP_ZIP=%UV_ROOT%\uv.zip"
    echo Bootstrapping portable uv %UV_VERSION%...
    curl.exe -fL --progress-bar -o "!TMP_ZIP!" "!UV_URL!"
    if errorlevel 1 (
        echo Failed to download portable uv. >&2
        exit /b 1
    )
    tar -xf "!TMP_ZIP!" -C "%UV_BIN_DIR%"
    if errorlevel 1 (
        echo Failed to extract portable uv. >&2
        exit /b 1
    )
    del /q "!TMP_ZIP!" >nul 2>&1
)

set "UV_CACHE_DIR=%UV_ROOT%\cache"
set "UV_PYTHON=3.13"
set "UV_PYTHON_INSTALL_DIR=%UV_ROOT%\python"
set "UV_PYTHON_PREFERENCE=only-managed"
set "UV_PROJECT_ENVIRONMENT=%UV_ROOT%\venv"
set "UV_NO_CONFIG=1"

"%UV_BIN%" run --quiet --project "%REPO_ROOT%\cli" twdll %*
exit /b %ERRORLEVEL%
