@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (
 set "PYTHON=python"
) else (
 set "PYTHON=py -3.12"
)
if not exist ".env15\Scripts\python.exe" (
 %PYTHON% start_local.py --install --port 8766
) else (
 %PYTHON% start_local.py --port 8766
)
if errorlevel 1 (
 echo Check START_STUDIO.md for the required CPU build tools and runtime paths.
 pause
)
