@echo off
pushd "%~dp0"
if exist ".venv/Scripts/python.exe" (
    ".venv/Scripts/python.exe" app.py %*
) else if exist "%USERPROFILE%/miniconda3/python.exe" (
    "%USERPROFILE%/miniconda3/python.exe" app.py %*
) else (
    python app.py %*
)
if errorlevel 1 pause
popd
