@echo off
rem LanTransfer launcher - double click to run
rem Uses Python launcher (py). Requires Python 3 with tkinter (official installer includes it).
py -3 -c "import tkinterdnd2" 2>nul
if errorlevel 1 py -3 -m pip install tkinterdnd2
py -3 "%~dp0lan_transfer.py"
if errorlevel 1 pause
