@echo off
rem Atalho para executar o testar.sh no Windows, pelo Git Bash.
set "GITBASH=%ProgramFiles%\Git\bin\bash.exe"
if not exist "%GITBASH%" (
  echo Git Bash nao encontrado em "%GITBASH%".
  exit /b 1
)
"%GITBASH%" "%~dp0testar.sh" %*
