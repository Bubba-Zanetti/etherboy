@echo off
setlocal
cd /d "%~dp0"
if not defined VSCMD_VER (
  for /f "usebackq delims=" %%V in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do call "%%V\Common7\Tools\VsDevCmd.bat" -arch=x64
)
if not exist build mkdir build
rc /nologo /fobuild\etherboy.res src\etherboy.rc || exit /b 1
cl /nologo /utf-8 /W4 /WX /MT /EHsc /std:c++17 /DUNICODE /D_UNICODE /DAPP_EtherBoy src\main.cpp /Fobuild\EtherBoy.obj /Febuild\EtherBoy.exe build\etherboy.res user32.lib gdi32.lib comctl32.lib iphlpapi.lib /link /subsystem:windows /machine:x64
