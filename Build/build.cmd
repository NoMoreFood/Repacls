@ECHO OFF
SETLOCAL
SET COPYCMD=/Y
SET PATH=%WINDIR%\System32
SET BINDIR=%~dp0Release
SET ARCHIVE=%~dp0Temp\Repacls.zip
IF NOT DEFINED REPACLS_SIGNER SET REPACLS_SIGNER=Open Source Developer Bryan Berns
SET TSAURL=http://time.certum.pl/
SET LIBURL=https://github.com/NoMoreFood/Repacls

:: Locate the SDK signing tool and archiver.
SET PX86=%ProgramFiles%
IF DEFINED ProgramFiles(x86) SET PX86=%ProgramFiles(x86)%
SET SIGNTOOL=
FOR /D %%D IN ("%PX86%\Windows Kits\10\bin\10.*") DO IF EXIST "%%D\x64\signtool.exe" SET SIGNTOOL=%%D\x64\signtool.exe
IF NOT DEFINED SIGNTOOL (
    ECHO ERROR: Could not find the Windows SDK signing tool. 1>&2
    EXIT /B 1
)
SET ZIP=%ProgramFiles%\7-Zip\7z.exe
IF NOT EXIST "%ZIP%" SET ZIP=%PX86%\7-Zip\7z.exe

:: Sign only the release executables and stop on signing or verification failure.
PUSHD "%BINDIR%" || EXIT /B 1
SET FILES=x86\repacls.exe x64\repacls.exe
FOR %%F IN (%FILES%) DO IF NOT EXIST "%%F" (
    ECHO ERROR: Missing release executable %%F. 1>&2
    GOTO Failed
)
"%SIGNTOOL%" sign /n "%REPACLS_SIGNER%" /fd sha256 /tr %TSAURL% /td sha256 /d Repacls /du %LIBURL% %FILES%
IF ERRORLEVEL 1 GOTO Failed
"%SIGNTOOL%" verify /pa %FILES%
IF ERRORLEVEL 1 GOTO Failed

:: Replace the package only after creating a fresh archive of both binaries.
IF NOT EXIST "%ZIP%" (
    ECHO 7-Zip not found, skipping archive
    POPD
    EXIT /B 0
)
IF NOT EXIST "%~dp0Temp\" MKDIR "%~dp0Temp" || GOTO Failed
IF EXIST "%ARCHIVE%" DEL /F /Q "%ARCHIVE%"
IF EXIST "%ARCHIVE%" GOTO Failed
"%ZIP%" a -y -tzip -mm=Deflate -mx=9 "%ARCHIVE%" %FILES%
IF ERRORLEVEL 1 GOTO Failed
MOVE /Y "%ARCHIVE%" "%~dp0Repacls.zip" >NUL || GOTO Failed
POPD
EXIT /B 0

:Failed
POPD
EXIT /B 1
