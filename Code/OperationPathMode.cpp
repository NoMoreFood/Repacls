#include "OperationPathMode.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationPathMode::OperationPathMode(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// translate the object type
	auto sMode = NextArgument(oArgList);
	ConvertToUpper(sMode);
	if (sMode == L"REG" || sMode == L"REGISTRY") GetPathMode() = SE_REGISTRY_KEY;
	else if (sMode == L"ADS" || sMode == L"ACTIVEDIRECTORY") GetPathMode() = SE_DS_OBJECT;
	else if (sMode == L"FILE") GetPathMode() = SE_FILE_OBJECT;
	else
	{
		// complain
		Print(L"ERROR: Invalid path mode specified for parameter '{}'.", sCommand);
		std::exit(-1);
	}
};