#include "OperationReplaceMap.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationReplaceMap::OperationReplaceMap(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	const auto sSubArgs = ProcessAndCheckArgs(1, oArgList, L'|');
	ReadAccountMap(sSubArgs.front(), [&](PSID tSearch, PSID tTarget)
	{
		oReplaceMap[tSearch] = tTarget;
	});

	// flag this as being an ace-level action
	AppliesToDacl = true;
	AppliesToSacl = true;
	AppliesToGroup = true;
	AppliesToOwner = true;

	// target certain parts of the security descriptor
	if (sSubArgs.size() > 1) ProcessGranularTargetting(sSubArgs.at(1));
}

SidActionResult OperationReplaceMap::DetermineSid(const WCHAR * const sSdPart, ObjectEntry & tObjectEntry, PSID const tCurrentSid, PSID & tResultantSid)
{
	// check if the sid matches the ace
	const auto oInteractor = oReplaceMap.find(tCurrentSid);
	if (oInteractor == oReplaceMap.end()) return Nothing;
	
	// return the replacement sid
	const std::wstring sSearchAccount = GetNameFromSidEx(oInteractor->first);
	const std::wstring sReplaceAccount = GetNameFromSidEx(oInteractor->second);
	InputOutput::AddInfo(L"Replacing '" + sSearchAccount + L"' with '" + sReplaceAccount + L"'", sSdPart);
	tResultantSid = oInteractor->second;
	return Replace;
}