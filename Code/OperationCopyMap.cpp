#include "OperationCopyMap.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationCopyMap::OperationCopyMap(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// normalize source names so historical SIDs resolve to their current account
	ReadAccountMap(NextArgument(oArgList), [&](PSID tSearch, PSID tTarget)
	{
		oCopyMap[GetNameFromSidEx(tSearch)] = tTarget;
	});

	// flag this as being an ace-level action
	AppliesToDacl = true;
	AppliesToSacl = true;
}

bool OperationCopyMap::ProcessAclAction(const WCHAR* sSdPart, ObjectEntry&, PACL& tCurrentAcl, bool& bAclReplacement)
{
	return CopyAcl(sSdPart, tCurrentAcl, bAclReplacement, [&](PSID tSource) -> PSID
	{
		const auto oEntry = oCopyMap.find(GetNameFromSidEx(tSource));
		return oEntry == oCopyMap.end() ? nullptr : oEntry->second;
	});
}
