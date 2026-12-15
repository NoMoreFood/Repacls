#include "OperationRemoveDomain.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationRemoveDomain::OperationRemoveDomain(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// limit removal to the specified domain and optionally to unresolved accounts
	bOrphansOnly = sCommand == L"RemoveOrphans";
	const auto sSubArgs = ProcessAndCheckArgs(1, oArgList);
	tDomainSid = GetSidFromName(sSubArgs.front());
	if (!tDomainSid)
	{
		Print(L"ERROR: Invalid domain '{}' specified for parameter '{}'.", sSubArgs.front(), sCommand);
		std::exit(-1);
	}
	sDomainName = GetDomainNameFromSid(tDomainSid);
	AppliesToDacl = AppliesToSacl = AppliesToGroup = AppliesToOwner = true;

	// target certain parts of the security descriptor
	if (sSubArgs.size() > 1) ProcessGranularTargetting(sSubArgs.at(1));
}

SidActionResult OperationRemoveDomain::DetermineSid(const WCHAR* sSdPart, ObjectEntry&, PSID tCurrentSid, PSID&)
{
	BOOL bSameDomain = FALSE;
	if (!tCurrentSid || !EqualDomainSid(tCurrentSid, tDomainSid, &bSameDomain) || !bSameDomain) return Nothing;

	// only a confirmed unmapped SID qualifies for orphan removal
	bool bOrphan = false;
	const auto sSid = GetNameFromSidEx(tCurrentSid, &bOrphan);
	if (bOrphansOnly && !bOrphan) return Nothing;

	const auto sAction = bOrphansOnly ?
		L"Removing orphan of security identifier '" : L"Removing account or sid reference '";
	InputOutput::AddInfo(sAction + sSid + L"' from domain '" + sDomainName + L"'", sSdPart);
	return Remove;
}
