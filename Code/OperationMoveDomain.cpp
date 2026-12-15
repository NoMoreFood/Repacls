#include "OperationMoveDomain.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationMoveDomain::OperationMoveDomain(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// exit if there are not enough arguments to parse
	const std::vector<std::wstring> sSubArgs = ProcessAndCheckArgs(2, oArgList);

	// both commands resolve the same accounts, only moves can change owner and group
	bCopy = sCommand == L"CopyDomain";
	tSourceDomain = GetSidFromName(sSubArgs.at(0));
	tTargetDomain = GetSidFromName(sSubArgs.at(1));
	if (!tSourceDomain || !tTargetDomain)
	{
		Print(L"ERROR: Invalid domain '{}' specified for parameter '{}'.",
			tSourceDomain ? sSubArgs.at(1) : sSubArgs.at(0), sCommand);
		std::exit(-1);
	}
	sTargetDomain = GetDomainNameFromSid(tTargetDomain);
	AppliesToDacl = AppliesToSacl = true;
	AppliesToGroup = AppliesToOwner = !bCopy;

	// target certain parts of the security descriptor
	if (sSubArgs.size() > 2) ProcessGranularTargetting(sSubArgs.at(2));
}

PSID OperationMoveDomain::ResolveTarget(const WCHAR* sSdPart, PSID tCurrentSid)
{
	BOOL bSameDomain = FALSE;
	if (!tCurrentSid || !EqualDomainSid(tCurrentSid, tSourceDomain, &bSameDomain) || !bSameDomain) return nullptr;

	// map well-known domain accounts by RID when both sides have an account domain SID
	if (*GetSidSubAuthorityCount(tCurrentSid) == 5 && *GetSidSubAuthority(tCurrentSid, 0) == 21 &&
		*GetSidSubAuthority(tCurrentSid, 4) < 1000 && *GetSidSubAuthorityCount(tTargetDomain) >= 4 &&
		*GetSidSubAuthority(tTargetDomain, 0) == 21)
	{
		SmartPointer<PSID, FreeSid> tSid;
		if (!AllocateAndInitializeSid(GetSidIdentifierAuthority(tCurrentSid), 5, 21,
			*GetSidSubAuthority(tTargetDomain, 1), *GetSidSubAuthority(tTargetDomain, 2),
			*GetSidSubAuthority(tTargetDomain, 3), *GetSidSubAuthority(tCurrentSid, 4), 0, 0, 0, &tSid))
		{
			InputOutput::AddError(L"Could not construct the target account SID.", sSdPart);
			return nullptr;
		}
		const auto sAccount = GetNameFromSid(tSid);
		return sAccount.empty() ? nullptr : GetSidFromName(sAccount);
	}

	// only translate qualified names, skipping SID history references to the same account
	const auto sSource = GetNameFromSid(tCurrentSid);
	const auto iSlash = sSource.find(L'\\');
	if (iSlash == std::wstring::npos || !sTargetDomain.ends_with(L'\\')) return nullptr;
	const auto tSid = GetSidFromName(sTargetDomain + sSource.substr(iSlash + 1));
	if (!tSid)
	{
		InputOutput::AddWarning(L"Could not find matching account in target domain '" +
			sTargetDomain + L"' for '" + sSource + L"'", sSdPart);
		return nullptr;
	}
	return GetNameFromSidEx(tSid) == sSource ? nullptr : tSid;
}

bool OperationMoveDomain::ProcessAclAction(const WCHAR* sSdPart, ObjectEntry& tObjectEntry,
	PACL& tCurrentAcl, bool& bAclReplacement)
{
	if (!bCopy) return Operation::ProcessAclAction(sSdPart, tObjectEntry, tCurrentAcl, bAclReplacement);
	return CopyAcl(sSdPart, tCurrentAcl, bAclReplacement, [&](PSID tSid) { return ResolveTarget(sSdPart, tSid); });
}

SidActionResult OperationMoveDomain::DetermineSid(const WCHAR* sSdPart, ObjectEntry&,
	PSID tCurrentSid, PSID& tResultantSid)
{
	tResultantSid = ResolveTarget(sSdPart, tCurrentSid);
	if (!tResultantSid || SidMatch(tCurrentSid, tResultantSid)) return Nothing;

	InputOutput::AddInfo(L"Changing '" + GetNameFromSidEx(tCurrentSid) + L"' to '" +
		GetNameFromSidEx(tResultantSid) + L"'", sSdPart);
	return Replace;
}
