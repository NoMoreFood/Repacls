#include "OperationReport.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationReport::OperationReport(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// validate the filters before opening the report
	const auto sPath = NextArgument(oArgList);
	const auto [sPattern, sScope] = PatternArgument(oArgList, false);
	tRegex = CompileRegex(sPattern, sCommand);
	AppliesToDacl = AppliesToSacl = AppliesToGroup = AppliesToOwner = true;
	if (!sScope.empty()) ProcessGranularTargetting(sScope);

	hReportFile = OpenReport(sPath, sCommand, OutToCsv(L"Path", L"Descriptor Part", L"Account Name",
		L"Permissions", L"Inheritance", L"Object Type"));
}

SidActionResult OperationReport::DetermineSid(const WCHAR * const sSdPart, ObjectEntry & tObjectEntry, PSID const tCurrentSid, PSID & tResultantSid)
{
	// do not report null sids
	if (tCurrentSid == nullptr) return Nothing;

	// fetch the account from the sid
	const std::wstring sAccount = GetNameFromSidEx(tCurrentSid);

	// skip any accounts that do not match the regex
	if (!std::regex_search(sAccount, tRegex)) return Nothing;

	// write the string to a file
	const auto sType = IsDirectory(tObjectEntry.Attributes) ? L"Container" : L"Leaf";
	if (!WriteToFile(OutToCsv(tObjectEntry.Name, sSdPart, sAccount, L"", L"", sType), hReportFile))
	{
		InputOutput::AddError(L"Unable to write security information to report file.");
	}

	return Nothing;
}

bool OperationReport::ProcessAclAction(const WCHAR * const sSdPart, ObjectEntry & tObjectEntry, PACL & tCurrentAcl, bool & bAclReplacement)
{
	// do not report null acls
	if (tCurrentAcl == nullptr) return false;
	
	// enumerate access control entries
	PACE_ACCESS_HEADER tAce = FirstAce(tCurrentAcl);
	for (ULONG iEntry = 0; iEntry < tCurrentAcl->AceCount; tAce = NextAce(tAce), iEntry++)
	{
		// skip inherited ace and invalid sids
		if (IsInherited(tAce)) continue;

		// get the sid from the ace
		const PSID pSid = GetSidFromAce(tAce);

		// fetch the account from the sid
		std::wstring sAccount = GetNameFromSidEx(pSid);

		// skip any accounts that do not match the regex
		if (!std::regex_search(sAccount, tRegex)) continue;
		
		// get the string versions of the access mask and inheritance
		const std::wstring sMask = GenerateAccessMask(tAce->Mask);
		const std::wstring sFlags = GenerateInheritanceFlags(tAce->AceFlags);
		const std::wstring sType = (tObjectEntry.Attributes & FILE_ATTRIBUTE_DIRECTORY) ? L"Container" : L"Leaf";

		// write the string to a file
		if (WriteToFile(OutToCsv(tObjectEntry.Name, sSdPart, sAccount, sMask, sFlags, sType), hReportFile) == 0)
		{
			InputOutput::AddError(L"Unable to write security information to report file.");
		}
	}

	return false;
}