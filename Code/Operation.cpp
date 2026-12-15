#include "Operation.h"
#include "OperationBackupSecurity.h"
#include "OperationCanonicalizeAcls.h"
#include "OperationCheckCanonical.h"
#include "OperationCompact.h"
#include "OperationCopyMap.h"
#include "OperationDepth.h"
#include "OperationDomainPaths.h"
#include "OperationFindAccount.h"
#include "OperationFindDomain.h"
#include "OperationFindNullAcl.h"
#include "OperationAddAccountIfMissing.h"
#include "OperationGrantDenyPerms.h"
#include "OperationHelp.h"
#include "OperationInheritChildren.h"
#include "OperationLocate.h"
#include "OperationLocateHash.h"
#include "OperationLocateShortcut.h"
#include "OperationLocateText.h"
#include "OperationLog.h"
#include "OperationCopyDomain.h"
#include "OperationMoveDomain.h"
#include "OperationNoHiddenSystem.h"
#include "OperationPath.h"
#include "OperationPathList.h"
#include "OperationPathMode.h"
#include "OperationPrintDescriptor.h"
#include "OperationQuiet.h"
#include "OperationRemoveAccount.h"
#include "OperationRemoveOrphan.h"
#include "OperationRemoveDomain.h"
#include "OperationRemoveRedundant.h"
#include "OperationRemoveStreams.h"
#include "OperationReplaceAccount.h"
#include "OperationReplaceMap.h"
#include "OperationReport.h"
#include "OperationResetChildren.h"
#include "OperationRestoreSecurity.h"
#include "OperationSetOwner.h"
#include "OperationSharePaths.h"
#include "OperationSidHistory.h"
#include "OperationThreads.h"
#include "OperationWhatIf.h"
#include "InputOutput.h"
#include "Helpers.h"

#include <regex>
#include <cerrno>

template<typename T>
static std::unique_ptr<Operation> CreateOperation(std::queue<std::wstring>& oArgList, const std::wstring& sCommand)
{
	return std::make_unique<T>(oArgList, sCommand);
}

std::unique_ptr<Operation> Operation::CreateInstance(std::queue<std::wstring>& oArgList)
{
	// Map each supported command and alias to its operation.
	struct Command
	{
		const WCHAR* Name;
		std::unique_ptr<Operation> (*Create)(std::queue<std::wstring>&, const std::wstring&);
	};
	static constexpr Command aCommands[] =
	{
		{ L"?", CreateOperation<OperationHelp> },
		{ L"AddAccountIfMissing", CreateOperation<OperationAddAccountIfMissing> },
		{ L"BackupSecurity", CreateOperation<OperationBackupSecurity> },
		{ L"CanonicalizeAcls", CreateOperation<OperationCanonicalizeAcls> },
		{ L"CheckCanonical", CreateOperation<OperationCheckCanonical> },
		{ L"Compact", CreateOperation<OperationCompact> },
		{ L"CopyDomain", CreateOperation<OperationCopyDomain> },
		{ L"CopyMap", CreateOperation<OperationCopyMap> },
		{ L"DenyPerms", CreateOperation<OperationGrantDenyPerms> },
		{ L"DomainPaths", CreateOperation<OperationDomainPaths> },
		{ L"DomainPathsWithSite", CreateOperation<OperationDomainPaths> },
		{ L"FindAccount", CreateOperation<OperationFindAccount> },
		{ L"FindDomain", CreateOperation<OperationFindDomain> },
		{ L"FindNullAcl", CreateOperation<OperationFindNullAcl> },
		{ L"GrantPerms", CreateOperation<OperationGrantDenyPerms> },
		{ L"H", CreateOperation<OperationHelp> },
		{ L"Help", CreateOperation<OperationHelp> },
		{ L"InheritChildren", CreateOperation<OperationInheritChildren> },
		{ L"Locate", CreateOperation<OperationLocate> },
		{ L"LocateHash", CreateOperation<OperationLocateHash> },
		{ L"LocateShortcut", CreateOperation<OperationLocateShortcut> },
		{ L"LocateText", CreateOperation<OperationLocateText> },
		{ L"Log", CreateOperation<OperationLog> },
		{ L"MaxDepth", CreateOperation<OperationDepth> },
		{ L"MoveDomain", CreateOperation<OperationMoveDomain> },
		{ L"NoHiddenSystem", CreateOperation<OperationNoHiddenSystem> },
		{ L"Path", CreateOperation<OperationPath> },
		{ L"PathList", CreateOperation<OperationPathList> },
		{ L"PathMode", CreateOperation<OperationPathMode> },
		{ L"PrintDescriptor", CreateOperation<OperationPrintDescriptor> },
		{ L"Quiet", CreateOperation<OperationQuiet> },
		{ L"RemoveAccount", CreateOperation<OperationRemoveAccount> },
		{ L"RemoveDomain", CreateOperation<OperationRemoveDomain> },
		{ L"RemoveOrphans", CreateOperation<OperationRemoveOrphan> },
		{ L"RemoveRedundant", CreateOperation<OperationRemoveRedundant> },
		{ L"RemoveStreams", CreateOperation<OperationRemoveStreams> },
		{ L"RemoveStreamsByName", CreateOperation<OperationRemoveStreams> },
		{ L"ReplaceAccount", CreateOperation<OperationReplaceAccount> },
		{ L"ReplaceMap", CreateOperation<OperationReplaceMap> },
		{ L"Report", CreateOperation<OperationReport> },
		{ L"ResetChildren", CreateOperation<OperationResetChildren> },
		{ L"RestoreSecurity", CreateOperation<OperationRestoreSecurity> },
		{ L"SetOwner", CreateOperation<OperationSetOwner> },
		{ L"SharePaths", CreateOperation<OperationSharePaths> },
		{ L"Threads", CreateOperation<OperationThreads> },
		{ L"UpdateHistoricalSids", CreateOperation<OperationSidHistory> },
		{ L"WhatIf", CreateOperation<OperationWhatIf> },
	};

	// Accept slash or dash prefixes and pass the canonical spelling to each operation.
	auto sCommand = NextArgument(oArgList);
	if (sCommand.front() == L'/' || sCommand.front() == L'-')
	{
		sCommand.erase(0, 1);
		for (const auto& tCommand : aCommands)
		{
			if (_wcsicmp(sCommand.c_str(), tCommand.Name) == 0)
				return tCommand.Create(oArgList, tCommand.Name);
		}
		ConvertToUpper(sCommand);
	}

	Print(L"ERROR: Unrecognized parameter '{}'", sCommand);
	std::exit(-1);
}

PSID Operation::GetSidFromAce(PACE_ACCESS_HEADER tAce) noexcept
{
	PSID pSid = &reinterpret_cast<ACCESS_ALLOWED_ACE*>(tAce)->SidStart;
	if (tAce->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
		tAce->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE ||
		tAce->AceType == SYSTEM_AUDIT_OBJECT_ACE_TYPE ||
		tAce->AceType == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE ||
		tAce->AceType == ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE ||
		tAce->AceType == SYSTEM_AUDIT_CALLBACK_OBJECT_ACE_TYPE)
	{
		ACCESS_ALLOWED_OBJECT_ACE* oObjectAce = reinterpret_cast<ACCESS_ALLOWED_OBJECT_ACE*>(tAce);
		LPBYTE pSidStart = reinterpret_cast<LPBYTE>(&oObjectAce->ObjectType);
		if (oObjectAce->Flags & ACE_OBJECT_TYPE_PRESENT) pSidStart += sizeof(GUID);
		if (oObjectAce->Flags & ACE_INHERITED_OBJECT_TYPE_PRESENT) pSidStart += sizeof(GUID);
		pSid = (SID*)pSidStart;
	}
	return pSid;
}

bool Operation::ProcessAclAction(const WCHAR * const sSdPart, ObjectEntry & tObjectEntry, PACL & tCurrentAcl, bool & bAclReplacement)
{
	// return immediately if acl is null
	if (tCurrentAcl == nullptr) return false;

	// flag to note whether a change was actually made
	bool bMadeChange = false;
	bool bSkipIncrement = false;

	PACE_ACCESS_HEADER tAce = FirstAce(tCurrentAcl);
	for (ULONG iEntry = 0; iEntry < tCurrentAcl->AceCount;
		tAce = (bSkipIncrement) ? tAce : NextAce(tAce), iEntry += (bSkipIncrement) ? 0 : 1)
	{
		// reset skip increment variable
		bSkipIncrement = false;

		// do not bother with inherited aces
		if (IsInherited(tAce)) continue;

		// convenience variable for sid associated with ace
		PSID const tCurrentSid = GetSidFromAce(tAce);

		PSID tResultantSid = nullptr;
		const SidActionResult tResult = DetermineSid(sSdPart, tObjectEntry, tCurrentSid, tResultantSid);

		if (tResult == Remove)
		{
			DeleteAce(tCurrentAcl, iEntry);
			bMadeChange = true;
			bSkipIncrement = true;
			continue;
		}
		else if (tResult == Replace)
		{
			PSID const tOldSid = tCurrentSid;
			PSID const tNewSid = tResultantSid;
			if (tNewSid == nullptr)
			{
				InputOutput::AddError(L"Unable to resolve replacement SID.", sSdPart);
				continue;
			}
			const DWORD iOldLen = SidLength(tOldSid);
			const DWORD iNewLen = SidLength(tNewSid);

			// skip unchanged sids while continuing the remaining mappings
			if (SidMatch(tOldSid, tNewSid)) continue;

			// if lengths are equals just overwrite the old sid with the new sid
			if (iOldLen == iNewLen)
			{
				memcpy(tOldSid, tNewSid, iNewLen);
				bMadeChange = true;
				continue;
			}

			// retain a valid ACL when a longer SID would exceed its size field
			ACL_SIZE_INFORMATION tAclInfo{};
			if (!GetAclInformation(tCurrentAcl, &tAclInfo, sizeof(tAclInfo), AclSizeInformation) ||
				tAclInfo.AclBytesInUse + iNewLen - iOldLen > MAXWORD)
			{
				InputOutput::AddError(L"Unable to replace SID within the ACL size limit.", sSdPart);
				continue;
			}
			const DWORD iAclSize = tAclInfo.AclBytesInUse + iNewLen - iOldLen;

			// casted convenience variables
			PACL const tAcl = tCurrentAcl;
			PBYTE const tAclLoc = (PBYTE)tAcl;
			PBYTE const tAceLoc = (PBYTE)tAce;
			PBYTE const tOldSidLoc = static_cast<PBYTE>(tOldSid);
			const auto iAceOffset = tAceLoc - tAclLoc;
			const auto iSidOffset = tOldSidLoc - tAclLoc;
			const auto iTailSize = tAclInfo.AclBytesInUse - iSidOffset - iOldLen;

			// reuse available capacity while retaining callback data and following entries
			if (iAclSize <= tAcl->AclSize)
			{
				memmove(tOldSidLoc + iNewLen, tOldSidLoc + iOldLen, iTailSize);
				memcpy(tOldSid, tNewSid, iNewLen);
			}

			// if the size is bigger than we should expand the acl to accommodate the
			// new size and then copy the various parts into the new memory
			else
			{
				PBYTE const tNewAcl = static_cast<PBYTE>(LocalAlloc(LMEM_FIXED, iAclSize));
				if (tNewAcl == nullptr)
				{
					Print(L"ERROR: Unable to allocate memory for new SID.");
					std::exit(-1);
				}

				memcpy(tNewAcl, tAclLoc, iSidOffset);
				memcpy(tNewAcl + iSidOffset, tNewSid, iNewLen);
				memcpy(tNewAcl + iSidOffset + iNewLen, tOldSidLoc + iOldLen, iTailSize);

				// free the existing pointer and update the value that was passed
				if (bAclReplacement) LocalFree(tAcl);
				tAce = (PACE_ACCESS_HEADER)(tNewAcl + iAceOffset);
				tCurrentAcl = (PACL)tNewAcl;
				bAclReplacement = true;
			}

			// update size in ace header
			tAce->AceSize += static_cast<WORD>(iNewLen - iOldLen);

			// update the ACL size after its storage and ACE header are ready
			tCurrentAcl->AclSize = static_cast<WORD>(iAclSize);
			bMadeChange = true;
		}
	}

	// return flag to indicate something has actually changed
	return bMadeChange;
}

std::vector<std::wstring> Operation::SplitArgs(std::wstring sInput, const std::wstring & sDelimiter)
{
	const std::wregex oRegex(sDelimiter);
	const std::wsregex_token_iterator oFirst{ sInput.begin(), sInput.end(), oRegex, -1 }, oLast;
	return { oFirst, oLast };
}

bool Operation::ProcessSidAction(const WCHAR* sSdPart, ObjectEntry& tObjectEntry, PSID& tCurrentSid)
{
	PSID tResultantSid = nullptr;
	const auto tResult = DetermineSid(sSdPart, tObjectEntry, tCurrentSid, tResultantSid);
	if (tResult == Nothing) return false;

	// use the built-in Administrators group when removing an owner or group
	if (tResult == Remove) tResultantSid = GetSidFromName(L"S-1-5-32-544");
	if (!tResultantSid)
	{
		InputOutput::AddError(L"Unable to resolve replacement SID.", sSdPart);
		return false;
	}
	if (SidMatch(tCurrentSid, tResultantSid)) return false;
	tCurrentSid = tResultantSid;
	return true;
}

std::vector<std::wstring> Operation::ProcessAndCheckArgs(int iArgsRequired, std::queue<std::wstring> & oArgList, const std::wstring & sDelimiter)
{
	// check if around arguments exist yet
	if (iArgsRequired > 0 && oArgList.empty())
	{
		Print(L"ERROR: An option that was specified is missing a required parameter.");
		std::exit(-1);
	}

	// parse the parameters, splitting on :
	const std::wstring sArg = oArgList.front(); oArgList.pop();
	std::vector<std::wstring> oSubArgs = SplitArgs(sArg, sDelimiter);

	// verify we have enough parameters
	if (oSubArgs.size() < static_cast<size_t>(iArgsRequired))
	{
		Print(L"ERROR: An option that was specified is missing a required parameter.");
		std::exit(-1);
	}

	// return the parsed args
	return oSubArgs;
}

void Operation::ProcessGranularTargetting(std::wstring sScope)
{
	// parse the parameters, splitting on :
	const std::wregex oRegex(L",");
	const std::wsregex_token_iterator oFirst{ sScope.begin(), sScope.end(), oRegex, -1 }, oLast;
	const std::vector<std::wstring> sScopeOpts = { oFirst, oLast };

	// default all to false if calling this method
	AppliesToDacl = false;
	AppliesToSacl = false;
	AppliesToOwner = false;
	AppliesToGroup = false;
	AppliesToObject = false;

	for (auto& sScopeOpt : sScopeOpts)
	{
		if (sScopeOpt == L"DACL") AppliesToDacl = true;
		else if (sScopeOpt == L"SACL") AppliesToSacl = true;
		else if (sScopeOpt == L"OWNER") AppliesToOwner = true;
		else if (sScopeOpt == L"GROUP") AppliesToGroup = true;
		else
		{
			// complain
			Print(L"ERROR: Unrecognized scope qualifier '{}'", sScopeOpt);
			std::exit(-1);
		}
	}
}

std::wstring Operation::NextArgument(std::queue<std::wstring>& oArgList)
{
	// keep paths and regular expressions intact
	if (oArgList.empty() || oArgList.front().empty())
	{
		Print(L"ERROR: An option that was specified is missing a required parameter.");
		std::exit(-1);
	}

	auto sValue = std::move(oArgList.front());
	oArgList.pop();
	return sValue;
}

std::pair<std::wstring, std::wstring> Operation::PatternArgument(std::queue<std::wstring>& oArgList,
	bool bRequireSuffix)
{
	// a colon in a character class, escape or noncapturing group belongs to the pattern
	auto sValue = NextArgument(oArgList);
	bool bInClass = false;
	for (size_t i = 0; i < sValue.size(); ++i)
	{
		if (sValue[i] == L'\\') ++i;
		else if (sValue[i] == L'[') bInClass = true;
		else if (sValue[i] == L']') bInClass = false;
		else if (sValue[i] == L':' && !bInClass && !(i >= 2 && sValue[i - 2] == L'(' && sValue[i - 1] == L'?'))
		{
			if (i && i + 1 < sValue.size()) return { sValue.substr(0, i), sValue.substr(i + 1) };
			bRequireSuffix = true;
			break;
		}
	}
	if (!bRequireSuffix) return { std::move(sValue), {} };
	Print(L"ERROR: Missing or invalid pattern parameter.");
	std::exit(-1);
}

LONGLONG Operation::ParseNumber(const std::wstring& sValue, const std::wstring& sCommand, LONGLONG iMax)
{
	// require a complete decimal number within the supported range
	errno = 0;
	const auto iValue = std::wcstoll(sValue.c_str(), nullptr, 10);
	if (sValue.empty() || sValue.find_first_not_of(L"0123456789") != std::wstring::npos ||
		errno == ERANGE || iValue > iMax)
	{
		Print(L"ERROR: Invalid number '{}' specified for parameter '{}'.", sValue, sCommand);
		std::exit(-1);
	}
	return iValue;
}
