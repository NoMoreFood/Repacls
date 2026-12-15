#include "OperationGrantDenyPerms.h"
#include "OperationCheckCanonical.h"
#include "InputOutput.h"
#include "Helpers.h"

#include <map>

OperationGrantDenyPerms::OperationGrantDenyPerms(std::queue<std::wstring>& oArgList, const std::wstring & sCommand)
{
	// AddAccountIfMissing grants inheritable full control
	const bool bMissing = sCommand == L"AddAccountIfMissing";
	const bool bDeny = sCommand == L"DenyPerms";
	const auto sArgs = NextArgument(oArgList);
	const auto iColon = sArgs.find(L':');
	if (bMissing != (iColon == std::wstring::npos) || !iColon)
	{
		Print(L"ERROR: Invalid account or permissions for parameter '{}'.", sCommand);
		std::exit(-1);
	}
	sIdentity = sArgs.substr(0, iColon);
	sPerms = bMissing ? L"(OI)(CI)(F)" : sArgs.substr(iColon + 1);
	ConvertToUpper(sPerms);

	// resolve the trustee once for all objects
	const auto tSid = GetSidFromName(sIdentity);
	if (!tSid)
	{
		Print(L"ERROR: Invalid account '{}' specified for parameter '{}'.", sIdentity, sCommand);
		std::exit(-1);
	}
	BuildTrusteeWithSid(&tEa.Trustee, tSid);
	tEa.grfAccessMode = bDeny ? DENY_ACCESS : GRANT_ACCESS;

	// list for easily parsing icacls permissions access syntax
	static const std::map<std::wstring_view, DWORD> aPermsMap =
	{
		/* combo perms */
		{ L"N", 0 },
		{ L"F", FILE_ALL_ACCESS },
		{ L"M", FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE },
		{ L"RX", FILE_GENERIC_READ | FILE_GENERIC_EXECUTE },
		{ L"R", FILE_GENERIC_READ },
		{ L"W", FILE_GENERIC_WRITE },
		{ L"D", SYNCHRONIZE | DELETE },

		/* itemized perms */
		{ L"DE", DELETE },
		{ L"RC", READ_CONTROL },
		{ L"WDAC", WRITE_DAC },
		{ L"WO", WRITE_OWNER },
		{ L"S", SYNCHRONIZE },
		{ L"AS", ACCESS_SYSTEM_SECURITY },
		{ L"MA", MAXIMUM_ALLOWED },
		{ L"GR", GENERIC_READ },
		{ L"GW", GENERIC_WRITE },
		{ L"GE", GENERIC_EXECUTE },
		{ L"GA", GENERIC_ALL },
		{ L"RD", FILE_READ_DATA | FILE_LIST_DIRECTORY },
		{ L"WD", FILE_WRITE_DATA | FILE_ADD_FILE },
		{ L"AD", FILE_APPEND_DATA | FILE_ADD_SUBDIRECTORY },
		{ L"REA", FILE_READ_EA },
		{ L"WEA", FILE_WRITE_EA },
		{ L"X", FILE_EXECUTE | FILE_TRAVERSE },
		{ L"DC", FILE_DELETE_CHILD },
		{ L"RA", FILE_READ_ATTRIBUTES },
		{ L"WA", FILE_WRITE_ATTRIBUTES }
	};

	// list for easily parsing icacls inheritance syntax
	static const std::map<std::wstring_view, DWORD> aInheritMap =
	{
		{ L"OI", OBJECT_INHERIT_ACE },
		{ L"CI", CONTAINER_INHERIT_ACE },
		{ L"IO", INHERIT_ONLY_ACE },
		{ L"NP", NO_PROPAGATE_INHERIT_ACE }
	};

	// require complete parenthesized tokens, including at least one access permission
	bool bHasPermission = false;
	std::wstring_view sRemaining = sPerms;
	while (sRemaining.starts_with(L'('))
	{
		const auto iEnd = sRemaining.find(L')');
		if (iEnd == std::wstring_view::npos) break;
		const auto sKey = sRemaining.substr(1, iEnd - 1);
		if (const auto oPermission = aPermsMap.find(sKey); oPermission != aPermsMap.end())
		{
			bHasPermission = true;
			tEa.grfAccessPermissions |= oPermission->second;
		}
		else if (const auto oFlag = aInheritMap.find(sKey); oFlag != aInheritMap.end())
			tEa.grfInheritance |= oFlag->second;
		else break;
		sRemaining.remove_prefix(iEnd + 1);
	}

	if (!bHasPermission || !sRemaining.empty())
	{
		Print(L"ERROR: Invalid permission string '{}' specified for parameter '{}'.", sPerms, sCommand);
		std::exit(-1);
	}
	sIdentity = GetNameFromSidEx(tSid);

	// flag this as being an ace-level action
	AppliesToDacl = true;
}

bool OperationGrantDenyPerms::ProcessAclAction(const WCHAR* const sSdPart, ObjectEntry& tObjectEntry, PACL& tCurrentAcl, bool& bAclReplacement)
{
	// define what constitutes 'full control' based on the object
	const DWORD iObjectTypeMask = IsDirectory(tObjectEntry.Attributes)
		? ~0 : ~(CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE);

	// verify this is not already part of the ace as an inherited or explicit entry
	if (tCurrentAcl != nullptr)
	{
		PACE_ACCESS_HEADER tAceDacl = FirstAce(tCurrentAcl);
		for (ULONG iEntry = 0; iEntry < tCurrentAcl->AceCount; tAceDacl = NextAce(tAceDacl), iEntry++)
		{
			// only an unconditional ACE of the requested type can be a duplicate
			if (tAceDacl->AceType != ((tEa.grfAccessMode == GRANT_ACCESS) ?
				ACCESS_ALLOWED_ACE_TYPE : ACCESS_DENIED_ACE_TYPE)) continue;

			// do not look at sids that are not the specified account
			const PSID tSid = GetSidFromAce(tAceDacl);
			if (SidNotMatch(tSid, ((PSID) tEa.Trustee.ptstrName))) continue;

			// skip if access mask is not exactly the same
			if (tAceDacl->Mask != tEa.grfAccessPermissions) continue;

			// skip this ace inheritance mask is not the same except if it is inherited
			if ((tAceDacl->AceFlags & static_cast<DWORD>(~INHERITED_ACE)) != 
				(tEa.grfInheritance & iObjectTypeMask)) continue;

			// if we got this far, it means we have a duplicate ace so just skip it
			return false;
		}
	}

	// since SetEntriesInAcl reacts poorly / unexpectedly in cases where the
	// acl is not canonical, just error out and continue on
	if (!OperationCheckCanonical::IsAclCanonical(tCurrentAcl))
	{
		InputOutput::AddError(L"Could not modify permissions because the access control list is not canonical.", sSdPart);
		return false;
	}

	// merge the new trustee into the dacl
	SmartPointer<PACL> tNewDacl(LocalFree, nullptr);
	if (SetEntriesInAcl(1, &tEa, tCurrentAcl, &tNewDacl) != ERROR_SUCCESS || !tNewDacl)
	{
		InputOutput::AddError(L"Could not modify permissions due to a system error.", sSdPart);
		return false;
	}

	// do not commit change is no actual change was made
	if (tCurrentAcl != nullptr && tCurrentAcl->AclSize == tNewDacl->AclSize &&
		memcmp(tCurrentAcl, tNewDacl, tCurrentAcl->AclSize) == 0)
	{
		return false;
	}

	// cleanup the old dacl (if necessary) and assign our new active dacl
	if (bAclReplacement) LocalFree(tCurrentAcl);
	tCurrentAcl = tNewDacl;
	*tNewDacl = nullptr;
	bAclReplacement = true;

	// flag to commit tag and cleanup dacl
	InputOutput::AddInfo(((tEa.grfAccessMode == GRANT_ACCESS) ? L"Granting '" : L"Denying '") 
		+ sIdentity + L"' with perms '" + sPerms + L"'", sSdPart);
	return true;
}
