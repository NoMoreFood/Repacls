#define UMDF_USING_NTSTATUS
#include <ntstatus.h>

#include <Windows.h>
#include <sddl.h>
#include <lmcons.h>
#include <atlbase.h>
#include <atlstr.h>
#include <Wscapi.h>
#include <iwscapi.h>
#include <fstream>
#include <climits>

#include <string>
#include <map>
#include <shared_mutex>

#include "Operation.h"
#include "Helpers.h"

PSID GetSidFromName(const std::wstring& sAccountName)
{
	// keep the SID storage stable for the lifetime of every operation
	static std::shared_mutex oMutex;
	static std::map<std::wstring, SmartPointer<PSID, LocalFree>> oNameToSidLookup;
	{
		std::shared_lock oLock(oMutex);
		const auto oEntry = oNameToSidLookup.find(sAccountName);
		if (oEntry != oNameToSidLookup.end()) return oEntry->second;
	}

	// accept SID strings directly or resolve the account to an owned SID
	SmartPointer<PSID, LocalFree> tSid;
	if (!ConvertStringSidToSid(sAccountName.c_str(), &tSid))
	{
		alignas(DWORD) std::array<BYTE, SECURITY_MAX_SID_SIZE> tBuffer{};
		std::array<WCHAR, UNLEN + 1> sDomain{};
		DWORD iSidSize = SECURITY_MAX_SID_SIZE, iDomainSize = UNLEN + 1;
		SID_NAME_USE tUse{};
		if (LookupAccountName(nullptr, sAccountName.c_str(), tBuffer.data(), &iSidSize,
			sDomain.data(), &iDomainSize, &tUse))
		{
			tSid = LocalAlloc(LMEM_FIXED, iSidSize);
			if (!tSid) return nullptr;
			memcpy(tSid, tBuffer.data(), iSidSize);
		}
		else if (GetLastError() != ERROR_NONE_MAPPED) return nullptr;
	}

	// cache unmapped accounts but allow transient failures to be retried
	std::unique_lock oLock(oMutex);
	return oNameToSidLookup.try_emplace(sAccountName, std::move(tSid)).first->second;
}

std::wstring GetNameFromSid(const PSID tSid, bool* bMarkAsOrphan)
{
	// return immediately if sid is null
	if (tSid == nullptr) return L"";

	// look up the raw SID bytes without allocating a key for cache hits
	static std::shared_mutex oMutex;
	static std::map<std::string, std::wstring, std::less<>> oSidToNameLookup;
	const std::string_view sKey(static_cast<const char*>(tSid), SidLength(tSid));
	{
		std::shared_lock oLock(oMutex);
		const auto oEntry = oSidToNameLookup.find(sKey);
		if (oEntry != oSidToNameLookup.end())
		{
			if (bMarkAsOrphan) *bMarkAsOrphan = oEntry->second.empty();
			return oEntry->second;
		}
	}

	// lookup the name for this sid
	SID_NAME_USE tNameUse = {};
	std::array<WCHAR, UNLEN + 1> sAccountName{};
	DWORD iAccountNameSize = UNLEN + 1;
	std::array<WCHAR, UNLEN + 1> sDomainName{};
	DWORD iDomainName = UNLEN + 1;
	std::wstring sFullName;
	if (LookupAccountSid(nullptr, tSid, sAccountName.data(),
	                     &iAccountNameSize, sDomainName.data(), &iDomainName, &tNameUse) == 0)
	{
		const DWORD iError = GetLastError();
		if (iError != ERROR_NONE_MAPPED)
		{
			Print(L"ERROR: Unexpected error returned from account lookup ({}).", iError);
			return L"";
		}
	}
	else
	{
		// generate full name in domain\name format
		sFullName = std::wstring(sDomainName.data()) + L"\\" + sAccountName.data();
	}

	// store an owned key and use the winning lookup if another thread resolved it first
	std::unique_lock oLock(oMutex);
	const auto& sName = oSidToNameLookup.try_emplace(std::string(sKey), std::move(sFullName)).first->second;
	if (bMarkAsOrphan) *bMarkAsOrphan = sName.empty();
	return sName;
}

std::wstring GetNameFromSidEx(const PSID tSid, bool* bMarkAsOrphan)
{
	if (tSid == nullptr) return L"";

	// if sid is resolvable then return the account name
	std::wstring sName = GetNameFromSid(tSid, bMarkAsOrphan);
	if (!sName.empty()) return sName;

	// if sid is unresolvable then return sid in string form
	SmartPointer<WCHAR*, LocalFree> sSidBuf;
	if (!ConvertSidToStringSid(tSid, &sSidBuf)) return L"";
	std::wstring sSid(sSidBuf);
	return sSid;
}

std::wstring GetDomainNameFromSid(const PSID tSid)
{
	// do a reverse lookup using our normal call
	std::wstring sDomainName = GetNameFromSidEx(tSid, nullptr);

	// sometimes the domain will be returned as DOMAIN\DOMAIN instead
	// of just DOMAIN\ so lets trim off any excess characters
	const std::wstring::size_type nSlash = sDomainName.find(L'\\');
	if (nSlash != std::wstring::npos) sDomainName.erase(nSlash + 1);
	return sDomainName;
}

std::wstring GenerateInheritanceFlags(DWORD iCurrentFlags)
{
	std::wstring sFlags;
	if (CONTAINER_INHERIT_ACE & iCurrentFlags) sFlags += L"Container Inherit;";
	if (OBJECT_INHERIT_ACE & iCurrentFlags) sFlags += L"Object Inherit;";
	if (NO_PROPAGATE_INHERIT_ACE & iCurrentFlags) sFlags += L"Do Not Propagate Inherit;";
	if (INHERIT_ONLY_ACE & iCurrentFlags) sFlags += L"Inherit Only;";

	// handle the empty case or trim off the trailing semicolon
	if (sFlags.empty()) sFlags = L"None";
	else sFlags.pop_back();

	// return the calculated string
	return sFlags;
}

std::wstring GenerateAccessMask(DWORD iCurrentMask)
{
	// define the aesthetic names of permission 
	static constexpr struct MaskDefinitionsType
	{
		const DWORD Mask;
		const WCHAR* Description;
	}
	MaskDefinitions[] =
	{
		{ FILE_ALL_ACCESS, L"Full Control" },
		{ FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE, L"Modify" },
		{ FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, L"Read & Execute" },
		{ FILE_GENERIC_EXECUTE, L"Execute" },
		{ FILE_GENERIC_READ, L"Read" },
		{ FILE_GENERIC_WRITE, L"Write" },
		{ FILE_EXECUTE, L"Traverse Folder/Execute File" },
		{ FILE_READ_DATA, L"List Folder/Read Data" },
		{ FILE_READ_ATTRIBUTES, L"Read Attributes" },
		{ FILE_READ_EA, L"Read Extended Attributes" },
		{ FILE_WRITE_DATA, L"Create Files/Write Data" },
		{ FILE_APPEND_DATA, L"Create Folders/Append Data" },
		{ FILE_WRITE_ATTRIBUTES, L"Write Attributes" },
		{ FILE_WRITE_EA, L"Write Extended Attributes" },
		{ FILE_DELETE_CHILD, L"Delete Children" },
		{ DELETE, L"Delete" },
		{ READ_CONTROL, L"Read Permissions" },
		{ WRITE_DAC, L"Set Permissions" },
		{ WRITE_OWNER, L"Take Ownership" },
		{ SYNCHRONIZE, L"Synchronize" },
		{ GENERIC_ALL, L"Generic All" },
		{ GENERIC_WRITE, L"Generic Write" },
		{ GENERIC_READ, L"Generic Read" },
		{ GENERIC_EXECUTE, L"Generic Execute" }
	};

	// loop through the mask and construct of string of the names
	std::wstring sMaskList;
	for (const auto& [iMask, sDescription] : MaskDefinitions)
	{
		if ((iCurrentMask & iMask) != iMask) continue;
		sMaskList += sDescription;
		sMaskList += L';';
		iCurrentMask ^= iMask;
		if (!iCurrentMask) break;
	}

	// if any remaining permission bits exist, append them as well
	if (iCurrentMask != 0)
	{
		sMaskList += L"Unrecognized Permissions (" + std::to_wstring(iCurrentMask) + L");";
	}

	// handle the empty case or trim off the trailing semicolon
	if (sMaskList.empty()) sMaskList = L"None";
	else sMaskList.pop_back();

	// return the calculated string
	return sMaskList;
}

VOID EnablePrivs()
{
	// enable privileges already assigned to this process without changing account policy
	SmartPointer<HANDLE, CloseHandle> hToken;
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &hToken))
	{
		Print(L"WARNING: Could not open process token for enabling privileges.");
		return;
	}

	const WCHAR* sPrivsToSet[] = { SE_RESTORE_NAME, SE_BACKUP_NAME,
		SE_TAKE_OWNERSHIP_NAME, SE_CHANGE_NOTIFY_NAME, SE_SECURITY_NAME };
	for (const auto* sPrivilege : sPrivsToSet)
	{
		TOKEN_PRIVILEGES tPrivEntry{};
		tPrivEntry.PrivilegeCount = 1;
		tPrivEntry.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
		if (!LookupPrivilegeValue(nullptr, sPrivilege, &tPrivEntry.Privileges[0].Luid) ||
			!AdjustTokenPrivileges(hToken, FALSE, &tPrivEntry, 0, nullptr, nullptr) ||
			GetLastError() == ERROR_NOT_ALL_ASSIGNED)
		{
			Print(L"WARNING: Could not enable privilege: {}", sPrivilege);
		}
	}
}

void ReadInputFile(const std::wstring& sPath, const std::function<void(const std::wstring&)>& ProcessLine)
{
	// read bytes so invalid UTF-8 and embedded control characters cannot truncate the input
	std::ifstream fFile(sPath, std::ios::binary);
	if (!fFile)
	{
		Print(L"ERROR: Could not open file '{}'.", sPath);
		std::exit(-1);
	}

	auto ReadError = [&]()
	{
		Print(L"ERROR: Unable to read UTF-8 input file '{}'.", sPath);
		std::exit(-1);
	};

	bool bFirst = true;
	std::string sBytes;
	std::wstring sLine;
	while (std::getline(fFile, sBytes))
	{
		// consume the optional UTF-8 marker and Windows line ending
		if (bFirst && sBytes.starts_with("\xEF\xBB\xBF")) sBytes.erase(0, 3);
		bFirst = false;
		if (sBytes.ends_with('\r')) sBytes.pop_back();
		int iBytes = 0;
		if (sBytes.empty() || FAILED(SizeTToInt(sBytes.size(), &iBytes)) ||
			sBytes.find_first_of("\r\x1A\0", 0, 3) != std::string::npos)
			ReadError();

		// a UTF-8 line never expands to more UTF-16 code units than its byte count
		sLine.resize(sBytes.size());
		const int iLength = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, sBytes.data(), iBytes,
			sLine.data(), iBytes);
		if (!iLength) ReadError();
		sLine.resize(iLength);
		ProcessLine(sLine);
	}
	if (fFile.bad() || !fFile.eof()) ReadError();
}

void ReadAccountMap(const std::wstring& sPath, const std::function<void(PSID, PSID)>& AddMapping)
{
	// resolve both endpoints before making the mapping available to a scan
	ReadInputFile(sPath, [&](const std::wstring& sLine)
	{
		const auto iColon = sLine.find(L':');
		if (iColon == std::wstring::npos || !iColon || iColon + 1 == sLine.size() || sLine.rfind(L':') != iColon)
		{
			Print(L"ERROR: The replacement map line '{}' is invalid.", sLine);
			std::exit(-1);
		}

		const auto tSearch = GetSidFromName(sLine.substr(0, iColon));
		const auto tTarget = GetSidFromName(sLine.substr(iColon + 1));
		if (!tSearch || !tTarget)
		{
			Print(L"ERROR: Invalid account in map line '{}'.", sLine);
			std::exit(-1);
		}
		AddMapping(tSearch, tTarget);
	});
}

std::wregex CompileRegex(const std::wstring& sPattern, const std::wstring& sCommand, std::wregex::flag_type iFlags)
{
	try
	{
		return std::wregex(sPattern, iFlags);
	}
	catch (const std::regex_error&)
	{
		Print(L"ERROR: Invalid regular expression '{}' specified for parameter '{}'.", sPattern, sCommand);
		std::exit(-1);
	}
}

bool MatchesFileName(std::wstring_view sPath, const std::wregex& oPattern)
{
	// Match only the final component, including the entire name for a relative leaf.
	sPath.remove_prefix(sPath.find_last_of(L'\\') + 1);
	return std::regex_match(sPath.begin(), sPath.end(), oPattern);
}

HANDLE OpenReport(const std::wstring& sPath, const std::wstring& sOperation, const std::wstring& sHeader)
{
	// match aliases by volume and file ID before truncating a report
	using FileKey = std::tuple<DWORD, DWORD, DWORD, std::wstring>;
	static std::map<FileKey, std::pair<SmartPointer<HANDLE, CloseHandle>, std::wstring>> oReports;
	SmartPointer<HANDLE, CloseHandle> hFile(CreateFile(sPath.c_str(), GENERIC_WRITE,
		FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
	BY_HANDLE_FILE_INFORMATION tInfo{};
	if (!hFile.IsValid() || !GetFileInformationByHandle(hFile, &tInfo))
	{
		Print(L"ERROR: Could not open report file '{}' for parameter '{}'.", sPath, sOperation);
		std::exit(-1);
	}

	// named streams on the same file have identical file IDs but independent contents
	const auto iName = sPath.find_last_of(L"\\/") + 1;
	const bool bDriveRelative = !iName && sPath.size() > 1 && sPath.at(1) == L':';
	const auto iStream = sPath.find(L':', bDriveRelative ? 2 : iName);
	std::wstring sStream;
	if (iStream != std::wstring::npos)
	{
		sStream = sPath.substr(iStream + 1);
		sStream = sStream.substr(0, sStream.find(L':'));
		ConvertToUpper(sStream);
	}
	const FileKey oKey{ tInfo.dwVolumeSerialNumber, tInfo.nFileIndexHigh, tInfo.nFileIndexLow, sStream };
	const auto [oReport, bNew] = oReports.try_emplace(oKey, std::move(hFile), sOperation);
	if (oReport->second.second != sOperation)
	{
		Print(L"ERROR: The same file was used in mismatching report operations.");
		std::exit(-1);
	}

	// use one synchronous handle and write the UTF-8 marker and header only once
	const HANDLE hReport = oReport->second.first;
	if (bNew && (!SetEndOfFile(hReport) || !WriteToFile(L"\uFEFF" + sHeader, hReport)))
	{
		Print(L"ERROR: Could not initialize report file for parameter '{}'.", sOperation);
		std::exit(-1);
	}
	return hReport;
}

// Each successful initialization, including S_FALSE, needs a matching release on the same thread.
struct ComApartment final
{
	const HRESULT Result = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

	ComApartment() noexcept = default;
	ComApartment(const ComApartment&) = delete;
	ComApartment& operator=(const ComApartment&) = delete;
	ComApartment(ComApartment&&) = delete;
	ComApartment& operator=(ComApartment&&) = delete;
	~ComApartment() { if (SUCCEEDED(Result)) CoUninitialize(); }
};

std::wstring GetAntivirusStateDescription()
{
	// initialize COM for checking the antivirus status
	const ComApartment oCom;
	if (FAILED(oCom.Result)) return L"Unknown";

	// query each registered product until an active provider is found
	CComPtr<IWSCProductList> oProducts;
	LONG iCount = 0;
	if (FAILED(oProducts.CoCreateInstance(__uuidof(WSCProductList), nullptr, CLSCTX_INPROC_SERVER)) ||
		FAILED(oProducts->Initialize(WSC_SECURITY_PROVIDER_ANTIVIRUS)) || FAILED(oProducts->get_Count(&iCount)))
		return L"Unknown";

	for (LONG i = 0; i < iCount; ++i)
	{
		CComPtr<IWscProduct> oProduct;
		WSC_SECURITY_PRODUCT_STATE iState{};
		if (FAILED(oProducts->get_Item(i, &oProduct)) || FAILED(oProduct->get_ProductState(&iState))) return L"Unknown";
		if (iState == WSC_SECURITY_PRODUCT_STATE_ON) return L"On";
	}
	return L"Off";
}

std::wstring FileTimeToString(const FILETIME tFileTime)
{
	// leave unavailable timestamps empty
	SYSTEMTIME tTime{};
	if ((!tFileTime.dwLowDateTime && !tFileTime.dwHighDateTime) || !FileTimeToSystemTime(&tFileTime, &tTime))
		return L"";
	return std::format(L"{:04}-{:02}-{:02} {:02}:{:02}:{:02}", tTime.wYear, tTime.wMonth, tTime.wDay,
		tTime.wHour, tTime.wMinute, tTime.wSecond);
}

std::wstring FileSizeToString(const LARGE_INTEGER iFileSize)
{
	// convert the file size to a string
	return std::format(L"{}", static_cast<ULONGLONG>(iFileSize.QuadPart));
}

std::wstring FileAttributesToString(const DWORD iAttributes)
{
	// decode attributes
	std::wstring sAttributes;
	if (iAttributes & FILE_ATTRIBUTE_READONLY) sAttributes += L"R";
	if (iAttributes & FILE_ATTRIBUTE_HIDDEN) sAttributes += L"H";
	if (iAttributes & FILE_ATTRIBUTE_SYSTEM) sAttributes += L"S";
	if (iAttributes & FILE_ATTRIBUTE_DIRECTORY) sAttributes += L"D";
	if (iAttributes & FILE_ATTRIBUTE_ARCHIVE) sAttributes += L"A";
	if (iAttributes & FILE_ATTRIBUTE_TEMPORARY) sAttributes += L"T";
	if (iAttributes & FILE_ATTRIBUTE_COMPRESSED) sAttributes += L"C";
	if (iAttributes & FILE_ATTRIBUTE_OFFLINE) sAttributes += L"O";
	if (iAttributes & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) sAttributes += L"N";
	if (iAttributes & FILE_ATTRIBUTE_ENCRYPTED) sAttributes += L"E";
	return sAttributes;
}

BOOL WriteToFile(const std::wstring& sStringToWrite, HANDLE hFile)
{
	if (sStringToWrite.empty()) return TRUE;
	int iLength = 0;
	if (FAILED(SizeTToInt(sStringToWrite.size(), &iLength))) return FALSE;

	// see how many characters we need to store as utf-8
	int iChars = WideCharToMultiByte(CP_UTF8, 0, sStringToWrite.c_str(),
		iLength, nullptr, 0, nullptr, nullptr);
	if (iChars == 0)
	{
		return FALSE;
	}

	// allocate and do the conversion
	thread_local std::string sString;
	sString.resize(iChars);
	iChars = WideCharToMultiByte(CP_UTF8, 0, sStringToWrite.c_str(),
		iLength, sString.data(), iChars, nullptr, nullptr);
	if (iChars == 0)
	{
		return FALSE;
	}

	// write to file, free memory, and return result
	DWORD iBytes = 0, iToWrite = 0;
	return SUCCEEDED(IntToDWord(iChars, &iToWrite)) &&
		WriteFile(hFile, sString.data(), iToWrite, &iBytes, nullptr) && iBytes == iToWrite;
}

VOID InitThreadCom()
{
	// balance COM initialization on every thread that uses it
	thread_local const ComApartment oCom;
	if (FAILED(oCom.Result))
	{
		Print(L"Could not initialize COM.");
		std::exit(-1);
	}
}
