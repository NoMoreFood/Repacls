#pragma once

#include <Windows.h>
#include <AccCtrl.h>
#include <AclAPI.h>
#include <intsafe.h>
#include <array>
#include <bit>
#include <span>
#include <string>
#include <vector>
#include <queue>
#include <algorithm>
#include <cwchar>
#include <map>
#include <memory>
#include <mutex>
#include <format>
#include <functional>
#include <utility>
#include <iostream>

typedef struct ObjectEntry
{
	std::wstring Name;
	SE_OBJECT_TYPE ObjectType = {};
	DWORD Attributes = {};
	FILETIME ModifiedTime = {};
	FILETIME CreationTime = {};
	LARGE_INTEGER FileSize = {};
	unsigned int Depth = {};

	std::wstring NameExtended;
	HANDLE hObject = nullptr;
}
ObjectEntry;

// Locate an aligned record inside a variable-length Windows buffer.
template<typename T>
T* NativeRecord(void* pBuffer, size_t iLength, size_t iOffset, size_t iHeaderSize = sizeof(T)) noexcept
{
	if (!pBuffer || iOffset % alignof(T) || iOffset > iLength || iHeaderSize > iLength - iOffset)
		return nullptr;
	void* pRecord = std::span(static_cast<BYTE*>(pBuffer), iLength).subspan(iOffset).data();
	return static_cast<T*>(pRecord);
}

// generic header for allow, deny, and audit object aces
using ACE_ACCESS_HEADER = struct {
	BYTE AceType;
	BYTE AceFlags;
	WORD AceSize;
	ACCESS_MASK Mask;
} ;
using PACE_ACCESS_HEADER = ACE_ACCESS_HEADER*;

// Advance by each ACE's encoded size. Offsets survive an ACL reallocation.
struct AcePosition
{
	DWORD Index = 0;
	DWORD Offset = sizeof(ACL);

	PACE_ACCESS_HEADER Get(PACL tAcl) const noexcept
	{
		if (!tAcl || Index >= tAcl->AceCount) return nullptr;
		auto* tAce = NativeRecord<ACE_ACCESS_HEADER>(tAcl, tAcl->AclSize, Offset);
		if (!tAce || tAce->AceSize < sizeof(ACE_ACCESS_HEADER) || tAce->AceSize > tAcl->AclSize - Offset)
			return nullptr;
		return tAce;
	}

	AcePosition After(const ACE_ACCESS_HEADER& tAce) const noexcept
	{
		return { Index + 1, Offset + tAce.AceSize };
	}
};

// define our own version of sid length since its faster
constexpr DWORD SidLength(PSID x) { return sizeof(SID) + (static_cast<SID*>(x)->SubAuthorityCount - 1) * sizeof(static_cast<SID*>(x)->SubAuthority); };
constexpr bool SidMatch(PSID x, PSID y)
{
	return x == y || (x != nullptr && y != nullptr && SidLength(x) == SidLength(y) &&
		__builtin_memcmp(x, y, SidLength(x)) == 0);
}
constexpr bool SidNotMatch(PSID x, PSID y) { return !SidMatch(x, y); };

// macros for checking file attributes
constexpr bool CheckBitSet(DWORD x, DWORD y) { return (((x) & (y)) != 0); }
constexpr bool IsDirectory(DWORD x) { return CheckBitSet(x, FILE_ATTRIBUTE_DIRECTORY); };
constexpr bool IsHiddenSystem(DWORD x) { return CheckBitSet(x, FILE_ATTRIBUTE_HIDDEN) && CheckBitSet(x, FILE_ATTRIBUTE_SYSTEM); };
constexpr bool IsReparsePoint(DWORD x) { return CheckBitSet(x, FILE_ATTRIBUTE_REPARSE_POINT); };

// a few simple defines for convenience
constexpr bool IsInherited(const ACE_ACCESS_HEADER* x) { return CheckBitSet((x)->AceFlags, INHERITED_ACE); };
constexpr bool HasContainerInherit(const ACE_ACCESS_HEADER* x) { return CheckBitSet((x)->AceFlags, CONTAINER_INHERIT_ACE); };
constexpr bool HasObjectInherit(const ACE_ACCESS_HEADER* x) { return CheckBitSet((x)->AceFlags, OBJECT_INHERIT_ACE); };
constexpr bool HasInheritOnly(const ACE_ACCESS_HEADER* x) { return CheckBitSet((x)->AceFlags, INHERIT_ONLY_ACE); };
constexpr bool HasNoPropogate(const ACE_ACCESS_HEADER* x) { return CheckBitSet((x)->AceFlags, NO_PROPAGATE_INHERIT_ACE); };
constexpr DWORD GetNonOiCiIoBits(const ACE_ACCESS_HEADER* x) { return ((~(CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE)) & (x)->AceFlags); };

// string helper operations
constexpr void ConvertToUpper(std::wstring& str)
{
	std::ranges::transform(str, str.begin(), towupper);
}

template <typename... Args>
constexpr std::wstring OutToCsv(Args const&... args)
{
	std::wstring out;

	// quote fields and escape embedded quotation marks
	for (std::wstring_view field : { std::wstring_view{ args }... })
	{
		out += out.empty() ? L"\"" : L",\"";
		for (const WCHAR character : field)
		{
			if (character == L'"') out += L'"';
			out += character;
		}
		out += L'"';
	}
	return out + L"\n";
}

// serialize complete lines across all format argument types
inline std::mutex oPrintMutex;

template<typename... Args>
void Print(std::wformat_string<Args...> fmt, Args&&... args)
{
	const std::wstring sLine = std::format(fmt, std::forward<Args>(args)...) + L"\n";
	std::lock_guard<std::mutex> oLock(oPrintMutex);
	std::wcout << sLine;
}

typedef enum SidActionResult : char
{
	Nothing = 0,
	Replace = 1 << 0,
	Remove = 1 << 1
}
SidActionResult;

class Operation
{
protected:

	static std::wstring NextArgument(std::queue<std::wstring>& oArgList);
	static std::vector<std::wstring> SplitArgs(const std::wstring& sInput, WCHAR cDelimiter);
	static std::vector<std::wstring> ProcessAndCheckArgs(size_t iArgsRequired,
		std::queue<std::wstring>& oArgList, WCHAR cDelimiter = L':');
	static std::pair<std::wstring, std::wstring> PatternArgument(std::queue<std::wstring>& oArgList,
		bool bRequireSuffix = true);
	static LONGLONG ParseNumber(const std::wstring& sValue, const std::wstring& sCommand, LONGLONG iMax = LLONG_MAX);
	static bool CopyAcl(const WCHAR* sSdPart, PACL& tCurrentAcl, bool& bAclReplacement,
		const std::function<PSID(PSID)>& ResolveTarget);
	void ProcessGranularTargetting(std::wstring sScope);

public:

	bool AppliesToDacl = false;
	bool AppliesToSacl = false;
	bool AppliesToOwner = false;
	bool AppliesToGroup = false;
	bool AppliesToSd = false;
	bool AppliesToObject = false;

	bool AppliesToChildrenOnly = false;
	bool ExclusiveOperation = false;

	bool EnableInheritance = false;

	// descriptor readers return null, a restore returns a separately owned replacement
	virtual PSECURITY_DESCRIPTOR ProcessSdAction(const std::wstring&, PSECURITY_DESCRIPTOR) noexcept(false) { return nullptr; }
	virtual bool ProcessAclAction(const WCHAR * sSdPart, ObjectEntry & tObjectEntry, PACL & tCurrentAcl, bool & bAclReplacement);
	bool ProcessSidAction(const WCHAR* sSdPart, ObjectEntry& tObjectEntry, PSID& tCurrentSid);
	virtual SidActionResult DetermineSid(const WCHAR*, ObjectEntry&, PSID, PSID&) noexcept(false) { return Nothing; }
	virtual void ProcessObjectAction(ObjectEntry&) noexcept(false) {}
	static PSID GetSidFromAce(PACE_ACCESS_HEADER tAce) noexcept;

	static std::unique_ptr<Operation> CreateInstance(std::queue<std::wstring>& oArgList);
	virtual ~Operation() = default;
};
