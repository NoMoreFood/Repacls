#pragma once

#include <Windows.h>
#include <sddl.h>
#include <string>
#include <functional>
#include <regex>

#include "Operation.h"

// helper functions
VOID EnablePrivs();
PSID GetSidFromName(const std::wstring & sAccountName);
std::wstring GetNameFromSid(PSID tSid, bool * bMarkAsOrphan = nullptr);
std::wstring GetNameFromSidEx(PSID tSid, bool * bMarkAsOrphan = nullptr);
std::wstring GetDomainNameFromSid(PSID tSid);
std::wstring GenerateAccessMask(DWORD iCurrentMask);
std::wstring GenerateInheritanceFlags(DWORD iCurrentFlags);
void ReadInputFile(const std::wstring& sPath, const std::function<void(const std::wstring&)>& ProcessLine);
void ReadAccountMap(const std::wstring& sPath, const std::function<void(PSID, PSID)>& AddMapping);
HANDLE OpenReport(const std::wstring& sPath, const std::wstring& sOperation, const std::wstring& sHeader);
std::wregex CompileRegex(const std::wstring& sPattern, const std::wstring& sCommand,
	std::wregex::flag_type iFlags = std::wregex::icase | std::wregex::optimize);
bool MatchesFileName(std::wstring_view sPath, const std::wregex& oPattern);
std::wstring GetAntivirusStateDescription();
std::wstring FileTimeToString(FILETIME tFileTime);
std::wstring FileSizeToString(LARGE_INTEGER iFileSize);
std::wstring FileAttributesToString(DWORD iAttributes);
BOOL WriteToFile(const std::wstring & sStringToWrite, HANDLE hFile);
VOID InitThreadCom();

// helper typedefs
struct SidCompare
{
	bool operator()(PSID p1, PSID p2) const
	{
		if (p1 == nullptr || p2 == nullptr) return p1 == nullptr && p2 != nullptr;
		const DWORD iLength1 = SidLength(p1);
		const DWORD iLength2 = SidLength(p2);
		if (iLength1 != iLength2) return iLength1 < iLength2;
		return memcmp(p1, p2, iLength1) > 0;
	}
};

// Own one Win32 resource with its matching release function.
template<typename T, auto Cleanup>
class SmartPointer final
{
public:

    explicit SmartPointer(T data = nullptr) noexcept : m_data(data) {}
    ~SmartPointer() { Release(); }
    SmartPointer(const SmartPointer&) = delete;
    SmartPointer& operator=(const SmartPointer&) = delete;
    SmartPointer(SmartPointer&& src) noexcept : m_data(std::exchange(src.m_data, nullptr)) {}

    SmartPointer& operator=(SmartPointer&& src) noexcept
    {
        if (this != std::addressof(src))
        {
            Release();
            m_data = std::exchange(src.m_data, nullptr);
        }
        return *this;
    }

    bool IsValid() const noexcept
    {
        return m_data != nullptr && m_data != INVALID_HANDLE_VALUE;
    }

    void Release() noexcept
    {
        if (IsValid())
        {
            Cleanup(m_data);
            m_data = nullptr;
        }
    }

    T operator=(T lp) noexcept
    {
        Release();
        m_data = lp;
        return m_data;
    }

    operator T() noexcept { return m_data; }
    T& operator*() noexcept  { return m_data; }
    T* operator&() noexcept  { return &m_data; }
    T operator->() noexcept { return m_data; }
    bool operator!() noexcept { return m_data == nullptr; }

private:

    T m_data;
};
