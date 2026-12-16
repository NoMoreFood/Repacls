#include <WinSock2.h>
#include <WS2tcpip.h>
#include <LMShare.h>
#include <LMAPIbuf.h>
#include <Iads.h>
#include <AdsHlp.h>
#include <AdsErr.h>
#include <atlbase.h>
#include <DsGetDC.h>

#pragma comment(lib,"activeds.lib")
#pragma comment(lib,"adsiid.lib")
#pragma comment(lib,"netapi32.lib")
#pragma comment(lib, "ws2_32.lib")

#include "OperationDomainPaths.h"

#include "OperationSharePaths.h"
#include "InputOutput.h"
#include "Helpers.h"

#include <regex>

OperationDomainPaths::OperationDomainPaths(std::queue<std::wstring>& oArgList, const std::wstring& sCommand)
{
	// exit if there are not enough arguments to parse
	const auto [sDomain, sOptions] = PatternArgument(oArgList, false);

	// address site argument option
	const bool bFilterSite = sCommand == L"DomainPathsWithSite";
	std::wregex oSite;
	if (bFilterSite) oSite = CompileRegex(NextArgument(oArgList), sCommand, std::wregex::ECMAScript);

	// initialize com for this thread
	InitThreadCom();

	// initialize windows socket library
	WSADATA tWinSockData{};
	if (WSAStartup(MAKEWORD(2, 2), &tWinSockData) != 0)
	{
		Print(L"Could not initialize Windows Sockets.");
		std::exit(-1);
	}

	struct SocketGuard
	{
		SocketGuard() = default;
		SocketGuard(const SocketGuard&) = delete;
		SocketGuard& operator=(const SocketGuard&) = delete;
		SocketGuard(SocketGuard&&) = delete;
		SocketGuard& operator=(SocketGuard&&) = delete;
		~SocketGuard() { WSACleanup(); }
	} oSocketGuard;

	// find a domain controller for the specified domain
	SmartPointer<PDOMAIN_CONTROLLER_INFO, NetApiBufferFree> pDomainControllerInfo;
	if (DsGetDcName(nullptr, sDomain.c_str(), nullptr, nullptr,
		DS_IS_FLAT_NAME | DS_RETURN_DNS_NAME | DS_TRY_NEXTCLOSEST_SITE | DS_FORCE_REDISCOVERY,
		&pDomainControllerInfo) != ERROR_SUCCESS)
	{
		Print(L"ERROR: Could not locate domain controller for domain '{}'", sDomain);
		std::exit(-1);
	}

	// grab the domain controller name
	const std::wstring sDomainController = pDomainControllerInfo->DomainControllerName;
	const std::wstring sDomainSuffix = pDomainControllerInfo->DomainName;

	// Use the host portion of the domain controller's UNC name.
	const auto sPath = L"LDAP://" + sDomainController.substr(sDomainController.find_last_of(L'\\') + 1);

	// bind to global catalog
	CComPtr<IDirectorySearch> oSearch;
	if (FAILED(ADsOpenObject(sPath.c_str(), nullptr, nullptr, ADS_SECURE_AUTHENTICATION,
		IID_PPV_ARGS(&oSearch))))
	{
		Print(L"ERROR: Could not establish search for domain '{}'", sDomain);
		std::exit(-1);
	}

	// setup preferences to search entire tree
	ADS_SEARCHPREF_INFO SearchPref;
	SearchPref.dwSearchPref = ADS_SEARCHPREF_SEARCH_SCOPE;
	SearchPref.vValue.dwType = ADSTYPE_INTEGER;
	SearchPref.vValue.Integer = ADS_SCOPE_SUBTREE;

	// set the search preference.
	if (FAILED(oSearch->SetSearchPreference(&SearchPref, 1)))
	{
		Print(L"ERROR: Could not set search preference for domain '{}'", sDomain);
		std::exit(-1);

	}

	// create the search filter
	std::wstring sSearchFilter = L"(&(objectCategory=computer)(|(operatingSystem=*server*)(operatingSystem=*ontap*)(operatingSystem=*netapp*))" \
		"(!(userAccountControl:1.2.840.113556.1.4.803:=8192))(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(msDS-isRODC=true)))";

	// execute the search.
	std::wstring sDnsName = L"dNSHostName", sCommonName = L"cn";
	constexpr DWORD iAttributeCount = 2;
	std::array<LPWSTR, iAttributeCount> sAttributes{ sDnsName.data(), sCommonName.data() };
	ADS_SEARCH_HANDLE hSearch;
	if (FAILED(oSearch->ExecuteSearch(sSearchFilter.data(), sAttributes.data(), iAttributeCount, &hSearch)))
	{
		Print(L"ERROR: Could not execute search for domain '{}'", sDomain);
		std::exit(-1);
	}

	// enumerate results
	HRESULT hResult = oSearch->GetFirstRow(hSearch);
	for (; hResult == S_OK; hResult = oSearch->GetNextRow(hSearch))
	{
		// get the data from the column
		std::wstring sHostName;
		ADS_SEARCH_COLUMN oColumn = {};
		if (SUCCEEDED(oSearch->GetColumn(hSearch, sDnsName.data(), &oColumn)))
		{
			sHostName = std::wstring(oColumn.pADsValues->CaseIgnoreString);
		}
		else if (SUCCEEDED(oSearch->GetColumn(hSearch, sCommonName.data(), &oColumn)))
		{
			sHostName = std::wstring(oColumn.pADsValues->CaseIgnoreString) + L"." + sDomainSuffix;
		}
		else continue;

		// cleanup ad search column
		oSearch->FreeColumn(&oColumn);

		// Keep servers whose site matches the requested pattern.
		if (bFilterSite)
		{
			// Resolve the host name and use its first address.
			SmartPointer<PADDRINFOW, FreeAddrInfoW> pAddressInfo;
			if (GetAddrInfo(sHostName.c_str(), nullptr, nullptr, &pAddressInfo) != 0) continue;
			SOCKET_ADDRESS tAddress{};
			tAddress.lpSockaddr = pAddressInfo->ai_addr;
			if (FAILED(SizeTToInt(pAddressInfo->ai_addrlen, &tAddress.iSockaddrLength))) continue;

			// Fetch the site name for this single address.
			SmartPointer<LPWSTR*, NetApiBufferFree> sSiteName;
			if (DsAddressToSiteNames(sDomainController.c_str(), 1, &tAddress, &sSiteName) != NO_ERROR ||
				!*sSiteName || !**sSiteName || !std::regex_match(**sSiteName, oSite)) continue;
		}

		// add the server to our list
		oArgList.emplace(L"/SharePaths");
		oArgList.push(sHostName + (sOptions.empty() ? L"" : L":" + sOptions));
	}

	// close search handle
	if (FAILED(oSearch->CloseSearchHandle(hSearch)) || hResult != S_ADS_NOMORE_ROWS)
	{
		Print(L"ERROR: Could not complete search for domain '{}'", sDomain);
		std::exit(-1);
	}
};
