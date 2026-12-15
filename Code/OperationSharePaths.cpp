#include <Windows.h>
#include <LMShare.h>
#include <LMAPIbuf.h>

#include <regex>

#pragma comment(lib, "netapi32.lib")

#include "OperationSharePaths.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationSharePaths::OperationSharePaths(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// exit if there are not enough arguments to parse
	const auto [sServer, sOptions] = PatternArgument(oArgList, false);

	// if extra arguments are specified, parse them
	bool bDoDeDupe = true;
	bool bStopOnErrors = false;
	bool bAdminOnly = false;
	bool bHiddenIncluded = false;
	std::wregex oMatchRegex(L".*");
	std::wregex oNoMatchRegex(L":");
	if (!sOptions.empty())
	{
		for (const auto& oShareArg : SplitArgs(sOptions, L','))
		{
			// split only at the first equals sign to preserve the regular expression
			const bool bMatch = _wcsnicmp(oShareArg.c_str(), L"MATCH=", 6) == 0;
			if (bMatch || _wcsnicmp(oShareArg.c_str(), L"NOMATCH=", 8) == 0)
			{
				const auto sPattern = oShareArg.substr(oShareArg.find(L'=') + 1);
				if (sPattern.empty())
				{
					Print(L"ERROR: No regular expression specified for parameter '{}'", sCommand);
					std::exit(-1);
				}
				(bMatch ? oMatchRegex : oNoMatchRegex) = CompileRegex(sPattern, sCommand);
			}
			else if (_wcsicmp(oShareArg.c_str(), L"INCLUDEHIDDEN") == 0)
			{
				bHiddenIncluded = true;
			}
			else if (_wcsicmp(oShareArg.c_str(), L"ADMINONLY") == 0)
			{
				bAdminOnly = true;
			}
			else if (_wcsicmp(oShareArg.c_str(), L"STOPONERROR") == 0)
			{
				bStopOnErrors = true;
			}
			else if (_wcsicmp(oShareArg.c_str(), L"NODEDUPE") == 0)
			{
				bDoDeDupe = false;
			}
			else
			{
				Print(L"ERROR: Unrecognized share lookup option '{}'", oShareArg);
				std::exit(-1);
			}
		}
	}

	DWORD hResumeHandle = 0;
	DWORD iReturn = 0;
	std::map<std::wstring, std::wstring> mPaths;
	do
	{
		SmartPointer<PSHARE_INFO_2> tInfo(NetApiBufferFree, nullptr);
		DWORD iEntries = 0;
		DWORD iTotalEntries = 0;

		// enumerate file share
		iReturn = NetShareEnum(const_cast<LPWSTR>(sServer.c_str()), 2, reinterpret_cast<LPBYTE*>(&tInfo),
			MAX_PREFERRED_LENGTH, &iEntries, &iTotalEntries, &hResumeHandle);

		// check for unknown error
		if (iReturn != ERROR_SUCCESS && iReturn != ERROR_MORE_DATA)
		{
			Print(L"ERROR: Could not enumerate shares on '{}'", sServer);
			InputOutput::HadErrors() = true;
			if (bStopOnErrors) std::exit(-1);
			return;
		}

		// process entries
		for (DWORD iEntry = 0; iEntry < iEntries; iEntry++)
		{
			// skip non-disk shares (e.g, printers)
			if ((tInfo[iEntry].shi2_type & STYPE_MASK) != STYPE_DISKTREE) continue;

			// only usable disk shares matching the requested visibility are eligible
			const auto& tShare = tInfo[iEntry];
			if (!tShare.shi2_netname || !*tShare.shi2_netname || !tShare.shi2_path || !*tShare.shi2_path) continue;
			if (bAdminOnly != CheckBitSet(tShare.shi2_type, STYPE_SPECIAL)) continue;
			if (!bAdminOnly && !bHiddenIncluded && std::wstring_view(tShare.shi2_netname).ends_with(L'$')) continue;

			// add a trailing path if the path does not have one
			std::wstring sLocalPath = tInfo[iEntry].shi2_path;
			if (sLocalPath.back() != L'\\') sLocalPath += L'\\';
			ConvertToUpper(sLocalPath);

			// see if the share name matches the regular expression
			if (!std::regex_search(tInfo[iEntry].shi2_netname, oMatchRegex)) continue;

			// see if the share name does not match the regular expression
			if (std::regex_search(tInfo[iEntry].shi2_netname, oNoMatchRegex)) continue;

			// add path to the share list
			mPaths[tInfo[iEntry].shi2_netname] = sLocalPath;
		}
	} 
	while (iReturn == ERROR_MORE_DATA);

	// enumerate the shares and make sure there are no duplicates 
	// or child that are contained within parent paths
	for (std::map<std::wstring, std::wstring>::const_iterator oPathOuter = mPaths.begin(); 
		oPathOuter != mPaths.end(); ++oPathOuter)
	{
		bool bAddToPathList = true;
		for (auto oPathInner = mPaths.begin(); bDoDeDupe &&
			oPathInner != mPaths.end(); ++oPathInner)
		{
			// keep the first alias for an equal path and omit paths under another share
			if (oPathInner->first != oPathOuter->first &&
				oPathOuter->second.starts_with(oPathInner->second) &&
				(oPathOuter->second != oPathInner->second || oPathInner->first < oPathOuter->first))
			{
				Print(L"NOTE: Share '{}' is included in '{}' on '{}'; skipping",
					oPathOuter->first, oPathInner->first, sServer);
				bAddToPathList = false;
				break;
			}
		}

		// add it the resultant array if not found in another path
		const std::wstring sPathToAdd = L"\\\\" + sServer + L"\\" + oPathOuter->first;
		if (bAddToPathList && std::ranges::find(InputOutput::ScanPaths(), sPathToAdd) == InputOutput::ScanPaths().end())
		{
			InputOutput::ScanPaths().push_back(sPathToAdd);
		}
	}
};