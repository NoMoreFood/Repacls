#include "OperationLocateShortcut.h"
#include "InputOutput.h"
#include "Helpers.h"

#include <atlbase.h>
#include <ShlObj.h>

OperationLocateShortcut::OperationLocateShortcut(std::queue<std::wstring>& oArgList, const std::wstring& sCommand)
{
	// validate the filters before opening the report
	const auto sPath = NextArgument(oArgList);
	tRegexTarget = CompileRegex(NextArgument(oArgList), sCommand);
	tRegexLink = std::wregex(L".*\\.lnk", std::wregex::icase | std::wregex::optimize);
	hReportFile = OpenReport(sPath, sCommand, OutToCsv(L"Path", L"Creation Time", L"Modified Time",
		L"Size", L"Attributes", L"Target Path", L"Working Directory"));
	AppliesToObject = true;
}

void OperationLocateShortcut::ProcessObjectAction(ObjectEntry& tObjectEntry)
{
	// skip directories
	if (IsDirectory(tObjectEntry.Attributes)) return;

	// skip any file names that do not match the regex
	const WCHAR* sFileName = tObjectEntry.Name.c_str();
	const WCHAR* sLastSep = wcsrchr(sFileName, L'\\');
	if (sLastSep != nullptr) sFileName = sLastSep + 1;
	if (!std::regex_match(sFileName, tRegexLink)) return;

	// initialize com for this thread
	InitThreadCom();

	// get common file attributes
	const std::wstring sSize = FileSizeToString(tObjectEntry.FileSize);
	const std::wstring sAttributes = FileAttributesToString(tObjectEntry.Attributes);
	const std::wstring sModifiedTime = FileTimeToString(tObjectEntry.ModifiedTime);
	const std::wstring sCreationTime = FileTimeToString(tObjectEntry.CreationTime);

	// create shortcut interfaces
	CComPtr<IShellLinkW> oLink = nullptr;
	CComPtr<IPersistFile> oFile = nullptr;
	if (CoCreateInstance(__uuidof(ShellLink), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&oLink)) != S_OK ||
		oLink->QueryInterface(IID_PPV_ARGS(&oFile)) != S_OK)
	{
		InputOutput::AddError(L"Could not initialize ShellLink COM instance.");
		return;
	}

	// load in the shortcut and turn off link tracking
	CComPtr<IShellLinkDataList> oDataList = nullptr;
	DWORD iFlags = 0;
	if (FAILED(oFile->Load(tObjectEntry.Name.c_str(), STGM_READ)) || 
		FAILED(oLink->QueryInterface(IID_PPV_ARGS(&oDataList))) ||
		FAILED(oDataList->GetFlags(&iFlags)) ||
		FAILED(oDataList->SetFlags(iFlags | 
			SLDF_DISABLE_KNOWNFOLDER_RELATIVE_TRACKING |
			SLDF_DISABLE_LINK_PATH_TRACKING |
			SLDF_FORCE_NO_LINKINFO |
			SLDF_FORCE_NO_LINKTRACK |
			SLDF_NO_KF_ALIAS)))
	{
		InputOutput::AddError(L"Could not read ShellLink COM instance.");
		return;
	}

	// reload the shortcut to activate the link tracking change
	constexpr LARGE_INTEGER tSeekLocation = { { 0 , 0 } };
	CComPtr<IStream> oUpdatedLinkStream = nullptr;
	CComPtr<IPersistStream> oUpdatedLinkPersistStream = nullptr;
	if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &oUpdatedLinkStream)) ||
		FAILED(oLink->QueryInterface(IID_PPV_ARGS(&oUpdatedLinkPersistStream))) ||
		FAILED(oUpdatedLinkPersistStream->Save(oUpdatedLinkStream, true)) ||
		FAILED(oUpdatedLinkStream->Seek(tSeekLocation, 0, nullptr)) ||
		FAILED(oUpdatedLinkPersistStream->Load(oUpdatedLinkStream)))
	{
		InputOutput::AddError(L"Could not reload ShellLink COM instance.");
		return;
	}

	// get link data
	std::wstring sTargetPath = L"<ERROR READING>";
	std::wstring sWorkingDirectory = L"<ERROR READING>";
	WCHAR sTargetPathRaw[MAX_PATH] = {};
	WCHAR sWorkingDirRaw[MAX_PATH] = {};
	if (SUCCEEDED(oLink->GetPath(sTargetPathRaw, MAX_PATH, nullptr, SLGP_RAWPATH))) sTargetPath = sTargetPathRaw;
	if (SUCCEEDED(oLink->GetWorkingDirectory(sWorkingDirRaw, MAX_PATH))) sWorkingDirectory = sWorkingDirRaw;

	// check if the target path matches out regex filter 
	if (std::regex_match(sTargetPath, tRegexTarget))
	{
		// write output to file
		if (WriteToFile(OutToCsv(tObjectEntry.Name, sCreationTime, sModifiedTime,
			sSize, sAttributes, sTargetPath, sWorkingDirectory), hReportFile) == 0)
		{
			InputOutput::AddError(L"Unable to write security information to report file.");
		}
	}
}
