#include "OperationLocate.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationLocate::OperationLocate(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// validate the filters before opening the report
	const auto sPath = NextArgument(oArgList);
	tRegex = CompileRegex(NextArgument(oArgList), sCommand);
	hReportFile = OpenReport(sPath, sCommand, OutToCsv(L"Path", L"Creation Time", L"Modified Time",
		L"Size", L"Attributes", L"Object Type"));
	AppliesToObject = true;
}

void OperationLocate::ProcessObjectAction(ObjectEntry & tObjectEntry)
{
	// skip any file names that do not match the regex
	const WCHAR * sFileName = tObjectEntry.Name.c_str();
	const WCHAR * sLastSep = wcsrchr(sFileName, L'\\');
	if (sLastSep != nullptr) sFileName = sLastSep + 1;
	if (!std::regex_match(sFileName, tRegex)) return;

	// get common file attributes
	const std::wstring sSize = FileSizeToString(tObjectEntry.FileSize);
	const std::wstring sAttributes = FileAttributesToString(tObjectEntry.Attributes);
	const std::wstring sModifiedTime = FileTimeToString(tObjectEntry.ModifiedTime);
	const std::wstring sCreationTime = FileTimeToString(tObjectEntry.CreationTime);
	const std::wstring sType = (tObjectEntry.Attributes & FILE_ATTRIBUTE_DIRECTORY) ? L"Container" : L"Leaf";

	// write the string to a file
	if (WriteToFile(OutToCsv(tObjectEntry.Name, sCreationTime, sModifiedTime,
		sSize, sAttributes, sType), hReportFile) == 0)
	{
		InputOutput::AddError(L"Unable to write security information to report file.");
	}
}