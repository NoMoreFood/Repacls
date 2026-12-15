#include "OperationPathList.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationPathList::OperationPathList(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// preserve path order and repeated roots
	ReadInputFile(NextArgument(oArgList), [](const std::wstring& sPath)
	{
		InputOutput::ScanPaths().push_back(sPath);
	});
}
