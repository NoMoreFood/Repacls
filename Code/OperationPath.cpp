#include "OperationPath.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationPath::OperationPath(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	auto sPath = NextArgument(oArgList);

	// store off the argument
	if (std::ranges::find(InputOutput::ScanPaths(), sPath) == InputOutput::ScanPaths().end())
	{
		InputOutput::ScanPaths().push_back(std::move(sPath));
	}
};