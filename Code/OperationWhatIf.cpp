#include "OperationWhatIf.h"
#include "InputOutput.h"

OperationWhatIf::OperationWhatIf(std::queue<std::wstring> & oArgList, const std::wstring & sCommand) : Operation(oArgList)
{
	InputOutput::InWhatIfMode() = true;
}