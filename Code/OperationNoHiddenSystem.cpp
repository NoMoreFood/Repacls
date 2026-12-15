#include "OperationNoHiddenSystem.h"
#include "InputOutput.h"

OperationNoHiddenSystem::OperationNoHiddenSystem(std::queue<std::wstring> & oArgList, const std::wstring & sCommand) : Operation(oArgList)
{
	InputOutput::ExcludeHiddenSystem() = true;
}