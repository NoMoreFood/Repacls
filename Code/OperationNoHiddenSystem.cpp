#include "OperationNoHiddenSystem.h"
#include "InputOutput.h"

OperationNoHiddenSystem::OperationNoHiddenSystem(std::queue<std::wstring>&, const std::wstring&) noexcept
{
	InputOutput::ExcludeHiddenSystem() = true;
}