#include "InputOutput.h"
#include "ObjectRegistry.h"
#include "Helpers.h"
#include "OperationDepth.h"

void ObjectRegistry::GetBaseObject(std::wstring sPath)
{
	const static std::map<std::wstring_view, std::pair<HKEY, std::wstring>> oRegMap = {
	{ L"HKLM",                   { HKEY_LOCAL_MACHINE, L"MACHINE"     }},
	{ L"HKEY_LOCAL_MACHINE",     { HKEY_LOCAL_MACHINE, L"MACHINE"     }},
	{ L"HKU",                    { HKEY_USERS, L"USERS"               }},
	{ L"HKEY_USERS",             { HKEY_USERS, L"USERS"               }},
	{ L"HKCU",                   { HKEY_CURRENT_USER, L"CURRENT_USER" }},
	{ L"HKEY_CURRENT_USER",      { HKEY_CURRENT_USER, L"CURRENT_USER" }},
	{ L"HKCC",                   { HKEY_CURRENT_CONFIG, L"CONFIG"     }},
	{ L"HKEY_CURRENT_CONFIG",    { HKEY_CURRENT_CONFIG, L"CONFIG"     }},
	{ L"HKCR",                   { HKEY_CLASSES_ROOT, L"CLASSES_ROOT" }},
	{ L"HKEY_CLASSES_ROOT",      { HKEY_CLASSES_ROOT, L"CLASSES_ROOT" }}
	};

	// attempt to translate the string path to a key and subpath
	ObjectEntry tReg = {};
	std::wstring sRootName = sPath;
	const size_t iBackSlash = sPath.find(L'\\');
	if (iBackSlash != std::wstring::npos)
	{
		sRootName = sPath.substr(0, iBackSlash);
		tReg.NameExtended = sPath.substr(iBackSlash + 1);
	}

	ConvertToUpper(sRootName);
	const auto oRootEntry = oRegMap.find(sRootName);
	if (oRootEntry == oRegMap.end())
	{
		Print(L"ERROR: Could not parse registry path: {}", sPath);
		std::exit(-1);
	}

	// validate the root without requiring permission to enumerate its children
	SmartPointer<HKEY> hParentKey(RegCloseKey, nullptr);
	if (RegOpenKeyEx(oRootEntry->second.first, tReg.NameExtended.c_str(), REG_OPTION_OPEN_LINK,
		KEY_QUERY_VALUE, &hParentKey) != ERROR_SUCCESS)
	{
		Print(L"ERROR: Could not parse registry path: {}", sPath);
		std::exit(-1);
	}

	RegQueryInfoKey(hParentKey, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
		nullptr, nullptr, nullptr, &tReg.ModifiedTime);
	tReg.Depth = 0;
	tReg.ObjectType = SE_REGISTRY_KEY;
	tReg.Name = oRootEntry->second.second + L"\\" + tReg.NameExtended;
	tReg.hObject = oRootEntry->second.first;
	tReg.Attributes = FILE_ATTRIBUTE_DIRECTORY;
	oProcessor.GetQueue().Push(std::move(tReg));
}

void ObjectRegistry::GetChildObjects(ObjectEntry& oEntry)
{
	// process the key without requesting enumeration access at the depth limit
	oProcessor.AnalyzeSecurity(oEntry);
	if (oEntry.Depth >= OperationDepth::MaxDepth()) return;

	// open handle so we can enumerate subkeys
	SmartPointer<HKEY> hParentKey(RegCloseKey, nullptr);
	if (RegOpenKeyEx(static_cast<HKEY>(oEntry.hObject), oEntry.NameExtended.c_str(), REG_OPTION_OPEN_LINK, 
		KEY_ENUMERATE_SUB_KEYS, &hParentKey) != ERROR_SUCCESS)
	{
		InputOutput::AddError(L"Unable to open registry key for enumeration.");
		InputOutput::WriteToScreen();
		++oProcessor.ItemsEnumerationFailures;
		return;
	}

	// enumerate children
	LSTATUS hResult = ERROR_SUCCESS;
	FILETIME tModified{};
	WCHAR sKeyName[MAX_PATH] = {};
	DWORD iKeyName = _countof(sKeyName);
	for (DWORD iIndex = 0; (hResult = RegEnumKeyEx(hParentKey, iIndex, sKeyName, &iKeyName, nullptr,
			nullptr, nullptr, &tModified)) != ERROR_NO_MORE_ITEMS; ++iIndex, iKeyName = _countof(sKeyName))
	{
		if (hResult != ERROR_SUCCESS)
		{
			InputOutput::AddError(L"An error occurred while enumerating registry key");
			++oProcessor.ItemsEnumerationFailures;
			break;
		}

		const LPCWSTR sSeperator = oEntry.NameExtended.empty() ? L"" : L"\\";
		ObjectEntry tReg = {};
		tReg.Depth = oEntry.Depth + 1;
		tReg.ModifiedTime = tModified;
		tReg.ObjectType = SE_REGISTRY_KEY;
		tReg.hObject = oEntry.hObject;
		tReg.Name = oEntry.Name + sSeperator + sKeyName;
		tReg.NameExtended = oEntry.NameExtended + sSeperator + sKeyName;
		tReg.Attributes = FILE_ATTRIBUTE_DIRECTORY;
		oProcessor.GetQueue().Push(std::move(tReg));
	}

	// cleanup and commit
	InputOutput::WriteToScreen();
}
