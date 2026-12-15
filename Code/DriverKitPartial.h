#pragma once

#include <Windows.h>
#include <winternl.h>

#pragma comment(lib,"ntdll.lib")

typedef struct _FILE_DIRECTORY_INFORMATION {
	ULONG         NextEntryOffset;
	ULONG         FileIndex;
	LARGE_INTEGER CreationTime;
	LARGE_INTEGER LastAccessTime;
	LARGE_INTEGER LastWriteTime;
	LARGE_INTEGER ChangeTime;
	LARGE_INTEGER EndOfFile;
	LARGE_INTEGER AllocationSize;
	ULONG         FileAttributes;
	ULONG         FileNameLength;
	WCHAR         FileName[1];
} FILE_DIRECTORY_INFORMATION, *PFILE_DIRECTORY_INFORMATION;

extern "C" NTSYSAPI BOOLEAN NTAPI RtlDosPathNameToNtPathName_U(
	PCWSTR DosPathName, PUNICODE_STRING NtPathName, PWSTR* FilePart, struct _RTL_RELATIVE_NAME_U* RelativeName);

extern "C" NTSYSAPI NTSTATUS NTAPI NtQueryDirectoryFile(
	HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
	PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass, BOOLEAN ReturnSingleEntry,
	PUNICODE_STRING FileName, BOOLEAN RestartScan);
