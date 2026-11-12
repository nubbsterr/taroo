// A PE tail call through the import address table, and calls / tail calls
// to ExitProcess (deliberately not declared noreturn: only the import name
// tells discovery the path ends).
__declspec(dllimport) unsigned long __stdcall GetCurrentProcessId(void);
__declspec(dllimport) void __stdcall ExitProcess(unsigned code);

__declspec(dllexport) volatile int imports_after_exit;

__declspec(dllexport) unsigned long imports_pid(void) { return GetCurrentProcessId(); }

// call [__imp_ExitProcess]; the code after it never runs.
__declspec(dllexport) void imports_exit_call(unsigned code) {
    ExitProcess(code);
    imports_after_exit = 1;
}

// jmp [__imp_ExitProcess].
__declspec(dllexport) void imports_exit_tail(unsigned code) { ExitProcess(code + 1); }
