/* Minimal x64 Win32 launcher. The receiver runs with the user's existing Node.js. */
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef wchar_t W;
#else
typedef unsigned short W;
typedef unsigned int DWORD;
typedef int BOOL;
typedef void* HANDLE;
typedef struct {DWORD cb;W *reserved,*desktop,*title;DWORD x,y,xs,ys,xc,yc,fill,flags;
  unsigned short show,count;unsigned char *bytes;HANDLE in,out,err;} STARTUPINFOW;
typedef struct {HANDLE hProcess,hThread;DWORD pid,tid;} PROCESS_INFORMATION;
_Static_assert(sizeof(STARTUPINFOW)==104 && sizeof(PROCESS_INFORMATION)==24,"Requires Win64 ABI");
extern DWORD (*__imp_GetModuleFileNameW)(HANDLE,W*,DWORD);
extern DWORD (*__imp_GetEnvironmentVariableW)(const W*,W*,DWORD);
extern DWORD (*__imp_GetFileAttributesW)(const W*);
extern BOOL (*__imp_CreateProcessW)(const W*,W*,void*,void*,BOOL,DWORD,void*,const W*,STARTUPINFOW*,PROCESS_INFORMATION*);
extern BOOL (*__imp_CloseHandle)(HANDLE);
extern int (*__imp_MessageBoxW)(HANDLE,const W*,const W*,unsigned);
extern void (*__imp_ExitProcess)(unsigned);
#define GetModuleFileNameW __imp_GetModuleFileNameW
#define GetEnvironmentVariableW __imp_GetEnvironmentVariableW
#define GetFileAttributesW __imp_GetFileAttributesW
#define CreateProcessW __imp_CreateProcessW
#define CloseHandle __imp_CloseHandle
#define MessageBoxW __imp_MessageBoxW
#define ExitProcess __imp_ExitProcess
#endif
static STARTUPINFOW startup;
static PROCESS_INFORMATION child;
static W folder[32768],node[32768],script[32768],cmd[32768];
static int append(W *out,const W *part){
  unsigned n=0;
  while(out[n])n++;
  while(*part){if(n>=32766)return 0;out[n++]=*part++;}out[n]=0;return 1;
}
static int errorBox(const W *reason){
  MessageBoxW(0,reason,L"UltraCam Studio",0x10);return 1;
}
static int openCameraStudio(void){
  DWORD n=GetModuleFileNameW(0,folder,32768);
  if(n>=32768||!n)return errorBox(L"Extract UltraCam to a shorter folder path.");
  while(n && folder[n-1]!=L'\\')n--;
  folder[n]=0;
  if(!n||!append(script,folder)||!append(script,L"receiver.cjs")||GetFileAttributesW(script)==0xffffffff)
    return errorBox(L"Extract the entire ZIP and leave the receiver files next to UltraCam.exe.");
  n=GetEnvironmentVariableW(L"ProgramFiles",node,32768);
  if(!n||n>=32768||!append(node,L"\\nodejs\\node.exe")||GetFileAttributesW(node)==0xffffffff)
    return errorBox(L"Node.js was not found under Program Files. If Node is on PATH, open this folder in Terminal and run node receiver.cjs. Otherwise install Node.js 24 LTS.");
  if(!append(cmd,L"\"")||!append(cmd,node)||!append(cmd,L"\" \"")||!append(cmd,script)||!append(cmd,L"\""))
    return errorBox(L"Use a shorter folder path.");
  startup.cb=sizeof(startup);
  if(!CreateProcessW(node,cmd,0,0,0,0x10,0,folder,&startup,&child))
    return errorBox(L"Unable to start the receiver. Check Node.js or run node receiver.cjs from this folder.");
  CloseHandle(child.hThread);CloseHandle(child.hProcess);return 0;
}
#ifdef _WIN32
int WINAPI WinMain(HINSTANCE x,HINSTANCE y,LPSTR command,int show){return openCameraStudio();}
#else
void entry(void){ExitProcess(openCameraStudio());}
#endif
