// 7-Zip's 8pt dialog font. Columns: left, right unclipped, right clipped, SS_RIGHT.
#include "user_window.h"
#define API __declspec(dllimport)
API LONG_PTR DefWindowProcW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
API LONG_PTR SendMessageW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
API unsigned GetDpiForWindow(HANDLE);
API HANDLE CreateFontW(int,int,int,int,int,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,const WORD*);
API HANDLE SelectObject(HANDLE,HANDLE);
API BOOL DeleteObject(HANDLE);
API HANDLE GetDC(HANDLE);
API int ReleaseDC(HANDLE,HANDLE);
API BOOL GetTextExtentPoint32W(HANDLE,const WORD*,int,int*);
API BOOL GetCharABCWidthsW(HANDLE,unsigned,unsigned,int*);
API int DrawTextW(HANDLE,WORD*,int,int*,unsigned);
API int FillRect(HANDLE,const int*,HANDLE);
API BOOL UpdateWindow(HANDLE);
API BOOL ShowWindow(HANDLE,int);
API BOOL GetMessageW(void*,HANDLE,unsigned,unsigned);
API LONG_PTR DispatchMessageW(const void*);
API void PostQuitMessage(int);
API int wsprintfA(char*,const char*,...);

static LONG_PTR __stdcall proc(HANDLE w, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg == 0x100 && wp == 27) return DestroyWindow(w);
    if (msg == WM_DESTROY) PostQuitMessage(0);
    return DefWindowProcW(w,msg,wp,lp);
}

void mainCRTStartup(void) {
    register_class(L"Digits",proc);
    HANDLE w = CreateWindowExW(0,L"Digits",L"GDI digits",WS_POPUP,0,0,640,400,0,0,instance,0);
    CHECK(w);
    int dpi = GetDpiForWindow(w), height = (8*dpi+36)/72;
    HANDLE font = CreateFontW(-height,0,0,0,400,0,0,0,1,0,0,0,0,L"MS Shell Dlg");
    CHECK(font);
    ShowWindow(w,5);
    UpdateWindow(w);
    HANDLE dc = GetDC(w), old = SelectObject(dc,font);
    CHECK(dc && old);
    int area[] = {0,0,640,400};
    CHECK(FillRect(dc,area,(HANDLE)16));
    for (int i=0; i<10; ++i) {
        WORD text[] = L"00:00:00";
        text[7] += i;
        int y = 10+38*i, size[2], abc[3];
        CHECK(GetTextExtentPoint32W(dc,text,8,size));
        CHECK(GetCharABCWidthsW(dc,text[7],text[7],abc));
        int bounds[] = {0,0,130,36};
        CHECK(DrawTextW(dc,text,8,bounds,0x400));
        char line[128];
        wsprintfA(line,"dpi=%d em=%d digit=%d extent=%d layout=%d ABC=%d,%d,%d\n",
                  dpi,height,i,size[0],bounds[2],abc[0],abc[1],abc[2]);
        test_out(line);
        for (int j=0; j<3; ++j) {
            int x = 10+160*j, r[] = {x,y,x+130,y+36};
            CHECK(DrawTextW(dc,text,8,r,j==0 ? 0x100 : j==1 ? 0x102 : 2));
        }
        HANDLE child = CreateWindowExW(0,L"Static",text,WS_CHILD|2,490,y,130,36,w,0,instance,0);
        CHECK(child);
        SendMessageW(child,0x30,(ULONG_PTR)font,0);
        ShowWindow(child,5);
        UpdateWindow(child);
    }
    SelectObject(dc,old);
    ReleaseDC(w,dc);
    test_out("ready\n");
    ULONG_PTR msg[6];
    while (GetMessageW(msg,0,0,0)>0) DispatchMessageW(msg);
    DeleteObject(font);
    ExitProcess(0);
}
