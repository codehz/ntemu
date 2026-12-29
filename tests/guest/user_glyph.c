#include "user_window.h"
#define API __declspec(dllimport)
API HANDLE CreateCompatibleDC(HANDLE);
API HANDLE CreateCompatibleBitmap(HANDLE,int,int);
API HANDLE SelectObject(HANDLE,HANDLE);
API BOOL DeleteObject(HANDLE);
API BOOL DeleteDC(HANDLE);
API DWORD GetGlyphIndicesW(HANDLE,const WORD*,int,WORD*,DWORD);
API int ScriptGetCMap(HANDLE, HANDLE*, const WORD*, int, DWORD, WORD*);
API int ScriptFreeCache(HANDLE*);
API DWORD GetFontData(HANDLE,DWORD,DWORD,void*,DWORD);
API DWORD GetGlyphOutlineW(HANDLE,DWORD,DWORD,int*,DWORD,void*,int*);
API BOOL GetCharWidthI(HANDLE,DWORD,DWORD,WORD*,int*);
API BOOL GetCharABCWidthsI(HANDLE,DWORD,DWORD,WORD*,int*);
API BOOL GetTextExtentPointI(HANDLE,WORD*,int,int*);
API BOOL ExtTextOutW(HANDLE,int,int,DWORD,void*,WORD*,DWORD,int*);
API DWORD GetPixel(HANDLE,int,int);
API DWORD SetTextAlign(HANDLE,DWORD);
API HANDLE CreateFontW(int,int,int,int,int,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,const WORD*);
API BOOL GetTextExtentPoint32W(HANDLE,const WORD*,int,int*);
API BOOL TextOutW(HANDLE,int,int,const WORD*,int);

static void fallback(HANDLE dc) {
    HANDLE font = CreateFontW(-16,0,0,0,400,0,0,0,1,0,0,0,0,L"Segoe UI");
    HANDLE old = SelectObject(dc,font);
    CHECK(font && old);
    WORD id;
    CHECK(GetGlyphIndicesW(dc,L"中",1,&id,1)==1 && id==0xffff);
    int size[2];
    CHECK(GetTextExtentPoint32W(dc,L"中",1,size) && size[0]==16);
    CHECK(TextOutW(dc,0,0,L"中",1) && TextOutW(dc,24,0,L"文",1));
    // Two missing cmap entries must not both paint the primary .notdef.
    int different=0;
    for (int y=0;y<size[1];++y) for (int x=0;x<16;++x)
        different+=GetPixel(dc,x,y)!=GetPixel(dc,x+24,y);
    CHECK(different && SelectObject(dc,old)==font && DeleteObject(font));
}

void mainCRTStartup(void) {
    HANDLE dc = CreateCompatibleDC(0);
    HANDLE bm = CreateCompatibleBitmap(dc,64,32), old = SelectObject(dc,bm);
    CHECK(dc && bm && old);
    WORD ids[2];
    CHECK(GetGlyphIndicesW(dc,L"W\xffff",2,ids,1)==2 && ids[0] && ids[0]!=65535 && ids[1]==65535);
    HANDLE cache = 0;
    WORD shaped;
    CHECK(ScriptGetCMap(dc, &cache, L"W", 1, 0, &shaped) == 0 && shaped == ids[0]);
    CHECK(ScriptFreeCache(&cache) == 0);
    BYTE buf[1024];
    CHECK(GetFontData(dc,0x64616568,0,buf,4)==4 && buf[0]==0 && buf[1]==1);
    int abc[3], w, size[2];
    CHECK(GetCharWidthI(dc,0,1,ids,&w) && w>0);
    CHECK(GetCharABCWidthsI(dc,0,1,ids,abc) && abc[0]+abc[1]+abc[2]==w);
    CHECK(GetTextExtentPointI(dc,ids,1,size) && size[0]>0 && size[1]>0);
    int gm[5], matrix[4]={65536,0,0,65536};
    DWORD n=GetGlyphOutlineW(dc,ids[0],0x86,gm,0,0,matrix);
    CHECK(n && n<=sizeof(buf) && GetGlyphOutlineW(dc,ids[0],0x86,gm,n-1,buf,matrix)==0xffffffff);
    CHECK(GetGlyphOutlineW(dc,ids[0],0x86,gm,n,buf,matrix)==n);
    int ink=0;
    for (DWORD i=0;i<n;i++) { CHECK(buf[i]<=64); ink+=buf[i]; }
    CHECK(ink>0);
    ids[1]=ids[0];
    int delta[2]={24,24};
    CHECK(ExtTextOutW(dc,0,0,16,0,ids,2,delta));
    ink=0;
    for (int y=0;y<size[1];y++) for (int x=0;x<20;x++) {
        DWORD p=GetPixel(dc,x,y);
        CHECK(p==GetPixel(dc,x+24,y));
        ink+=p!=0xffffff;
    }
    CHECK(ink>0 && ink<20*size[1]);
    CHECK(SetTextAlign(dc,24)==0);
    CHECK(ExtTextOutW(dc,48,gm[3],16,0,ids,1,0));
    ink=0;
    for (int y=0;y<gm[1];y++) for (int x=0;x<w;x++) ink+=GetPixel(dc,48+x,y)!=0xffffff;
    CHECK(ink>0);
    CHECK(SetTextAlign(dc,0)==24);
    fallback(dc);
    CHECK(SelectObject(dc,old)==bm && DeleteObject(bm) && DeleteDC(dc));
    test_out("user_glyph ok\n");
    ExitProcess(0);
}
