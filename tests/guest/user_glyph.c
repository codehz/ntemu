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
API BOOL GetCharWidthFloatW(HANDLE,DWORD,DWORD,float*);
API int SetBkMode(HANDLE,int);
API BOOL PatBlt(HANDLE,int,int,int,int,DWORD);
int _fltused;

static void transformed(HANDLE dc, WORD glyph, int advance) {
    int gm[5], rotate[4]={0,65536,-65536,0};
    CHECK(GetGlyphOutlineW(dc,glyph,0x80,gm,0,0,rotate)==0);
    CHECK(gm[0]>0 && gm[1]>0 && (DWORD)gm[4]==((DWORD)-advance<<16));

    // Transform the design advance before rounding either cell increment.
    float raw;
    int skew[4]={3*65536,2*65536,0,65536};
    CHECK(GetCharWidthFloatW(dc,'W','W',&raw) && raw>0);
    CHECK(GetGlyphOutlineW(dc,glyph,0x180,gm,0,0,skew)==0);
    CHECK((short)gm[4]==(int)(3*raw+.5f) && (short)((DWORD)gm[4]>>16)==-(int)(2*raw+.5f));
}

static void batches(HANDLE dc) {
    // The last scalar in the first batch spans units 255 and 256.
    static WORD text[259];
    static int delta[2*259];
    for (int i=0;i<254;i++) text[i]=' ';
    text[254]=L'中'; text[255]=0xd83d; text[256]=0xde00;
    text[257]='W'; text[258]=L'文';
    int prefix[2], tail[2], total[2];
    CHECK(GetTextExtentPoint32W(dc,text,254,prefix));
    CHECK(GetTextExtentPoint32W(dc,text+254,5,tail));
    CHECK(GetTextExtentPoint32W(dc,text,259,total) && total[0]==prefix[0]+tail[0]);

    int *p=delta+2*254;
    p[0]=20; p[1]=2;
    p[2]=8;  p[3]=3;
    p[4]=12; p[5]=-2;
    p[6]=20; p[7]=-3;
    p[8]=20;
    CHECK(PatBlt(dc,0,0,192,32,0x42)); // BLACKNESS
    CHECK(SetTextAlign(dc,2)==0);
    CHECK(ExtTextOutW(dc,84,2,0x2000,0,text,259,delta));
    CHECK(SetTextAlign(dc,0)==2);

    // Explicit opaque rectangle and absolute origins, independent of spacing.
    int rect[4]={100,2,180,2+total[1]};
    CHECK(SetBkMode(dc,1)==2);
    CHECK(ExtTextOutW(dc,0,0,2,rect,0,0,0));
    CHECK(TextOutW(dc,100,2,text+254,1) && TextOutW(dc,120,4,text+255,2));
    CHECK(TextOutW(dc,140,5,text+257,1) && TextOutW(dc,160,2,text+258,1));
    CHECK(SetBkMode(dc,2)==1);
    int ink=0;
    for (int y=0;y<32;y++) for (int x=0;x<96;x++) {
        DWORD pixel=GetPixel(dc,x,y);
        CHECK(pixel!=0xffffffff && pixel==GetPixel(dc,x+96,y));
        if (x>=4 && x<84 && y>=2 && y<rect[3] && pixel!=0xffffff)
            ink|=1<<((x-4)/20);
    }
    CHECK((ink&13)==13 && GetPixel(dc,83,2)==0xffffff && GetPixel(dc,84,2)==0);
}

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
    CHECK(different);
    batches(dc);
    CHECK(SelectObject(dc,old)==font && DeleteObject(font));
}

static void smoothing(HANDLE dc, DWORD quality) {
    HANDLE font = CreateFontW(-24,0,0,0,400,0,0,0,1,0,0,quality,0,L"Microsoft YaHei UI");
    HANDLE old = SelectObject(dc,font);
    CHECK(font && old);
    int size[2];
    CHECK(GetTextExtentPoint32W(dc,L"H",1,size) && size[0]>0 && size[1]<=32);
    CHECK(TextOutW(dc,0,0,L"H",1));
    // At the center column only the crossbar can contribute gray. A row
    // above the crossbar samples the vertical stems instead.
    int crossbar=0, stems=0, ink=0;
    for (int y=0;y<size[1];y++) for (int x=0;x<size[0];x++) {
        DWORD p=GetPixel(dc,x,y);
        CHECK(p==(p&255)*0x010101);
        ink+=p!=0xffffff;
        if (p && p!=0xffffff) {
            CHECK(quality!=3); // NONANTIALIASED_QUALITY
            crossbar+=x==size[0]/2;
            stems+=y==size[1]/3;
        }
    }
    CHECK(ink && (quality==3 || (crossbar && stems)));
    CHECK(SelectObject(dc,old)==font && DeleteObject(font));
}

void mainCRTStartup(void) {
    HANDLE dc = CreateCompatibleDC(0);
    HANDLE bm = CreateCompatibleBitmap(dc,192,32), old = SelectObject(dc,bm);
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
    transformed(dc,ids[0],w);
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
    smoothing(dc,0);
    smoothing(dc,3);
    smoothing(dc,6);
    CHECK(SelectObject(dc,old)==bm && DeleteObject(bm) && DeleteDC(dc));
    test_out("user_glyph ok\n");
    ExitProcess(0);
}
