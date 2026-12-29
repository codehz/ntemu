#pragma once
#define COBJMACROS
#include <windows.h>
#include <dwrite_3.h>
#include "font_wire.h"

extern IDWriteFactory2* factory;
extern IDWriteFontCollection* collection;
extern IDWriteFontFallback* fallback;
extern IDWriteGdiInterop1* interop;
IDWriteFontFace* get_face(unsigned id);
unsigned store_font(IDWriteFont* font);
BOOL font_catalog(FontMessage* m);
BOOL font_render(FontMessage* m);
